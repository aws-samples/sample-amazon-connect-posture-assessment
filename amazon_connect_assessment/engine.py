"""
Assessment engine for orchestrating Amazon Connect evaluations.

The AssessmentEngine coordinates the entire assessment process including
instance discovery, component analysis, check execution, and result collection.
"""

import json
import logging
import os
import platform
import sys
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from .analyzers import BaseAnalyzer
from .aws_client_factory import AWSClientFactory
from .checks import CheckContext, CheckRegistry
from .checks.mvp_remediation_enricher import enrich_finding
from .models import (
    AssessmentMetadata,
    AssessmentResult,
    AssessmentSummary,
    CheckStatus,
    ConnectInstance,
    ContactFlowGraph,
    Finding,
    FindingDisposition,
)
from .score_policy import (
    FindingScoreClassification,
    compute_scored_control_counts,
    count_finding_classifications,
    is_control_failure,
)

_PHONE_ENTRY_TYPES = {
    "DID",
    "TOLL_FREE",
    "SMS",
    "WHATSAPP",
    "SHORT_CODE",
    "UIFN",
    "SHARED",
    "THIRD_PARTY_TF",
    "THIRD_PARTY_DID",
}
_CHANNEL_SORT = {"VOICE": 0, "CHAT": 1, "EMAIL": 2, "TASK": 3}
_ENTRY_TYPE_SORT = {
    "DID": 0,
    "TOLL_FREE": 0,
    "SMS": 1,
    "WHATSAPP": 1,
    "EMAIL_ADDRESS": 2,
    "OBSERVED_FLOW": 3,
}
_ENTRY_TYPE_LABELS = {
    "SMS": "SMS",
    "WHATSAPP": "WhatsApp",
    "EMAIL_ADDRESS": "Email",
}


def _journey_entry_label(target: Dict[str, Any]) -> str:
    """Dropdown label: ``+1… · SMS``, ``support@… · Email``, ``Web chat flow · CHAT``."""
    identifier = target["identifier"]
    entry_type = target["entry_type"]
    if entry_type == "OBSERVED_FLOW":
        return f"{identifier} · {target['channel']} (observed)"
    if target["channel"] == "VOICE":
        return identifier
    return f"{identifier} · {_ENTRY_TYPE_LABELS.get(entry_type, entry_type)}"


class _AccessDeniedListingPhoneNumbers(Exception):
    """
    Internal sentinel for the Customer Journey Map pipeline. Raised by
    :meth:`AssessmentEngine._list_phone_numbers_for_instance` when the
    ListPhoneNumbersV2 call is rejected as unauthorized. The empty-state
    diagnostic distinguishes this from other listing errors so it can
    tell the reader exactly which IAM permission is missing.
    """


class _AccessDeniedListingFlowAssociations(Exception):
    """
    Internal sentinel for the Customer Journey Map pipeline. Raised by
    :meth:`AssessmentEngine._list_flow_associations_for_instance` when the
    ListFlowAssociations call is rejected as unauthorized. Kept distinct
    from :class:`_AccessDeniedListingPhoneNumbers` because it names a
    different IAM permission (``connect:ListFlowAssociations``) in the
    empty-state diagnostic.
    """


class AssessmentEngine:
    def __init__(
        self,
        aws_client_factory: AWSClientFactory,
        config: Dict[str, Any] = None,
        progress_callback: Optional[Callable[[str, int, int], None]] = None,
        checkpoint_dir: Optional[str] = None,
    ):
        """
        Initialize the assessment engine.

        Args:
            aws_client_factory: AWSClientFactory instance for AWS service clients
            config: Optional configuration dictionary
            progress_callback: Optional callback function for progress updates
            checkpoint_dir: Optional directory for checkpoint storage
        """
        self.aws_client_factory = aws_client_factory
        self.config = config or {}
        self.check_registry = CheckRegistry()
        self.analyzers: List[BaseAnalyzer] = []
        self.logger = logging.getLogger("assessment_engine")

        # Progress tracking
        self.progress_callback = progress_callback
        self._current_step = 0
        self._total_steps = 0
        self._step_descriptions = []

        # Checkpoint recovery — use a user-private directory by default
        if checkpoint_dir:
            self.checkpoint_dir = checkpoint_dir
        else:
            default_dir = os.path.join(
                os.path.expanduser("~"), ".amazon-connect-assessment", "checkpoints"
            )
            os.makedirs(default_dir, mode=0o700, exist_ok=True)
            self.checkpoint_dir = default_dir
        self._checkpoint_enabled = True
        self._current_checkpoint_file: Optional[str] = None

        # Assessment state
        self._start_time: Optional[float] = None
        self._execution_errors: List[str] = []
        # Entry points discovered by journey mapping, per instance ID, reused
        # by the HTML journey map so entry discovery runs once per instance.
        self._journey_entry_points: Dict[str, List[Any]] = {}
        # Entries entry discovery had to drop because their flow was
        # unavailable or unparseable, per instance ID. They never reach the
        # map, so the empty-map explanation would otherwise claim no entry
        # point exists when one does.
        self._journey_entry_limitations: Dict[str, List[str]] = {}
        self._journey_map_limitations: List[str] = []
        self._assessment_id: Optional[str] = None

    def add_analyzer(self, analyzer: BaseAnalyzer) -> None:
        self.analyzers.append(analyzer)
        self.logger.debug(f"Added analyzer: {analyzer}")

    def enable_checkpoints(self, enabled: bool = True) -> None:
        self._checkpoint_enabled = enabled
        self.logger.debug(f"Checkpoint recovery {'enabled' if enabled else 'disabled'}")

    def _update_progress(self, description: str) -> None:
        self._current_step += 1
        self.logger.info(f"Workflow step {self._current_step}/{self._total_steps}: {description}")

        if self.progress_callback:
            try:
                self.progress_callback(description, self._current_step, self._total_steps)
            except Exception as e:
                self.logger.warning(f"Progress callback failed: {str(e)}")

    def _initialize_progress_tracking(self, instance_count: int) -> None:
        # Calculate total steps: discovery + (analysis + checks) per instance + finalization
        self._total_steps = 1 + (instance_count * 2) + 1
        # Discovery has already completed before this method is called.
        self._current_step = 1
        self._step_descriptions = [
            "Discovering Connect instances",
            *[f"Analyzing instance {i + 1}" for i in range(instance_count)],
            *[f"Executing checks for instance {i + 1}" for i in range(instance_count)],
            "Generating final results",
        ]

    def _save_checkpoint(self, checkpoint_data: Dict[str, Any]) -> None:
        """Save assessment progress to a checkpoint file with restricted permissions."""
        if not self._checkpoint_enabled or not self._assessment_id:
            return

        try:
            checkpoint_file = os.path.join(
                self.checkpoint_dir, f"assessment_checkpoint_{self._assessment_id}.json"
            )

            checkpoint_data.update(
                {
                    "assessment_id": self._assessment_id,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "current_step": self._current_step,
                    "total_steps": self._total_steps,
                    "execution_errors": self._execution_errors,
                }
            )

            # Write with restrictive permissions (owner read/write only)
            fd = os.open(checkpoint_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(checkpoint_data, f, indent=2, default=str)

            self._current_checkpoint_file = checkpoint_file
            self.logger.debug(f"Checkpoint saved: {checkpoint_file}")

        except Exception as e:
            self.logger.warning(f"Failed to save checkpoint: {str(e)}")

    def has_checkpoint(self, assessment_id: str) -> bool:
        """Return True if a readable checkpoint exists for ``assessment_id``."""
        return self._load_checkpoint(assessment_id) is not None

    def _load_checkpoint(self, assessment_id: str) -> Optional[Dict[str, Any]]:
        """
        Load assessment progress from checkpoint file.

        Args:
            assessment_id: Assessment ID to load checkpoint for

        Returns:
            Checkpoint data if found, None otherwise
        """
        if not self._checkpoint_enabled:
            return None

        try:
            checkpoint_file = os.path.join(
                self.checkpoint_dir, f"assessment_checkpoint_{assessment_id}.json"
            )

            if not os.path.exists(checkpoint_file):
                return None

            with open(checkpoint_file, "r") as f:
                checkpoint_data = json.load(f)

            self.logger.info(f"Loaded checkpoint: {checkpoint_file}")
            return checkpoint_data

        except Exception as e:
            self.logger.warning(f"Failed to load checkpoint: {str(e)}")
            return None

    def _cleanup_checkpoint(self) -> None:
        if self._current_checkpoint_file and os.path.exists(self._current_checkpoint_file):
            try:
                os.remove(self._current_checkpoint_file)
                self.logger.debug(f"Cleaned up checkpoint: {self._current_checkpoint_file}")
            except Exception as e:
                self.logger.warning(f"Failed to cleanup checkpoint: {str(e)}")

    def resume_assessment(self, assessment_id: str) -> Optional[AssessmentResult]:
        """
        Resume a previously interrupted assessment from checkpoint.

        Currently restarts the assessment with the same ID. True incremental
        resume (skipping already-completed instances) is not yet implemented.

        Returns:
            AssessmentResult if checkpoint found, None if no checkpoint exists.
        """
        checkpoint_data = self._load_checkpoint(assessment_id)
        if not checkpoint_data:
            self.logger.info(f"No checkpoint found for assessment {assessment_id}")
            return None

        self.logger.warning(
            f"Resuming assessment {assessment_id} — note: this re-runs the full "
            f"assessment with the same ID (incremental resume not yet supported)"
        )
        self._assessment_id = assessment_id
        self._execution_errors = checkpoint_data.get("execution_errors", [])
        return self.run_assessment()

    def run_assessment(self) -> AssessmentResult:
        """
        Execute a complete Amazon Connect assessment.

        Orchestrates the entire assessment process including:
        1. Instance discovery
        2. Component analysis
        3. Check execution
        4. Result collection and summarization

        Returns:
            AssessmentResult: Complete assessment results
        """
        self._start_time = time.time()
        self._execution_errors.clear()

        # Generate assessment ID if not resuming
        if not self._assessment_id:
            self._assessment_id = str(uuid.uuid4())

        assessment_id = self._assessment_id
        self.logger.info(f"Starting assessment {assessment_id}")

        try:
            # Discover Connect instances
            # The instance count is needed to calculate the workflow-step
            # denominator, so discovery cannot be emitted as a numbered step
            # until after it completes.
            self.logger.info("Discovering Connect instances")
            instances = self.discover_instances()
            self.logger.info(f"Discovered {len(instances)} Connect instances")

            # Initialize progress tracking based on discovered instances
            if self._total_steps == 0:  # Only initialize if not resuming
                self._initialize_progress_tracking(len(instances))

            # Save initial checkpoint
            self._save_checkpoint(
                {
                    "phase": "discovery_complete",
                    "instances_discovered": len(instances),
                    "instance_ids": [inst.instance_id for inst in instances],
                }
            )

            # Analyze components for each instance
            analyzed_instances = []
            for i, instance in enumerate(instances):
                try:
                    self._update_progress(f"Analyzing instance {instance.instance_id}")
                    analyzed_instance = self.analyze_instance(instance)
                    analyzed_instances.append(analyzed_instance)

                    # Save checkpoint after each instance analysis
                    self._save_checkpoint(
                        {
                            "phase": "analysis_in_progress",
                            "analyzed_instances": i + 1,
                            "total_instances": len(instances),
                        }
                    )

                except Exception as e:
                    error_msg = f"Failed to analyze instance {instance.instance_id}: {str(e)}"
                    self.logger.error(error_msg)
                    self._execution_errors.append(error_msg)
                    # Include the instance even if analysis failed
                    analyzed_instances.append(instance)

            # Execute checks for all instances
            all_findings = []
            for i, instance in enumerate(analyzed_instances):
                try:
                    self._update_progress(f"Executing checks for instance {instance.instance_id}")
                    findings = self.execute_checks(instance)
                    all_findings.extend(findings)
                    self.logger.info(
                        f"Executed {len(findings)} checks for instance {instance.instance_id}"
                    )

                    # Save checkpoint after each instance's checks
                    self._save_checkpoint(
                        {
                            "phase": "checks_in_progress",
                            "checked_instances": i + 1,
                            "total_instances": len(analyzed_instances),
                            "findings_count": len(all_findings),
                        }
                    )

                except Exception as e:
                    error_msg = (
                        f"Failed to execute checks for instance {instance.instance_id}: {str(e)}"
                    )
                    self.logger.error(error_msg)
                    self._execution_errors.append(error_msg)

            # Customer Journey Mapping findings (journey-sec-001,
            # journey-cost-001, journey-res-001, journey-scope-001). This
            # is a separate pipeline from the check registry — it stitches
            # per-flow graphs into an instance-wide super-graph, enumerates
            # bounded caller paths from each phone number, and scores them.
            # These findings were previously documented in
            # docs/check-catalog.md and fully implemented in
            # journey.run_journey_mapping(), but no execution path ever
            # called it, so they never appeared in a report despite being
            # advertised. See _compute_journey_findings for the per-
            # instance error handling.
            all_findings.extend(self._compute_journey_findings(analyzed_instances))
            all_findings = self._finalize_findings(all_findings, analyzed_instances)

            # Generate summary and metadata
            self._update_progress("Generating final results")
            summary = self._generate_summary(all_findings)
            # Generate metadata first to get account info
            metadata = self._generate_metadata()

            # Get account ID and region from metadata or extract from instances
            account_id = metadata.aws_account_id
            region = metadata.aws_region

            # If still unknown, try to extract from Connect instance ARNs
            if account_id == "unknown" and analyzed_instances:
                try:
                    # Extract account ID from first instance ARN
                    # ARN format: arn:aws:connect:region:account-id:instance/instance-id
                    first_instance_arn = analyzed_instances[0].instance_arn
                    if first_instance_arn:
                        arn_parts = first_instance_arn.split(":")
                        if len(arn_parts) >= 5:
                            account_id = arn_parts[4]
                            self.logger.debug(
                                f"Extracted account ID from instance ARN: {account_id}"
                            )
                except Exception as e:
                    self.logger.debug(f"Could not extract account ID from instance ARN: {str(e)}")

            # If region still unknown, try to extract from instances
            if region == "unknown" and analyzed_instances:
                try:
                    # Extract region from first instance ARN
                    first_instance_arn = analyzed_instances[0].instance_arn
                    if first_instance_arn:
                        arn_parts = first_instance_arn.split(":")
                        if len(arn_parts) >= 4:
                            region = arn_parts[3]
                            self.logger.debug(f"Extracted region from instance ARN: {region}")
                except Exception as e:
                    self.logger.debug(f"Could not extract region from instance ARN: {str(e)}")

            # Build the Customer Journey Map — one entry per entry point
            # (phone number, SMS, WhatsApp, email, or observed flow) that
            # targets a contact flow. Runs after checks so
            # anything the checks fetched (phone-number caches, etc.)
            # is available. Never fails the assessment on its own
            # errors.
            journey_map_entries, journey_map_status = self._compute_journey_map(analyzed_instances)

            # Create final result
            result = AssessmentResult(
                assessment_id=assessment_id,
                timestamp=datetime.now(timezone.utc),
                account_id=account_id,
                region=region,
                instances=analyzed_instances,
                findings=all_findings,
                summary=summary,
                metadata=metadata,
                execution_errors=self._execution_errors.copy(),
                journey_map_entries=journey_map_entries,
                journey_map_status=journey_map_status,
                journey_map_limitations=list(getattr(self, "_journey_map_limitations", []) or []),
            )

            execution_time = time.time() - self._start_time
            self.logger.info(
                f"Assessment {assessment_id} completed in {execution_time:.2f} seconds"
            )
            self.logger.info(
                f"Results: {summary.total_checks} checks, {summary.failed_checks} failures"
            )

            # Clean up checkpoint on successful completion
            self._cleanup_checkpoint()

            return result

        except Exception as e:
            error_msg = f"Assessment failed: {str(e)}"
            self.logger.error(error_msg)
            self._execution_errors.append(error_msg)

            # Save error checkpoint for potential debugging
            self._save_checkpoint(
                {
                    "phase": "failed",
                    "error": error_msg,
                    "execution_errors": self._execution_errors,
                }
            )

            raise

    def _list_instance_summaries(self) -> List[Dict[str, Any]]:
        """Return every ListInstances summary in the configured region."""
        instance_summaries: List[Dict[str, Any]] = []
        next_token = None
        while True:
            kwargs = {}
            if next_token:
                kwargs["NextToken"] = next_token
            response = self.aws_client_factory.list_connect_instances_resilient(**kwargs)
            instance_summaries.extend(response.get("InstanceSummaryList", []))
            next_token = response.get("NextToken")
            if not next_token:
                break
        return instance_summaries

    def _instance_not_found_message(
        self, instance_id: str, instance_summaries: List[Dict[str, Any]]
    ) -> str:
        """Explain a missing --instance-id, listing what the region does contain."""
        region = getattr(self.aws_client_factory, "region", None) or "the configured region"
        message = f"Connect instance {instance_id} not found in {region}."
        if not instance_summaries:
            return f"{message} This region has no Connect instances; check --region."
        available = ", ".join(
            f"{s['Id']} ('{s['InstanceAlias']}')" if s.get("InstanceAlias") else s["Id"]
            for s in instance_summaries
        )
        return f"{message} Instances in this region: {available}"

    def discover_instances(self) -> List[ConnectInstance]:
        """
        Discover Amazon Connect instances in the target account.

        Paginates through all results to ensure no instances are missed.
        If config contains aws.instance_id, only that instance is assessed.
        """
        self.logger.debug("Starting Connect instance discovery")

        try:
            instance_summaries = self._list_instance_summaries()

            # Filter to a single instance if --instance-id was provided
            target_instance_id = self.config.get("aws", {}).get("instance_id")
            if target_instance_id:
                all_summaries = instance_summaries
                instance_summaries = [
                    s for s in instance_summaries if s["Id"] == target_instance_id
                ]
                if not instance_summaries:
                    error_msg = self._instance_not_found_message(target_instance_id, all_summaries)
                    self.logger.error(error_msg)
                    self._execution_errors.append(error_msg)

            instances = []
            for instance_summary in instance_summaries:
                try:
                    # Get detailed instance information
                    instance_id = instance_summary["Id"]
                    detail_response = self.aws_client_factory.describe_connect_instance_resilient(
                        instance_id
                    )
                    instance_detail = detail_response["Instance"]

                    # Create ConnectInstance object
                    instance = ConnectInstance(
                        instance_id=instance_id,
                        instance_arn=instance_detail["Arn"],
                        identity_management_type=instance_detail.get("IdentityManagementType"),
                        inbound_calls_enabled=instance_detail.get("InboundCallsEnabled"),
                        outbound_calls_enabled=instance_detail.get("OutboundCallsEnabled"),
                        instance_alias=instance_detail.get("InstanceAlias"),
                        service_role=instance_detail.get("ServiceRole"),
                        status=instance_detail.get("InstanceStatus"),
                    )

                    instances.append(instance)
                    self.logger.debug(f"Discovered instance: {instance_id}")

                except Exception as e:
                    error_msg = f"Failed to get details for instance {instance_summary.get('Id', 'unknown')}: {str(e)}"
                    self.logger.error(error_msg)
                    self._execution_errors.append(error_msg)

            return instances

        except Exception as e:
            self.logger.error(f"Instance discovery failed: {str(e)}")
            raise

    def analyze_instance(self, instance: ConnectInstance) -> ConnectInstance:
        """
        Analyze all components of a Connect instance.

        Args:
            instance: ConnectInstance to analyze

        Returns:
            ConnectInstance: Instance with populated component data
        """
        self.logger.debug(f"Analyzing instance {instance.instance_id}")

        analyzed_instance = instance
        for analyzer in self.analyzers:
            analyzed_instance = analyzer.safe_analyze(analyzed_instance)
            if analyzer.last_error:
                self._execution_errors.append(analyzer.last_error)

        return analyzed_instance

    def execute_checks(self, instance: ConnectInstance) -> List[Finding]:
        """
        Execute all registered checks against a Connect instance.

        Args:
            instance: ConnectInstance to check

        Returns:
            List[Finding]: Results from all check executions
        """
        self.logger.debug(f"Executing checks for instance {instance.instance_id}")

        checks = self.check_registry.get_all_checks()
        findings = []

        # Create check context
        context = CheckContext(
            instance=instance,
            aws_client_factory=self.aws_client_factory,
            config=self.config,
            logger=self.logger,
        )

        for check in checks:
            try:
                finding = check.safe_execute(context)
                findings.append(finding)
            except Exception as e:
                error_msg = (
                    f"Check {check.check_id} failed for instance {instance.instance_id}: {str(e)}"
                )
                self.logger.error(error_msg)
                self._execution_errors.append(error_msg)

        for finding in findings:
            enrich_finding(finding)

        return findings

    def _compute_journey_findings(self, instances: List[ConnectInstance]) -> List[Finding]:
        """
        Run the Customer Journey Mapping pipeline and return its findings.

        This is the wiring that was missing entirely: ``journey.
        run_journey_mapping()`` builds a per-instance super-graph, walks
        bounded caller paths from each phone number, scores them, and
        produces ``journey-sec-001`` / ``journey-cost-001`` /
        ``journey-res-001`` / ``journey-scope-001`` findings — but no
        engine ever called it, so those findings never reached a report
        despite being documented in the check catalog and having
        ``--skip-flow-analysis`` semantics baked in already
        (``run_journey_mapping`` is only meaningful when flow content was
        fetched, which it isn't when flow analysis is skipped).

        Respects ``skip_flow_analysis`` the same way ``_compute_journey_map``
        does (checks both the top-level and ``config["cli"]`` locations —
        see that method's docstring for why). Fails open per instance: an
        error building the super-graph or scoring paths for one instance
        logs a warning and moves on rather than failing the assessment.
        """
        registry = getattr(self, "check_registry", None)
        selected_control_ids = (
            registry.list_selected_journey_control_ids()
            if registry is not None
            else [
                "sec-flow-auth-001",
                "cost-containment-001",
                "journey-res-001",
                "journey-scope-001",
            ]
        )
        if not selected_control_ids:
            return []

        if self.config.get("skip_flow_analysis") or self.config.get("cli", {}).get(
            "skip_flow_analysis"
        ):
            return []

        if not instances:
            return []

        from . import journey
        from .journey.journey_scorer import generate_journey_findings
        from .journey.models import JourneyMapResult
        from .parsers import ContactFlowParser

        parser = ContactFlowParser()
        findings: List[Finding] = []

        for instance in instances:
            parsed_flows, unusable_flow_ids = self._parse_journey_flows(instance, parser)

            if not parsed_flows:
                findings.extend(
                    generate_journey_findings(
                        JourneyMapResult(),
                        instance_id=instance.instance_id,
                        selected_control_ids=selected_control_ids,
                        evaluation_limitation=(
                            "no contact flow content could be parsed"
                            if instance.contact_flows
                            else None
                        ),
                    )
                )
                continue

            try:
                output = journey.run_journey_mapping(
                    instance=instance,
                    parsed_flows=parsed_flows,
                    factory=self.aws_client_factory,
                    config=self.config,
                    selected_control_ids=selected_control_ids,
                )
                if not hasattr(self, "_journey_entry_points"):
                    self._journey_entry_points = {}
                self._journey_entry_points[instance.instance_id] = output.result.entry_points
                if unusable_flow_ids:
                    limitation = (
                        f"{len(set(unusable_flow_ids))} discovered contact flow(s) were empty, "
                        "unparseable, or structurally unusable"
                    )
                    output.result.mark_incomplete(limitation)
                    instance_findings = generate_journey_findings(
                        output.result,
                        instance_id=instance.instance_id,
                        selected_control_ids=selected_control_ids,
                    )
                else:
                    instance_findings = output.findings
                findings.extend(instance_findings)
                self.logger.info(
                    "Journey mapping for %s: %d journey(s) enumerated, %d finding(s)",
                    instance.display_name,
                    output.result.total_journeys,
                    len(instance_findings),
                )
            except Exception as e:  # noqa: BLE001
                error_msg = f"Journey mapping failed for instance {instance.instance_id}: {e}"
                self.logger.warning(error_msg)
                self._execution_errors.append(error_msg)
                findings.extend(
                    generate_journey_findings(
                        JourneyMapResult(),
                        instance_id=instance.instance_id,
                        selected_control_ids=selected_control_ids,
                        evaluation_limitation="journey mapping execution failed",
                    )
                )

        return findings

    def _canonical_missing_outcome(self, control_id: str, instance_id: str) -> Finding:
        """Create a canonical ERROR outcome when an executor emitted no record."""
        from .checks.control_registry import get_atomic_control_registry

        attached_catalog = self.check_registry.get_atomic_control_registry()
        if attached_catalog is None and control_id in self.check_registry.list_check_ids():
            check = self.check_registry.get_check(control_id)
            check_id = check.check_id
            check_name = check.name
            pillar = check.pillar
            severity = check.severity
            disposition = check.disposition
            methodology = check.methodology
        else:
            control = (attached_catalog or get_atomic_control_registry()).get(control_id)
            check_id = control.control_id
            check_name = control.name
            pillar = control.pillar
            severity = self.check_registry.get_control_severity(control_id)
            disposition = control.disposition
            methodology = control.methodology
        return Finding(
            check_id=check_id,
            check_name=check_name,
            pillar=pillar,
            severity=severity,
            status=CheckStatus.ERROR,
            resource_id=instance_id,
            resource_type="ConnectInstance",
            description="The selected control executor did not emit an outcome for this instance.",
            remediation="Review execution errors, restore required data access, and rerun.",
            evidence={"execution_limitation": "missing_selected_control_outcome"},
            disposition=disposition,
            methodology=methodology,
            instance_id=instance_id,
        )

    def _finalize_findings(
        self, findings: List[Finding], instances: List[ConnectInstance]
    ) -> List[Finding]:
        """Validate emitted outcomes and backfill every missing plan cell."""
        instance_ids = [instance.instance_id for instance in instances]
        if any(not instance_id for instance_id in instance_ids):
            raise ValueError("Assessed instances must have non-empty instance IDs")
        if len(instance_ids) != len(set(instance_ids)):
            raise ValueError("Assessed instance IDs must be unique")

        self._validate_emitted_findings(findings, expected_instance_ids=set(instance_ids))
        emitted = {(finding.check_id, finding.instance_id) for finding in findings}
        finalized = list(findings)
        for control_id in self.check_registry.list_control_ids():
            for instance_id in instance_ids:
                if (control_id, instance_id) in emitted:
                    continue
                finalized.append(self._canonical_missing_outcome(control_id, instance_id))
                error_msg = (
                    f"Control {control_id} emitted no outcome for instance {instance_id}; "
                    "synthesized ERROR outcome"
                )
                self.logger.error(error_msg)
                self._execution_errors.append(error_msg)

        self._validate_emitted_findings(
            finalized,
            expected_instance_ids=set(instance_ids),
            require_complete=True,
        )
        return finalized

    def _validate_emitted_findings(
        self,
        findings: List[Finding],
        expected_instance_ids: Optional[set[str]] = None,
        *,
        require_complete: bool = False,
    ) -> None:
        """Reject non-canonical, duplicate, drifted, or incomplete outcomes."""
        from .checks.control_registry import get_atomic_control_registry

        attached_catalog = self.check_registry.get_atomic_control_registry()
        catalog = attached_catalog or get_atomic_control_registry()
        seen: set[tuple[str, str]] = set()
        selected_ids = set(self.check_registry.list_control_ids())
        for finding in findings:
            try:
                canonical_id = catalog.resolve_id(finding.check_id)
            except KeyError as error:
                if attached_catalog is not None:
                    raise ValueError(
                        f"Finding emitted unknown control ID '{finding.check_id}'"
                    ) from error
                canonical_id = finding.check_id
            if finding.check_id != canonical_id:
                raise ValueError(f"Finding emitted legacy alias ID '{finding.check_id}'")
            if canonical_id not in selected_ids:
                raise ValueError(f"Finding emitted unselected control ID '{canonical_id}'")
            if not finding.instance_id:
                raise ValueError(f"Finding '{canonical_id}' is missing instance_id")
            if (
                expected_instance_ids is not None
                and finding.instance_id not in expected_instance_ids
            ):
                raise ValueError(
                    f"Finding '{canonical_id}' has unexpected instance_id '{finding.instance_id}'"
                )

            # Without an attached catalog, standalone checks are not bound to
            # global catalog metadata.
            try:
                control = catalog.get(canonical_id) if attached_catalog is not None else None
            except KeyError:
                control = None
            if control is not None:
                if finding.check_name != control.name:
                    raise ValueError(f"Finding '{canonical_id}' has non-canonical name")
                if finding.pillar != control.pillar:
                    raise ValueError(f"Finding '{canonical_id}' has non-canonical pillar")
                if (
                    not control.dynamic_severity
                    and finding.severity != self.check_registry.get_control_severity(canonical_id)
                ):
                    raise ValueError(f"Finding '{canonical_id}' has non-canonical severity")
                if finding.disposition != control.disposition:
                    raise ValueError(f"Finding '{canonical_id}' has non-canonical disposition")
                if finding.methodology != control.methodology:
                    raise ValueError(f"Finding '{canonical_id}' has non-canonical methodology")

            outcome_key = (canonical_id, finding.instance_id)
            if outcome_key in seen:
                raise ValueError(
                    "Duplicate control outcome for "
                    f"control_id={canonical_id}, instance_id={finding.instance_id}"
                )
            seen.add(outcome_key)

        if require_complete and expected_instance_ids is not None:
            expected = {
                (control_id, instance_id)
                for control_id in selected_ids
                for instance_id in expected_instance_ids
            }
            missing = expected - seen
            if missing:
                raise ValueError(f"Missing canonical control outcomes: {sorted(missing)}")

    def _compute_journey_map(
        self, instances: List[ConnectInstance]
    ) -> Tuple[List[Dict[str, Any]], Optional[Dict[str, str]]]:
        """
        Build the Customer Journey Map entries the HTML report renders.

        This is an **entry-point-first** view: we only surface flows a
        customer can reach from outside — the flow a claimed phone
        number terminates on, plus the SMS, WhatsApp, email, and
        observed entry flows that journey discovery finds (see
        ``_journey_map_targets``). Flows that exist in the instance but
        are not an entry point (subflows, test flows, internal transfer
        targets, AWS-provided defaults) are deliberately excluded.

        Voice discovery (``ListPhoneNumbersV2`` and voice
        ``ListFlowAssociations``) is one input to each instance's entry
        points, not a precondition: when it returns no numbers or fails, the
        limitation is recorded and the instance's SMS, WhatsApp, email, and
        observed entry points are still rendered.

        Flow association is resolved via ``connect:ListFlowAssociations``
        across every phone-number resource type it supports (voice, SMS,
        WhatsApp), matched to each number by its ``PhoneNumberArn``. This
        is *not* the same as checking
        ``ListPhoneNumbersV2``'s ``TargetArn`` field for a
        ``/contact-flow/`` substring — AWS documents ``TargetArn`` as
        "the ARN for Connect instances or traffic distribution groups
        that phone number inbound traffic is routed through", i.e. it
        is always an instance/TDG ARN, never a contact-flow ARN,
        regardless of what flow is assigned in the console. An earlier
        version of this method checked ``TargetArn`` for
        ``/contact-flow/`` and so never matched a single real-world
        number, producing an empty map even when every number was
        correctly bound to a flow. ``ListFlowAssociations`` is the API
        that actually returns the phone-number -> flow mapping the
        Connect console's "Contact flow / IVR" field reflects.

        Returns ``(entries, status)``:

          * ``entries`` — one dict per entry point on any channel that
            targets a renderable contact flow. Shape::

                {
                    "instance_id":            "…",
                    "instance_display_name":  "sushant-cc",
                    "phone_number":           "+18005551234",
                    "phone_type":             "DID" | "TOLL_FREE" | "SHORT_CODE" | …,
                    "phone_country_code":     "US",
                    "phone_description":      "…" (may be empty),
                    "flow_id":                "…",
                    "flow_name":              "Main IVR",
                    "flow_type":              "CONTACT_FLOW",
                    "diagram_html":           "<div class=\\"jm-canvas\\">…",
                    "diagram_model":          {
                        "schema_version": 1,
                        "nodes": {"node-0": {…}},
                        "edges": {"edge-0": {…}},
                        "primary_path": ["node-0", …],
                    },
                    "exports": {
                        "schema_version": 1,
                        "formats": {
                            "svg": {
                                "content": "<svg …>…</svg>",
                                "media_type": "image/svg+xml",
                                "width": 1234,
                                "height": 567,
                            },
                            "drawio": {
                                "content": "<mxfile>…</mxfile>",
                                "media_type": "application/vnd.jgraph.mxfile",
                            },
                        },
                    },
                }

            Sorted deterministically: instance display name, then
            phone number, so the report's dropdown order is stable.

          * ``status`` — ``None`` when ``entries`` is non-empty. When
            empty, a ``{reason, message, hint}`` dict that explains
            *why* the map is empty, in plain English (matching the
            Batch 3 empty-state pattern).

        Fail-open: no error inside this method fails the assessment.
        Config knob: ``skip_flow_analysis`` skips the whole section.
        """
        # NOTE: the CLI stores this flag under config["cli"]["skip_flow_analysis"]
        # (see cli.py merge_cli_args_with_config), not at the top level. Check
        # both so --skip-flow-analysis actually disables the Journey Map's
        # ListPhoneNumbersV2 + flow-render API path, and config-file callers
        # that set a top-level key keep working too.
        if self.config.get("skip_flow_analysis") or self.config.get("cli", {}).get(
            "skip_flow_analysis"
        ):
            return [], {
                "reason": "skipped_by_config",
                "message": (
                    "The Customer Journey Map was skipped because "
                    "`skip_flow_analysis` is set in your run "
                    "configuration."
                ),
                "hint": (
                    "Re-run without `--skip-flow-analysis` (CLI) or "
                    "with `skip_flow_analysis: false` (config) to "
                    "draw the map."
                ),
            }

        if not instances:
            return [], {
                "reason": "no_instances",
                "message": (
                    "No Amazon Connect instances were discovered in "
                    "this account/region, so there is nothing to draw "
                    "a customer journey for."
                ),
                "hint": (
                    "Verify the AWS credentials and region point to "
                    "the account that owns your Connect instance."
                ),
            }

        # Deferred imports keep the sequential-engine startup path
        # lean and let unit tests that never invoke this method run
        # without the renderer/parser dependencies loaded.
        from .journey.renderer import flow_to_diagram_artifacts
        from .parsers import ContactFlowParser

        parser = ContactFlowParser()
        entries: List[Dict[str, Any]] = []

        # Diagnostic accumulators so we can produce a useful empty-
        # state explanation instead of a silent empty section.
        list_denied_permission: Optional[str] = None
        list_error_first: Optional[str] = None
        instances_seen_numbers = 0
        instances_with_entry_targets = 0
        numbers_bound_to_non_flow = 0  # Point at queues/etc, not flows

        # Optional read-only identity enrichment is cached across every flow in
        # the run. A cached None records a failed/denied lookup so one missing
        # permission never causes repeated calls or suppresses the diagram.
        lex_bot_cache: Dict[str, Optional[Dict[str, Any]]] = {}
        lex_alias_cache: Dict[Tuple[str, str], Optional[Dict[str, Any]]] = {}
        q_assistant_cache: Dict[str, Optional[Dict[str, Any]]] = {}
        queue_cache: Dict[Tuple[str, str], Optional[Dict[str, Any]]] = {}

        for instance in instances:
            numbers: List[Dict[str, Any]] = []
            flow_id_by_phone_arn: Dict[str, str] = {}
            try:
                numbers = self._list_phone_numbers_for_instance(instance)
            except _AccessDeniedListingPhoneNumbers:
                list_denied_permission = "connect:ListPhoneNumbersV2"
                self.logger.warning(
                    "ListPhoneNumbersV2 denied for %s (connect:ListPhoneNumbersV2); "
                    "voice entries may be omitted while other entry points still render.",
                    instance.display_name,
                )
            except Exception as e:  # noqa: BLE001
                list_error_first = list_error_first or f"{instance.display_name}: {e}"
                self.logger.warning(
                    "ListPhoneNumbersV2 failed for %s: %s",
                    instance.display_name,
                    e,
                )

            if numbers:
                instances_seen_numbers += 1
                # ListPhoneNumbersV2's TargetArn is the instance/TDG ARN the
                # number is claimed to, not the flow it's assigned to — see
                # the docstring above. The number -> flow mapping comes from
                # ListFlowAssociations, keyed by the number's PhoneNumberArn.
                try:
                    flow_id_by_phone_arn = self._list_flow_associations_for_instance(instance)
                except _AccessDeniedListingFlowAssociations:
                    list_denied_permission = "connect:ListFlowAssociations"
                    self.logger.warning(
                        "ListFlowAssociations denied for %s (connect:ListFlowAssociations); "
                        "voice entries may be omitted while other entry points still render.",
                        instance.display_name,
                    )
                except Exception as e:  # noqa: BLE001
                    list_error_first = list_error_first or f"{instance.display_name}: {e}"
                    self.logger.warning(
                        "ListFlowAssociations failed for %s: %s",
                        instance.display_name,
                        e,
                    )

            flow_by_id = {f.id: f for f in instance.contact_flows}
            # Render each targeted flow only once per instance — many
            # numbers can share a flow (main line + spillover + toll-
            # free all pointing at "Main IVR").
            rendered: Dict[str, Any] = {}
            instance_has_entry_target = False

            targets, non_flow = self._journey_map_targets(instance, numbers, flow_id_by_phone_arn)
            numbers_bound_to_non_flow += non_flow

            for target in targets:
                flow_id = target["flow_id"]
                instance_has_entry_target = True
                flow = flow_by_id.get(flow_id)
                if flow is None or not flow.content:
                    self.logger.debug(
                        "Entry %s targets flow %s but flow content is unavailable; skipping entry.",
                        target["identifier"],
                        flow_id,
                    )
                    continue

                if flow_id not in rendered:
                    try:
                        graph = parser.parse(flow.content)
                        # See _compute_journey_findings for why this
                        # backfill is needed — Content never carries
                        # Identifier/Name, so the parser can't set these
                        # itself. flow_to_diagram_html uses graph.flow_name
                        # in diagram placeholder text on render errors,
                        # so keep it populated here too.
                        graph.flow_id = flow_id
                        graph.flow_name = flow.name
                        self._enrich_journey_resource_details(
                            graph,
                            instance.instance_id,
                            lex_bot_cache,
                            lex_alias_cache,
                            q_assistant_cache,
                            queue_cache,
                        )
                        if graph.action_count == 0:
                            # AWS-provided template flows sometimes
                            # ship with an empty Actions array; skip
                            # rather than render an empty diagram.
                            self.logger.debug(
                                "Skipping journey-map diagram for %s (%s): graph has no actions",
                                flow_id,
                                flow.name,
                            )
                            continue
                        rendered[flow_id] = flow_to_diagram_artifacts(graph)
                    except Exception as e:  # noqa: BLE001
                        self.logger.warning(
                            "Diagram render failed for flow %s (%s): %s",
                            flow_id,
                            flow.name,
                            e,
                        )
                        continue

                if flow_id not in rendered:
                    continue

                artifacts = rendered[flow_id]
                is_phone = target["entry_type"] in _PHONE_ENTRY_TYPES
                entry = {
                    "instance_id": instance.instance_id,
                    "instance_display_name": instance.display_name,
                    # phone_* keep their voice-era meaning; non-phone entries
                    # leave phone_number empty and use the entry_* fields.
                    "phone_number": target["identifier"] if is_phone else "",
                    "phone_type": target["entry_type"],
                    "phone_country_code": target["country_code"],
                    "phone_description": target["description"],
                    "channel": target["channel"],
                    "entry_type": target["entry_type"],
                    "entry_identifier": target["identifier"],
                    "entry_label": _journey_entry_label(target),
                    "flow_id": flow_id,
                    "flow_name": flow.name,
                    "flow_type": flow.type,
                    "diagram_html": artifacts.diagram_html,
                    "diagram_model": artifacts.diagram_model,
                    "exports": artifacts.export_payload(),
                }
                entries.append(entry)

            if instance_has_entry_target:
                instances_with_entry_targets += 1

        # Deterministic order: instance name, channel, entry type, identifier.
        entries.sort(
            key=lambda e: (
                e["instance_display_name"],
                _CHANNEL_SORT.get(e["channel"], 9),
                _ENTRY_TYPE_SORT.get(e["entry_type"], 9),
                e["entry_identifier"],
            )
        )

        entry_limitations: List[str] = []
        known_limitations = getattr(self, "_journey_entry_limitations", {})
        for instance in instances:
            for limitation in known_limitations.get(instance.instance_id, []):
                if limitation not in entry_limitations:
                    entry_limitations.append(limitation)

        # What discovery dropped, whether or not the map renders. A map that
        # looks complete can be missing every voice entry when the role
        # cannot list phone numbers, so this travels with the result.
        limitations = list(entry_limitations)
        if list_denied_permission is not None:
            limitations.append(
                f"`{list_denied_permission}` was denied, so voice entry points may be "
                "missing from this map."
            )
        elif list_error_first is not None:
            limitations.append(f"Voice entry discovery failed: {list_error_first}")
        self._journey_map_limitations = limitations

        if entries:
            # The map renders, but discovery still dropped entries: say so,
            # otherwise a denied permission or an unparseable flow silently
            # removes entry points from a map that otherwise looks complete.
            if entry_limitations:
                self.logger.warning(
                    "Journey map: %d entry point(s) were dropped because their "
                    "contact flow is unavailable or unparseable: %s",
                    len(entry_limitations),
                    "; ".join(entry_limitations[:3]),
                )
            return entries, None

        status = self._diagnose_empty_journey_map(
            list_denied_permission=list_denied_permission,
            list_error_first=list_error_first,
            instances_seen_numbers=instances_seen_numbers,
            instances_with_entry_targets=instances_with_entry_targets,
            numbers_bound_to_non_flow=numbers_bound_to_non_flow,
            entry_limitations=entry_limitations,
        )
        return entries, status

    def _parse_journey_flows(
        self, instance: ConnectInstance, parser: Any
    ) -> Tuple[Dict[str, Any], List[str]]:
        """Parse an instance's flows for journey mapping.

        Returns ``(parsed_flows, unusable_flow_ids)``. Shared by journey findings
        and the HTML journey map so both see the same flow graphs.
        """
        parsed_flows: Dict[str, Any] = {}
        unusable_flow_ids: List[str] = []
        for flow in instance.contact_flows:
            if not flow.content:
                unusable_flow_ids.append(flow.id)
                continue
            try:
                graph = parser.parse(flow.content)
                if (
                    not graph.actions
                    or not graph.entry_point_id
                    or graph.entry_point_id not in graph.actions
                ):
                    unusable_flow_ids.append(flow.id)
                    continue
                # Content never carries Identifier/Name/Type — they live on the
                # outer ContactFlow object. Without the backfill every flow
                # collapses onto the same "::action_id" super-graph key, and
                # entry discovery cannot tell entry-capable flows from
                # queue/whisper flows.
                graph.flow_id = flow.id
                graph.flow_name = flow.name
                graph.flow_type = flow.type or ""
                parsed_flows[flow.id] = graph
            except Exception as e:  # noqa: BLE001
                unusable_flow_ids.append(flow.id)
                self.logger.debug(
                    "Journey mapping: skipping unparseable flow %s (%s): %s",
                    flow.id,
                    flow.name,
                    e,
                )
        return parsed_flows, unusable_flow_ids

    def _journey_map_targets(
        self,
        instance: ConnectInstance,
        numbers: List[Dict[str, Any]],
        flow_id_by_phone_arn: Dict[str, str],
    ) -> Tuple[List[Dict[str, Any]], int]:
        """Entries to draw for one instance, and how many numbers had no flow.

        Uses the entry points journey mapping already discovered (every
        channel) when available; otherwise voice numbers only.
        """
        non_flow = 0
        voice_targets: List[Dict[str, Any]] = []
        for num in numbers:
            flow_id = flow_id_by_phone_arn.get(num.get("PhoneNumberArn") or "")
            if not flow_id:
                # No voice flow association — points at a queue, agent, or is
                # unassigned. Counted so the empty-state reason is honest.
                non_flow += 1
                continue
            voice_targets.append(
                {
                    "channel": "VOICE",
                    "entry_type": num.get("PhoneNumberType", "") or "",
                    "identifier": num.get("PhoneNumber", "") or "",
                    "country_code": num.get("PhoneNumberCountryCode", "") or "",
                    "description": num.get("PhoneNumberDescription", "") or "",
                    "flow_id": flow_id,
                }
            )
        # Voice numbers always come from this method's own lookup, so a voice
        # lookup error inside entry discovery cannot remove them from the map.
        # Discovery adds everything else: SMS, WhatsApp, email, and observed
        # entry flows on any channel.
        discovered = self._journey_entry_points_for_map(instance)
        seen = {(t["channel"], t["entry_type"], t["identifier"]) for t in voice_targets}
        extra = [
            {
                "channel": e.channel,
                "entry_type": e.entry_type,
                "identifier": e.identifier,
                "country_code": e.country_code,
                "description": e.description,
                "flow_id": e.contact_flow_id,
            }
            for e in discovered
            if not (e.channel == "VOICE" and e.entry_type != "OBSERVED_FLOW")
            and (e.channel, e.entry_type, e.identifier) not in seen
        ]
        return voice_targets + extra, non_flow

    def _journey_entry_points_for_map(self, instance: ConnectInstance) -> List[Any]:
        """Entry points for the map, discovering them if journey findings did not.

        Journey findings cache what they discover. When no journey control was
        selected (for example ``--checks sec-ip-access-001``) nothing is cached,
        and the map would otherwise fall back to voice only, hiding SMS,
        WhatsApp and email entries. Fails open to an empty list.
        """
        cache = getattr(self, "_journey_entry_points", None)
        if cache is None:
            cache = self._journey_entry_points = {}
        if instance.instance_id in cache:
            return cache[instance.instance_id]
        try:
            from .journey.topology import discover_entry_points
            from .parsers import ContactFlowParser

            parsed_flows, _ = self._parse_journey_flows(instance, ContactFlowParser())
            discovery = discover_entry_points(
                instance.instance_id,
                instance.instance_arn,
                self.aws_client_factory,
                parsed_flows,
                self.config,
            )
            entries = discovery.entry_points
            # Keep what discovery had to drop: an entry whose flow is missing
            # or unparseable never reaches the map, and the empty-map
            # explanation has to say so rather than claim nothing exists.
            limitations = getattr(self, "_journey_entry_limitations", None)
            if limitations is None:
                limitations = self._journey_entry_limitations = {}
            limitations[instance.instance_id] = list(discovery.limitations)
        except Exception as e:  # noqa: BLE001
            self.logger.warning(
                "Journey map entry discovery failed for %s: %s", instance.display_name, e
            )
            entries = []
            limitations = getattr(self, "_journey_entry_limitations", None)
            if limitations is None:
                limitations = self._journey_entry_limitations = {}
            limitations[instance.instance_id] = [f"entry discovery failed: {e}"]
        cache[instance.instance_id] = entries
        return entries

    def _enrich_journey_resource_details(
        self,
        graph: ContactFlowGraph,
        instance_id: str,
        lex_bot_cache: Dict[str, Optional[Dict[str, Any]]],
        lex_alias_cache: Dict[Tuple[str, str], Optional[Dict[str, Any]]],
        q_assistant_cache: Dict[str, Optional[Dict[str, Any]]],
        queue_cache: Dict[Tuple[str, str], Optional[Dict[str, Any]]],
    ) -> None:
        """Resolve optional reader-facing names without coupling rendering to AWS."""
        for action in graph.actions.values():
            if action.action_type in ("ConnectToLexBot", "ConnectParticipantWithLexBot"):
                details = self._resolve_journey_lex_details(
                    action.parameters,
                    lex_bot_cache,
                    lex_alias_cache,
                )
                if details:
                    action.resource_details["ai"] = details
            elif action.action_type == "CreateWisdomSession":
                details = self._resolve_journey_q_assistant_details(
                    action.parameters,
                    q_assistant_cache,
                )
                if details:
                    action.resource_details["q_connect_assistant"] = details
            elif action.action_type in (
                "UpdateContactTargetQueue",
                "TransferToQueue",
                "TransferContactToQueue",
            ):
                details = self._resolve_journey_queue_details(
                    instance_id,
                    action.parameters,
                    queue_cache,
                )
                if details:
                    action.resource_details["queue"] = details

    def _resolve_journey_lex_details(
        self,
        params: Dict[str, Any],
        bot_cache: Dict[str, Optional[Dict[str, Any]]],
        alias_cache: Dict[Tuple[str, str], Optional[Dict[str, Any]]],
    ) -> Dict[str, str]:
        """Resolve Lex V2 names, retaining useful parameter-derived fallbacks."""
        nested = params.get("LexV2Bot") if isinstance(params, dict) else None
        if not isinstance(nested, dict):
            name = params.get("BotName") if isinstance(params, dict) else None
            alias = None
            if isinstance(params, dict):
                alias = params.get("BotAlias") or params.get("Alias")
            details = {
                "technology": "Amazon Lex",
                "identity": str(name or "Configured Lex bot"),
                "subtype": "V1 bot",
            }
            if alias:
                details["alias"] = str(alias)
            return details

        bot_id, alias_id = self._lex_v2_ids(nested)
        parameter_name = nested.get("Name") or nested.get("BotName")
        parameter_alias = nested.get("AliasName") or nested.get("BotAlias")
        details = {
            "technology": "Amazon Lex",
            "identity": str(parameter_name or "Configured Lex V2 bot"),
            "subtype": "V2 bot",
        }
        if parameter_alias:
            details["alias"] = str(parameter_alias)

        if bot_id:
            if bot_id not in bot_cache:
                try:
                    bot_cache[bot_id] = self.aws_client_factory.describe_lex_v2_bot_resilient(
                        bot_id
                    )
                except Exception as exc:  # noqa: BLE001
                    bot_cache[bot_id] = None
                    self.logger.debug("Lex V2 bot identity lookup failed for %s: %s", bot_id, exc)
            bot = bot_cache.get(bot_id) or {}
            name = bot.get("botName")
            if isinstance(name, str) and name.strip():
                details["identity"] = name.strip()

        if bot_id and alias_id:
            cache_key = (bot_id, alias_id)
            if cache_key not in alias_cache:
                try:
                    alias_cache[cache_key] = (
                        self.aws_client_factory.describe_lex_v2_bot_alias_resilient(
                            bot_id,
                            alias_id,
                        )
                    )
                except Exception as exc:  # noqa: BLE001
                    alias_cache[cache_key] = None
                    self.logger.debug(
                        "Lex V2 alias identity lookup failed for %s/%s: %s",
                        bot_id,
                        alias_id,
                        exc,
                    )
            alias = alias_cache.get(cache_key) or {}
            alias_name = alias.get("botAliasName")
            if isinstance(alias_name, str) and alias_name.strip():
                details["alias"] = alias_name.strip()
        return details

    def _resolve_journey_q_assistant_details(
        self,
        params: Dict[str, Any],
        assistant_cache: Dict[str, Optional[Dict[str, Any]]],
    ) -> Dict[str, str]:
        """Resolve the Connect AI agent assistant used by a Wisdom session."""
        arn = params.get("WisdomAssistantArn") if isinstance(params, dict) else None
        if not isinstance(arn, str) or not arn.strip():
            return {"technology": "Connect AI agents"}
        assistant_id = arn.rsplit("/", 1)[-1]
        details = {
            "technology": "Connect AI agents",
            "identity": "Configured assistant",
        }
        if assistant_id not in assistant_cache:
            try:
                assistant_cache[assistant_id] = (
                    self.aws_client_factory.get_qconnect_assistant_resilient(assistant_id)
                )
            except Exception as exc:  # noqa: BLE001
                assistant_cache[assistant_id] = None
                self.logger.debug(
                    "Connect AI agent assistant lookup failed for %s: %s",
                    assistant_id,
                    exc,
                )
        response = assistant_cache.get(assistant_id) or {}
        assistant = response.get("assistant") or {}
        name = assistant.get("name")
        if isinstance(name, str) and name.strip():
            details["identity"] = name.strip()
        assistant_type = assistant.get("type")
        if isinstance(assistant_type, str) and assistant_type.strip():
            details["subtype"] = assistant_type.replace("_", " ").title()
        return details

    def _resolve_journey_queue_details(
        self,
        instance_id: str,
        params: Dict[str, Any],
        queue_cache: Dict[Tuple[str, str], Optional[Dict[str, Any]]],
    ) -> Dict[str, str]:
        """Resolve a queue name while keeping queue IDs out of reader-facing output."""
        queue_ref: Any = params.get("QueueId") if isinstance(params, dict) else None
        nested = params.get("Queue") if isinstance(params, dict) else None
        if not queue_ref and isinstance(nested, dict):
            queue_ref = nested.get("Arn") or nested.get("Id")
        if not isinstance(queue_ref, str) or not queue_ref.strip():
            return {}
        queue_ref = queue_ref.strip()
        if queue_ref.startswith("$"):
            return {"identity": "Queue selected from contact data", "selection": "dynamic"}

        queue_id = queue_ref.rsplit("/", 1)[-1]
        try:
            uuid.UUID(queue_id)
        except (ValueError, AttributeError):
            return {"identity": "Configured queue"}

        cache_key = (instance_id, queue_id)
        if cache_key not in queue_cache:
            try:
                queue_cache[cache_key] = self.aws_client_factory.describe_queue_resilient(
                    instance_id,
                    queue_id,
                )
            except Exception as exc:  # noqa: BLE001
                queue_cache[cache_key] = None
                self.logger.debug("Queue identity lookup failed for %s: %s", queue_id, exc)

        response = queue_cache.get(cache_key) or {}
        queue = response.get("Queue") or {}
        name = queue.get("Name")
        if isinstance(name, str) and name.strip():
            return {"identity": name.strip(), "selection": "configured"}
        return {"identity": "Configured queue", "selection": "configured"}

    @staticmethod
    def _lex_v2_ids(params: Dict[str, Any]) -> Tuple[str, str]:
        """Extract bot and alias IDs from a Lex V2 parameter object."""
        bot_id = params.get("BotId") or params.get("botId") or ""
        alias_id = params.get("BotAliasId") or params.get("botAliasId") or ""
        alias_arn = params.get("AliasArn") or params.get("AliasArnV2")
        if isinstance(alias_arn, str) and "bot-alias/" in alias_arn:
            parts = alias_arn.split("bot-alias/", 1)[1].split("/")
            if parts:
                bot_id = bot_id or parts[0]
            if len(parts) > 1:
                alias_id = alias_id or parts[1]
        return str(bot_id), str(alias_id)

    def _list_phone_numbers_for_instance(self, instance: ConnectInstance) -> List[Dict[str, Any]]:
        """
        Paginate ``connect:ListPhoneNumbersV2`` for one instance and
        return every claimed number (raw API dicts).

        Raises :class:`_AccessDeniedListingPhoneNumbers` if the API
        rejects the request as unauthorized so the caller can bucket it
        into a specific empty-state reason. Any other exception
        propagates.
        """
        factory = self.aws_client_factory
        all_numbers: List[Dict[str, Any]] = []
        next_token: Optional[str] = None
        for _ in range(20):  # Bounded page pull — 20 * 100 = 2000 numbers
            kwargs: Dict[str, Any] = {
                "TargetArn": instance.instance_arn,
                "MaxResults": 100,
            }
            if next_token:
                kwargs["NextToken"] = next_token
            try:
                resp = factory.call_api_with_resilience(
                    factory.get_connect_client(),
                    "list_phone_numbers_v2",
                    "connect",
                    **kwargs,
                )
            except Exception as e:  # noqa: BLE001
                if factory.is_access_denied(e):
                    raise _AccessDeniedListingPhoneNumbers() from e
                raise
            batch = resp.get("ListPhoneNumbersSummaryList") or []
            all_numbers.extend(batch)
            next_token = resp.get("NextToken")
            if not next_token:
                break
        return all_numbers

    def _list_flow_associations_for_instance(self, instance: ConnectInstance) -> Dict[str, str]:
        """
        Return phone number ARN -> contact flow ID for one instance.

        This is the API that actually reflects the Connect console's
        "Contact flow / IVR" field on a phone number — see the
        ``_compute_journey_map`` docstring for why ``ListPhoneNumbersV2``'s
        ``TargetArn`` cannot be used for this.

        Delegates to ``journey.topology.list_voice_flow_associations``, the
        single implementation shared with the journey pipeline (which
        explains why only ``VOICE_PHONE_NUMBER`` is queried). The error
        policy is this caller's own: access denied raises
        :class:`_AccessDeniedListingFlowAssociations` so the caller can
        bucket it into a specific empty-state reason; any other exception
        propagates.
        """
        from .journey.topology import list_voice_flow_associations

        factory = self.aws_client_factory
        try:
            return list_voice_flow_associations(instance.instance_id, factory)
        except Exception as e:  # noqa: BLE001
            if factory.is_access_denied(e):
                raise _AccessDeniedListingFlowAssociations() from e
            raise

    @staticmethod
    def _dropped_entry_sentence(entry_limitations: Optional[List[str]]) -> str:
        """Name the entries discovery dropped, so the empty-map explanation
        never claims no entry point exists when one was found and skipped."""
        if not entry_limitations:
            return ""
        shown = entry_limitations[:3]
        dropped = "; ".join(shown)
        if len(entry_limitations) > len(shown):
            dropped += f"; and {len(entry_limitations) - len(shown)} more"
        return (
            " Entry discovery also dropped entry points whose contact flow is "
            f"unavailable or unparseable: {dropped}."
        )

    def _diagnose_empty_journey_map(
        self,
        list_denied_permission: Optional[str],
        list_error_first: Optional[str],
        instances_seen_numbers: int,
        instances_with_entry_targets: int,
        numbers_bound_to_non_flow: int,
        entry_limitations: Optional[List[str]] = None,
    ) -> Dict[str, str]:
        """Pick a plain-English explanation for an empty Journey Map."""
        dropped = self._dropped_entry_sentence(entry_limitations)
        if instances_with_entry_targets > 0 and (
            list_denied_permission is not None or list_error_first is not None
        ):
            extra = (
                f" Additionally, `{list_denied_permission}` was denied while discovering voice entries."
                if list_denied_permission is not None
                else f" Additionally, voice entry discovery failed: {list_error_first}"
            )
            return {
                "reason": "no_renderable_flows",
                "message": (
                    "Entry targets were discovered, but none of their contact "
                    "flows could be rendered into a journey map." + extra + dropped
                ),
                "hint": (
                    "Verify the assessing role can read contact flow content "
                    "(for example `connect:DescribeContactFlow`) and address "
                    "any voice discovery errors above, then re-run."
                ),
            }
        if list_denied_permission is not None:
            # Non-voice entry points are processed after a voice failure, so
            # the permission is not necessarily the whole story: an email or
            # SMS entry whose flow cannot be read leaves the map empty too.
            not_only = (
                " Granting it is not the only possible fix: the entry points named "
                "below were dropped because their flow could not be read, so the map "
                "can stay empty for that reason as well."
                if dropped
                else ""
            )
            return {
                "reason": "list_phone_numbers_denied",
                "message": (
                    "The Customer Journey Map starts from your entry "
                    "points, including the flow each DID or toll-free "
                    "number terminates on. The tool couldn't list phone "
                    "numbers or their flow assignments on your "
                    f"instance because `{list_denied_permission}` "
                    "isn't permitted for the assessing IAM role."
                    + not_only
                    + dropped
                ),
                "hint": (
                    f"Grant `{list_denied_permission}` to the role, "
                    "then re-run. The Journey Map will populate "
                    "automatically."
                ),
            }
        if list_error_first is not None:
            return {
                "reason": "list_phone_numbers_error",
                "message": (
                    "The Customer Journey Map starts from your entry "
                    "points, including phone numbers, and the tool hit "
                    "an error listing phone numbers on every instance."
                ),
                "hint": ("First error observed: " + list_error_first),
            }
        if instances_with_entry_targets == 0:
            if instances_seen_numbers == 0:
                return {
                    "reason": "no_phone_numbers_claimed",
                    "message": (
                        "No inbound phone numbers (DID or toll-free) are "
                        "claimed on any of the discovered Connect "
                        "instances, and no other entry points (SMS, "
                        "WhatsApp, email, or observed chat or task flows) "
                        "were found that the tool could render. Entry "
                        "points only count here when the content of the "
                        "flow they target can be read, so one whose flow "
                        "is unreadable or unparseable will not appear. The "
                        "Journey Map needs at least one entry point "
                        "pointing at a contact flow to have something to "
                        "walk through." + dropped
                    ),
                    "hint": (
                        "Claim a number in the Connect console (Channels -> "
                        "Phone numbers -> Claim a number), or associate an "
                        "SMS, WhatsApp, or email entry point with a contact "
                        "flow, then re-run."
                    ),
                }
            return {
                "reason": "numbers_do_not_target_flows",
                "message": (
                    f"Every phone number the tool found "
                    f"({numbers_bound_to_non_flow} total) is pointed "
                    "somewhere other than a contact flow — a queue, "
                    "an agent, or unassigned. The Journey Map only "
                    "renders flows, so there's nothing to draw." + dropped
                ),
                "hint": (
                    "In the Connect console, edit each inbound number "
                    "you want visualized (Channels -> Phone numbers) "
                    "and change 'Contact flow / IVR' to the flow the "
                    "caller should land in."
                ),
            }
        # Entry points exist and target flows, but every render was skipped
        # (empty flow content, parse errors on every entry). This is
        # unusual — surface as a generic message.
        return {
            "reason": "no_renderable_flows",
            "message": (
                "Entry points on this instance target contact flows, "
                "but every targeted flow either has no readable content "
                "or produced an empty diagram. This is almost always a "
                "permissions or data-shape issue." + dropped
            ),
            "hint": (
                "Confirm `connect:DescribeContactFlow` is granted for "
                "the flows those entry points target, and re-run."
            ),
        }

    def _generate_summary(self, findings: List[Finding]) -> AssessmentSummary:
        total_checks = len(findings)
        journey_findings = sum(
            1 for finding in findings if self.check_registry.is_journey_control(finding.check_id)
        )
        registered_checks = total_checks - journey_findings
        passed_checks = sum(1 for f in findings if f.status == CheckStatus.PASS)
        failed_checks = sum(1 for f in findings if f.status == CheckStatus.FAIL)
        error_checks = sum(1 for f in findings if f.status == CheckStatus.ERROR)
        skipped_checks = sum(1 for f in findings if f.status == CheckStatus.SKIPPED)
        not_applicable_checks = sum(1 for f in findings if f.status == CheckStatus.NOT_APPLICABLE)

        classification_counts = count_finding_classifications(findings)
        scored_control_numerator, scored_control_denominator = compute_scored_control_counts(
            findings
        )
        scored_control_failures = classification_counts[FindingScoreClassification.SCORED_FAIL]
        unevaluated_controls = classification_counts[FindingScoreClassification.UNEVALUATED_CONTROL]
        control_failures = [finding for finding in findings if is_control_failure(finding)]

        return AssessmentSummary(
            total_checks=total_checks,
            passed_checks=passed_checks,
            failed_checks=failed_checks,
            error_checks=error_checks,
            skipped_checks=skipped_checks,
            critical_findings=sum(
                finding.severity.value == "critical" for finding in control_failures
            ),
            high_findings=sum(finding.severity.value == "high" for finding in control_failures),
            medium_findings=sum(finding.severity.value == "medium" for finding in control_failures),
            low_findings=sum(finding.severity.value == "low" for finding in control_failures),
            not_applicable_checks=not_applicable_checks,
            registered_checks=registered_checks,
            journey_findings=journey_findings,
            control_findings=sum(
                finding.disposition == FindingDisposition.CONTROL for finding in findings
            ),
            manual_review_findings=sum(
                finding.disposition == FindingDisposition.MANUAL_REVIEW for finding in findings
            ),
            informational_findings=sum(
                finding.disposition == FindingDisposition.INFORMATIONAL for finding in findings
            ),
            scored_control_passes=scored_control_numerator,
            scored_control_failures=scored_control_failures,
            unevaluated_controls=unevaluated_controls,
            not_applicable_controls=sum(
                finding.disposition == FindingDisposition.CONTROL
                and finding.status == CheckStatus.NOT_APPLICABLE
                for finding in findings
            ),
            scored_control_numerator=scored_control_numerator,
            scored_control_denominator=scored_control_denominator,
        )

    def _generate_metadata(self) -> AssessmentMetadata:
        execution_time = time.time() - self._start_time if self._start_time else 0.0

        # Get AWS account information from credentials if available.
        #
        # NOTE: the CLI stores the region under config["aws"]["region"] (see
        # ConfigurationManager._get_default_config / merge_cli_args_with_config),
        # not at the top level. Check both so a --region flag or config-file
        # aws.region setting actually reaches the report metadata instead of
        # falling through to the ARN-extraction fallback (or "unknown") every
        # time. account_id has the same top-level/nested split for consistency,
        # though in practice it's almost always populated from
        # validate_credentials() below.
        account_id = self.config.get("account_id") or self.config.get("aws", {}).get(
            "account_id", "unknown"
        )
        region = self.config.get("region") or self.config.get("aws", {}).get("region", "unknown")
        if not region:
            region = "unknown"
        if not account_id:
            account_id = "unknown"

        # Try to get account info from AWS if not in config
        if account_id == "unknown":
            try:
                cred_result = self.aws_client_factory.validate_credentials()
                if cred_result.is_valid and cred_result.account_id:
                    account_id = cred_result.account_id
            except Exception as e:
                self.logger.debug(f"Could not retrieve account ID: {str(e)}")

        return AssessmentMetadata(
            tool_version=self._get_tool_version(),
            execution_time_seconds=execution_time,
            aws_account_id=account_id,
            aws_region=region,
            execution_environment=self._get_execution_environment(),
            python_version=f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        )

    def _get_tool_version(self) -> str:
        """Get the tool version from package metadata."""
        try:
            from importlib.metadata import version

            return version("amazon-connect-assessment")
        except Exception:
            return "1.0.0"

    def _get_execution_environment(self) -> str:
        """Determine the execution environment with enhanced detection."""
        # Check for AWS environments first
        if "AWS_EXECUTION_ENV" in os.environ:
            if "lambda" in os.environ.get("AWS_EXECUTION_ENV", "").lower():
                return "AWS Lambda"
            else:
                return f"AWS {os.environ['AWS_EXECUTION_ENV']}"
        elif "AWS_CLOUD9_USER" in os.environ:
            return "AWS Cloud9"
        elif "CLOUDSHELL" in os.environ or "AWS_CLOUDSHELL" in os.environ:
            return "AWS CloudShell"
        elif "AWS_BATCH_JOB_ID" in os.environ:
            return "AWS Batch"
        elif "ECS_CONTAINER_METADATA_URI" in os.environ:
            return "AWS ECS"
        elif "AWS_LAMBDA_FUNCTION_NAME" in os.environ:
            return "AWS Lambda"
        else:
            # Local environment detection
            system_info = f"{platform.system()} {platform.release()}"
            if "microsoft" in platform.release().lower():
                return f"WSL ({system_info})"
            elif "Darwin" in platform.system():
                return f"macOS {platform.mac_ver()[0]}"
            else:
                return system_info

    def get_assessment_statistics(self) -> Dict[str, Any]:
        return {
            "assessment_id": self._assessment_id,
            "current_step": self._current_step,
            "total_steps": self._total_steps,
            "progress_percentage": (
                (self._current_step / self._total_steps * 100) if self._total_steps > 0 else 0
            ),
            "execution_errors_count": len(self._execution_errors),
            "execution_time_seconds": time.time() - self._start_time if self._start_time else 0,
            "analyzers_count": len(self.analyzers),
            "registered_checks_count": len(self.check_registry),
            "checkpoint_enabled": self._checkpoint_enabled,
            "checkpoint_file": self._current_checkpoint_file,
        }

    def get_execution_errors(self) -> List[str]:
        return self._execution_errors.copy()

    def clear_execution_errors(self) -> None:
        self._execution_errors.clear()

    def validate_configuration(self) -> Dict[str, Any]:
        validation_result = {
            "is_valid": True,
            "errors": [],
            "warnings": [],
            "aws_credentials": None,
            "aws_permissions": None,
        }

        try:
            # Validate AWS credentials
            cred_result = self.aws_client_factory.validate_credentials()
            validation_result["aws_credentials"] = {
                "is_valid": cred_result.is_valid,
                "source": (
                    cred_result.credential_source.value
                    if cred_result.credential_source
                    else "unknown"
                ),
                "account_id": cred_result.account_id,
                "error": cred_result.error_message,
            }

            if not cred_result.is_valid:
                validation_result["is_valid"] = False
                validation_result["errors"].append(
                    f"Invalid AWS credentials: {cred_result.error_message}"
                )

            # Validate AWS permissions
            perm_result = self.aws_client_factory.validate_permissions()
            validation_result["aws_permissions"] = {
                "is_valid": perm_result.is_valid,
                "missing_permissions": perm_result.missing_permissions,
                "tested_permissions": perm_result.tested_permissions,
                "error": perm_result.error_message,
            }

            if not perm_result.is_valid:
                validation_result["is_valid"] = False
                validation_result["errors"].append(
                    f"Missing AWS permissions: {', '.join(perm_result.missing_permissions)}"
                )

            # Validate the --instance-id target exists before any checks run.
            target_instance_id = self.config.get("aws", {}).get("instance_id")
            if target_instance_id and cred_result.is_valid:
                try:
                    summaries = self._list_instance_summaries()
                except Exception as e:
                    validation_result["warnings"].append(
                        f"Could not verify instance {target_instance_id} exists: {str(e)}"
                    )
                else:
                    if not any(s["Id"] == target_instance_id for s in summaries):
                        validation_result["is_valid"] = False
                        validation_result["errors"].append(
                            self._instance_not_found_message(target_instance_id, summaries)
                        )

            # Validate analyzers
            if not self.analyzers:
                validation_result["warnings"].append(
                    "No analyzers registered - component analysis will be limited"
                )

            # Validate the complete control plan, including Journey-only runs.
            if not self.check_registry.list_control_ids():
                validation_result["warnings"].append(
                    "No controls selected - assessment will not generate findings"
                )

            # Validate checkpoint directory
            if self._checkpoint_enabled:
                try:
                    os.makedirs(self.checkpoint_dir, exist_ok=True)
                    if not os.access(self.checkpoint_dir, os.W_OK):
                        validation_result["warnings"].append(
                            f"Checkpoint directory not writable: {self.checkpoint_dir}"
                        )
                except Exception as e:
                    validation_result["warnings"].append(f"Checkpoint directory issue: {str(e)}")

        except Exception as e:
            validation_result["is_valid"] = False
            validation_result["errors"].append(f"Configuration validation failed: {str(e)}")

        return validation_result
