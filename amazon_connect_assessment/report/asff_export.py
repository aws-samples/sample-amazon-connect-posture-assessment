"""
AWS Security Finding Format (ASFF) export for Security Hub CSPM integration.

Converts assessment findings into ASFF-compliant JSON that can be imported
into AWS Security Hub CSPM via BatchImportFindings.
"""

import json
import os
from datetime import datetime, timezone
from functools import cache
from hashlib import sha256
from typing import Any, Dict, Optional

from botocore.exceptions import UnknownRegionError
from botocore.session import get_session

from ..models import AssessmentResult, CheckStatus, Finding, Pillar, Severity, to_utc
from ..report_generator import ReportGenerator, _private_opener
from ..score_policy import is_control_failure

# ASFF severity label mapping
_SEVERITY_MAP = {
    Severity.CRITICAL: {"Label": "CRITICAL", "Normalized": 90},
    Severity.HIGH: {"Label": "HIGH", "Normalized": 70},
    Severity.MEDIUM: {"Label": "MEDIUM", "Normalized": 40},
    Severity.LOW: {"Label": "LOW", "Normalized": 10},
}

# ASFF compliance status mapping. NOT_APPLICABLE findings are dropped
# entirely before mapping (see ``export_asff``), so no entry is needed here.
_STATUS_MAP = {
    CheckStatus.PASS: "PASSED",
    CheckStatus.FAIL: "FAILED",
    CheckStatus.ERROR: "NOT_AVAILABLE",
    CheckStatus.SKIPPED: "NOT_AVAILABLE",
}

# Pillar to ASFF type mapping
_TYPE_PREFIX = "Software and Configuration Checks/AWS Well-Architected"
_PILLAR_TYPE_MAP = {
    Pillar.SECURITY: f"{_TYPE_PREFIX}/Security",
    Pillar.RELIABILITY: f"{_TYPE_PREFIX}/Reliability",
    Pillar.COST_OPTIMIZATION: f"{_TYPE_PREFIX}/Cost Optimization",
    Pillar.OPERATIONAL_EXCELLENCE: f"{_TYPE_PREFIX}/Operational Excellence",
    Pillar.PERFORMANCE_EFFICIENCY: f"{_TYPE_PREFIX}/Performance Efficiency",
}

# ASFF field length limits (BatchImportFindings rejects the whole finding
# if any of these are exceeded). Finding descriptions and remediation text
# in this tool are markdown-authored and can run well past these limits —
# without truncation, BatchImportFindings would reject the finding outright
# rather than importing a truncated-but-usable version of it.
_MAX_TITLE_LENGTH = 256
_MAX_DESCRIPTION_LENGTH = 1024
_MAX_REMEDIATION_TEXT_LENGTH = 512
_MAX_PRODUCT_FIELD_LENGTH = 512
_MAX_FINDING_ID_LENGTH = 512
_INVALID_REGION_MESSAGE = "ASFF export requires a valid AWS Region. Set --region and rerun."


def _truncate(text: str, max_length: int) -> str:
    """Truncate ``text`` to fit an ASFF field length limit, with an ellipsis marker."""
    if not text:
        return text
    if len(text) <= max_length:
        return text
    marker = "... [truncated]"
    return text[: max_length - len(marker)] + marker


_ASFF_LEGACY_ID_ALIASES = {
    "sec-flow-auth-001": "journey-sec-001",
    "cost-containment-001": "journey-cost-001",
}
_ASFF_CANONICAL_CHECK_ALIASES = {
    legacy_id: canonical_id for canonical_id, legacy_id in _ASFF_LEGACY_ID_ALIASES.items()
}


def _asff_check_identity(check_id: str) -> tuple[str, str]:
    """Return canonical field identity and stable legacy provider identity."""
    canonical_id = _ASFF_CANONICAL_CHECK_ALIASES.get(check_id, check_id)
    provider_id = _ASFF_LEGACY_ID_ALIASES.get(canonical_id, canonical_id)
    return canonical_id, provider_id


@cache
def _partition_for_region(region: str) -> str:
    if not isinstance(region, str) or not region:
        raise ValueError(_INVALID_REGION_MESSAGE)
    try:
        return get_session().get_partition_for_region(region)
    except UnknownRegionError as exc:
        raise ValueError(_INVALID_REGION_MESSAGE) from exc


def _bounded_finding_id(identity: str) -> str:
    if len(identity) <= _MAX_FINDING_ID_LENGTH:
        return identity
    return f"sha256/{sha256(identity.encode('utf-8')).hexdigest()}"


def _resource_identifies_instance(resource_id: str, instance_id: str) -> bool:
    if resource_id == instance_id or resource_id.startswith(f"{instance_id}/"):
        return True
    arn = resource_id.split(":", 5)
    if len(arn) != 6 or arn[0] != "arn" or arn[2] != "connect":
        return False
    instance_resource = f"instance/{instance_id}"
    return arn[5] == instance_resource or arn[5].startswith(f"{instance_resource}/")


def finding_to_asff(
    finding: Finding,
    account_id: str,
    region: str,
    generator_id: str = "amazon-connect-assessment",
) -> Dict[str, Any]:
    """Convert a single Finding to an ASFF-compliant dict."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    finding_timestamp = to_utc(finding.timestamp).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    severity_info = _SEVERITY_MAP.get(finding.severity, {"Label": "INFORMATIONAL", "Normalized": 0})

    methodology = finding.methodology
    canonical_check_id, provider_check_id = _asff_check_identity(finding.check_id)
    finding_id = f"{generator_id}/{provider_check_id}/{finding.resource_id}"
    if finding.instance_id and not _resource_identifies_instance(
        finding.resource_id, finding.instance_id
    ):
        finding_id = f"{finding_id}#instance={finding.instance_id}"
    product_fields = {
        "amazon-connect-assessment/check-id": canonical_check_id,
        "amazon-connect-assessment/disposition": finding.disposition.value,
    }
    if finding.instance_id:
        product_fields["amazon-connect-assessment/instance-id"] = _truncate(
            finding.instance_id, _MAX_PRODUCT_FIELD_LENGTH
        )
    if methodology:
        methodology_fields = {
            "reason": methodology.reason,
            "evidence-source": methodology.evidence_source,
            "proof-limitations": methodology.proof_limitations,
            "developer-admin-meaning": methodology.developer_admin_meaning,
            "verification-criteria": methodology.verification_criteria,
            "responsible-function": methodology.responsible_function,
            "primary-lens-reference": methodology.primary_lens_reference,
        }
        for field_name, value in methodology_fields.items():
            if value:
                product_fields[f"amazon-connect-assessment/{field_name}"] = _truncate(
                    value, _MAX_PRODUCT_FIELD_LENGTH
                )

    return {
        "SchemaVersion": "2018-10-08",
        "Id": _bounded_finding_id(finding_id),
        "ProductArn": (
            f"arn:{_partition_for_region(region)}:securityhub:"
            f"{region}:{account_id}:product/{account_id}/default"
        ),
        "GeneratorId": generator_id,
        "ProductFields": product_fields,
        "AwsAccountId": account_id,
        "Types": [_PILLAR_TYPE_MAP.get(finding.pillar, _TYPE_PREFIX)],
        "CreatedAt": finding_timestamp,
        "UpdatedAt": now,
        "Severity": severity_info,
        "Title": _truncate(finding.check_name, _MAX_TITLE_LENGTH),
        "Description": _truncate(finding.description, _MAX_DESCRIPTION_LENGTH),
        "Remediation": {
            "Recommendation": {
                "Text": _truncate(finding.remediation, _MAX_REMEDIATION_TEXT_LENGTH),
            }
        },
        "Resources": [
            {
                # ASFF requires Resources[].Type to be one of a fixed enum
                # of resource types Security Hub CSPM recognizes (AwsEc2Instance,
                # AwsS3Bucket, AwsIamRole, etc — see the ASFF resource type
                # reference). "AwsConnect<resource_type>" is not a member of
                # that enum for ANY value of resource_type (there is no
                # "AwsConnectInstance"/"AwsConnectContactFlow" in the ASFF
                # spec), so BatchImportFindings would reject every finding
                # this export produces with a schema validation error. Use
                # the generic "Other" type, which is a real enum member,
                # and preserve the specific Connect resource type/id as
                # resource Details/Tags instead so the information isn't
                # lost — just moved somewhere ASFF actually allows it.
                "Type": "Other",
                "Id": finding.resource_id,
                "Region": region,
                "Tags": {"ConnectResourceType": finding.resource_type},
            }
        ],
        "Compliance": {
            "Status": _STATUS_MAP.get(finding.status, "NOT_AVAILABLE"),
        },
        "RecordState": "ACTIVE",
        "Workflow": {"Status": "NEW"},
    }


def export_asff(
    result: AssessmentResult,
    output_dir: str,
    filename_template: Optional[str] = None,
) -> str:
    """
    Export assessment results as ASFF JSON (one file, array of findings).

    Args:
        result: Assessment result to export.
        output_dir: Directory to save the report.
        filename_template: Optional filename template with assessment
            placeholders.

    Returns the path to the generated file.
    """
    findings_asff = [
        finding_to_asff(finding, account_id=result.account_id, region=result.region)
        for finding in result.findings
        if is_control_failure(finding)
    ]
    template = filename_template or "connect_assessment_{timestamp}_{account_id}"
    filename = ReportGenerator._generate_filename(template, result, "asff")
    filepath = os.path.join(output_dir, filename)

    os.makedirs(output_dir, exist_ok=True)
    with open(filepath, "w", encoding="utf-8", opener=_private_opener) as f:
        json.dump({"Findings": findings_asff}, f, indent=2)

    return filepath
