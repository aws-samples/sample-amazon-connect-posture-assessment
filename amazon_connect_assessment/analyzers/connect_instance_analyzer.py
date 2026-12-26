"""
Connect Instance Analyzer for Amazon Connect Assessment Tool.

This module provides functionality to discover and analyze Amazon Connect instances
across an AWS account, extracting basic instance configuration and metadata.
"""

import logging
from typing import Any, Dict, List

from ..models import ConnectInstance, UserInventory
from .base import BaseAnalyzer


class ConnectInstanceAnalyzer(BaseAnalyzer):
    """
    Analyzer for discovering and analyzing Amazon Connect instances.

    Discovers all Connect instances in the target AWS account and extracts
    their basic configuration information including instance settings,
    service roles, and operational status.
    """

    def __init__(
        self,
        aws_client_factory,
        config: Dict[str, Any] = None,
        *,
        discover_users: bool = False,
    ):
        """
        Initialize the Connect Instance Analyzer.

        Args:
            aws_client_factory: AWSClientFactory instance for AWS service clients
            config: Optional configuration dictionary for analyzer behavior
            discover_users: Collect assignments for selected cost and security checks
        """
        super().__init__(aws_client_factory, config)
        self.logger = logging.getLogger("analyzer.ConnectInstanceAnalyzer")
        self.discover_users = discover_users

    def discover_instances(self) -> List[ConnectInstance]:
        """
        Discover all Amazon Connect instances in the AWS account.

        Returns:
            List[ConnectInstance]: List of discovered Connect instances

        Raises:
            Exception: If instance discovery fails
        """
        instances = []

        try:
            self.logger.info("Starting Connect instance discovery")

            # List all Connect instances
            for page in self.paginate_api_resilient(
                self.connect_client,
                "list_instances",
                "connect",
            ):
                instance_summaries = page.get("InstanceSummaryList", [])

                for instance_summary in instance_summaries:
                    try:
                        instance = self._create_instance_from_summary(instance_summary)
                        instances.append(instance)
                        self.logger.info(
                            f"Discovered Connect instance: {instance.instance_id} "
                            f"({instance.instance_alias or 'No alias'})"
                        )
                    except Exception as e:
                        self.logger.error(
                            f"Failed to process instance {instance_summary.get('Id', 'unknown')}: {str(e)}"
                        )
                        raise

            self.logger.info(f"Discovered {len(instances)} Connect instances")
            return instances

        except Exception as e:
            error_msg = f"Failed to discover Connect instances: {str(e)}"
            self.logger.error(error_msg)
            raise Exception(error_msg) from e

    def _create_instance_from_summary(self, instance_summary: Dict[str, Any]) -> ConnectInstance:
        """
        Create a ConnectInstance object from instance summary data.

        Args:
            instance_summary: Instance summary from list_instances API

        Returns:
            ConnectInstance: Basic instance object with summary data
        """
        instance_id = instance_summary["Id"]
        instance_arn = instance_summary["Arn"]
        instance_alias = instance_summary.get("InstanceAlias")
        service_role = instance_summary.get("ServiceRole")
        status = instance_summary.get("InstanceStatus")

        # Get detailed instance information
        detailed_info = self._get_instance_details(instance_id)

        return ConnectInstance(
            instance_id=instance_id,
            instance_arn=instance_arn,
            instance_alias=instance_alias,
            service_role=service_role,
            status=status,
            # No default: an unobserved identity type must stay None so checks
            # can report it as not evaluated, rather than as Connect-managed.
            identity_management_type=detailed_info.get("identity_management_type"),
            # An unreturned flag stays None (unknown); coercing it to False would
            # make outbound checks report "disabled" instead of "not evaluated".
            inbound_calls_enabled=detailed_info.get("inbound_calls_enabled"),
            outbound_calls_enabled=detailed_info.get("outbound_calls_enabled"),
        )

    def _get_instance_details(self, instance_id: str) -> Dict[str, Any]:
        """
        Get detailed information about a Connect instance.

        Args:
            instance_id: The Connect instance ID

        Returns:
            Dict[str, Any]: Detailed instance information
        """
        try:
            response = self.describe_connect_instance_resilient(instance_id)
            instance_details = response.get("Instance", {})

            return {
                "identity_management_type": instance_details.get("IdentityManagementType"),
                # None when not returned, so callers never mistake a missing
                # flag for an observed False (see analyze()).
                "inbound_calls_enabled": instance_details.get("InboundCallsEnabled"),
                "outbound_calls_enabled": instance_details.get("OutboundCallsEnabled"),
            }

        except Exception as e:
            self.logger.warning(f"Failed to get detailed info for instance {instance_id}: {str(e)}")
            raise

    def analyze(self, instance: ConnectInstance) -> ConnectInstance:
        """
        Analyze a Connect instance and populate additional metadata.

        This method enriches the instance object with additional configuration
        details that may not be available during initial discovery.

        Args:
            instance: ConnectInstance object to analyze

        Returns:
            ConnectInstance: Updated instance with additional analysis data
        """
        try:
            self.logger.debug(f"Analyzing instance {instance.instance_id}")

            if self.discover_users:
                instance.user_inventory = self._discover_users(instance.instance_id)

            # Refresh instance details to ensure we have the latest information
            detailed_info = self._get_instance_details(instance.instance_id)

            # Update instance with any additional details
            # Never let a missing value clobber one the engine already observed.
            instance.identity_management_type = (
                detailed_info.get("identity_management_type") or instance.identity_management_type
            )
            # A missing flag must not overwrite one already observed: the
            # outbound-calling and toll-fraud checks read these.
            for field_name in ("inbound_calls_enabled", "outbound_calls_enabled"):
                value = detailed_info.get(field_name)
                if value is not None:
                    setattr(instance, field_name, value)

            self.logger.debug(f"Instance analysis completed for {instance.instance_id}")
            return instance

        except Exception as e:
            self.logger.error(f"Failed to analyze instance {instance.instance_id}: {str(e)}")
            raise

    def _discover_users(self, instance_id: str) -> UserInventory:
        assignments: Dict[str, tuple[str | None, int | None]] = {}
        try:
            for page in self.paginate_api_resilient(
                self.connect_client,
                "search_users",
                "connect",
                InstanceId=instance_id,
                MaxResults=500,
            ):
                for user in page.get("Users") or []:
                    profile_ids = user.get("SecurityProfileIds")
                    assignments[user["Id"]] = (
                        user.get("RoutingProfileId"),
                        len(profile_ids) if isinstance(profile_ids, list) else None,
                    )
        except Exception as error:
            if self.aws_client_factory.is_access_denied(error):
                return UserInventory(error="access_denied")
            self.logger.warning("User inventory unavailable for instance %s", instance_id)
            return UserInventory(error="incomplete")

        unprofiled_users = [
            user_id for user_id, (_, profile_count) in assignments.items() if profile_count == 0
        ]
        return UserInventory(
            routing_profile_ids=[routing_profile for routing_profile, _ in assignments.values()],
            unprofiled_user_count=len(unprofiled_users),
            unprofiled_user_ids=unprofiled_users[:10],
            security_profiles_complete=all(count is not None for _, count in assignments.values()),
        )

    def get_instance_summary(self, instance: ConnectInstance) -> Dict[str, Any]:
        """
        Generate a summary of instance configuration.

        Args:
            instance: ConnectInstance to summarize

        Returns:
            Dict[str, Any]: Summary information about the instance
        """
        return {
            "instance_id": instance.instance_id,
            "instance_alias": instance.instance_alias,
            "identity_management_type": instance.identity_management_type,
            "inbound_calls_enabled": instance.inbound_calls_enabled,
            "outbound_calls_enabled": instance.outbound_calls_enabled,
            "status": instance.status,
            "service_role": instance.service_role,
            "component_counts": {
                "contact_flows": len(instance.contact_flows),
                "queues": len(instance.queues),
                "routing_profiles": len(instance.routing_profiles),
                "users": len(instance.users),
                "security_profiles": len(instance.security_profiles),
                "integrations": len(instance.integrations),
            },
        }
