"""
Tests for IntegrationAnalyzer, focused on the S3 integration discovery fix.

Regression: _analyze_s3_integrations() called
connect_client.describe_instance_storage_config(InstanceId=..., ResourceType=...)
without an AssociationId — but DescribeInstanceStorageConfig requires
AssociationId as part of its input shape (it describes ONE specific storage
config, not "all configs of this resource type"). Since no AssociationId
was ever known at this point, the call always raised, got caught by a
bare `except Exception` treating it as "no storage config exists", and S3
integration discovery silently returned an empty list regardless of what
was actually configured.

The fix switches to ListInstanceStorageConfigs (InstanceId + ResourceType
only, no AssociationId needed) — the correct discovery-shaped API — and
checks every resource type supported by that API.
"""

from unittest.mock import Mock, call

import pytest

from amazon_connect_assessment.analyzers.integration_analyzer import IntegrationAnalyzer
from amazon_connect_assessment.models import ConnectInstance


def _factory_with_connect_client(connect_client):
    factory = Mock()
    factory.get_connect_client.return_value = connect_client
    factory.get_client.return_value = connect_client
    factory.call_api_with_resilience.side_effect = lambda client, operation, service, **kwargs: (
        getattr(client, operation)(**kwargs)
    )
    return factory


class TestS3IntegrationDiscovery:
    def test_uses_list_instance_storage_configs_not_describe(self):
        connect_client = Mock()
        connect_client.list_instance_storage_configs.return_value = {"StorageConfigs": []}

        analyzer = IntegrationAnalyzer(_factory_with_connect_client(connect_client))
        analyzer._analyze_s3_integrations("iid-1")

        connect_client.list_instance_storage_configs.assert_called()
        connect_client.describe_instance_storage_config.assert_not_called()

    def test_discovers_s3_bucket_from_call_recordings(self):
        connect_client = Mock()

        def list_configs(InstanceId, ResourceType):
            if ResourceType == "CALL_RECORDINGS":
                return {
                    "StorageConfigs": [
                        {
                            "StorageType": "S3",
                            "S3Config": {
                                "BucketName": "recordings-bucket",
                                "BucketPrefix": "recordings/",
                            },
                        }
                    ]
                }
            return {"StorageConfigs": []}

        connect_client.list_instance_storage_configs.side_effect = list_configs
        analyzer = IntegrationAnalyzer(_factory_with_connect_client(connect_client))
        # Avoid real S3 calls for bucket detail enrichment.
        analyzer._get_s3_bucket_details = Mock(return_value={})

        integrations = analyzer._analyze_s3_integrations("iid-1")

        assert len(integrations) == 1
        assert integrations[0].integration_type == "s3"
        assert integrations[0].resource_id == "recordings-bucket"

    def test_checks_multiple_resource_types(self):
        connect_client = Mock()
        seen_resource_types = []

        def list_configs(InstanceId, ResourceType):
            seen_resource_types.append(ResourceType)
            return {"StorageConfigs": []}

        connect_client.list_instance_storage_configs.side_effect = list_configs
        analyzer = IntegrationAnalyzer(_factory_with_connect_client(connect_client))
        analyzer._analyze_s3_integrations("iid-1")

        assert "CALL_RECORDINGS" in seen_resource_types
        assert "CHAT_TRANSCRIPTS" in seen_resource_types
        assert "SCHEDULED_REPORTS" in seen_resource_types
        assert "MEDIA_STREAMS" in seen_resource_types
        assert "CONTACT_TRACE_RECORDS" in seen_resource_types
        assert "AGENT_EVENTS" in seen_resource_types

    def test_discovers_s3_bucket_from_media_streams(self):
        connect_client = Mock()

        def list_configs(InstanceId, ResourceType):
            if ResourceType == "MEDIA_STREAMS":
                return {
                    "StorageConfigs": [
                        {
                            "StorageType": "S3",
                            "S3Config": {"BucketName": "media-streams-bucket"},
                        }
                    ]
                }
            return {"StorageConfigs": []}

        connect_client.list_instance_storage_configs.side_effect = list_configs
        analyzer = IntegrationAnalyzer(_factory_with_connect_client(connect_client))
        analyzer._get_s3_bucket_details = Mock(return_value={})

        integrations = analyzer._analyze_s3_integrations("iid-1")

        assert [integration.resource_id for integration in integrations] == ["media-streams-bucket"]

    def test_non_s3_storage_type_is_skipped(self):
        connect_client = Mock()
        connect_client.list_instance_storage_configs.return_value = {
            "StorageConfigs": [{"StorageType": "KINESIS_STREAM"}]
        }
        analyzer = IntegrationAnalyzer(_factory_with_connect_client(connect_client))
        integrations = analyzer._analyze_s3_integrations("iid-1")
        assert integrations == []

    def test_api_error_on_one_resource_type_is_reported(self):
        connect_client = Mock()

        def list_configs(InstanceId, ResourceType):
            if ResourceType == "CALL_RECORDINGS":
                raise Exception("boom")
            if ResourceType == "CHAT_TRANSCRIPTS":
                return {
                    "StorageConfigs": [
                        {"StorageType": "S3", "S3Config": {"BucketName": "transcripts"}}
                    ]
                }
            return {"StorageConfigs": []}

        connect_client.list_instance_storage_configs.side_effect = list_configs
        analyzer = IntegrationAnalyzer(_factory_with_connect_client(connect_client))
        analyzer._get_s3_bucket_details = Mock(return_value={})

        with pytest.raises(Exception, match="boom"):
            analyzer._analyze_s3_integrations("iid-1")

    def test_no_storage_configured_returns_empty_list(self):
        connect_client = Mock()
        connect_client.list_instance_storage_configs.return_value = {"StorageConfigs": []}
        analyzer = IntegrationAnalyzer(_factory_with_connect_client(connect_client))
        assert analyzer._analyze_s3_integrations("iid-1") == []

    def test_collects_storage_configurations_from_later_pages(self):
        client = Mock()

        def list_configs(InstanceId, ResourceType, NextToken=None):
            if ResourceType != "CALL_RECORDINGS":
                return {"StorageConfigs": []}
            if NextToken == "next":
                return {
                    "StorageConfigs": [{"StorageType": "S3", "S3Config": {"BucketName": "later"}}]
                }
            return {"StorageConfigs": [], "NextToken": "next"}

        client.list_instance_storage_configs.side_effect = list_configs
        analyzer = IntegrationAnalyzer(_factory_with_connect_client(client))
        analyzer._get_s3_bucket_details = Mock(return_value={})

        assert [item.resource_id for item in analyzer._analyze_s3_integrations("iid-1")] == [
            "later"
        ]
        assert client.list_instance_storage_configs.call_args_list[1].kwargs["NextToken"] == "next"


def test_collects_lambda_functions_from_all_pages():
    client = Mock()
    arns = [f"arn:aws:lambda:us-east-1:123456789012:function:{name}" for name in ("one", "two")]
    client.list_lambda_functions.side_effect = [
        {"LambdaFunctions": [arns[0]], "NextToken": "lambda-next"},
        {"LambdaFunctions": [arns[1]]},
    ]
    factory = _factory_with_connect_client(client)
    factory.get_lambda_function_resilient.return_value = {"Configuration": {}}

    integrations = IntegrationAnalyzer(factory)._analyze_lambda_integrations("iid-1")

    assert [integration.resource_arn for integration in integrations] == arns
    assert client.list_lambda_functions.call_args_list == [
        call(InstanceId="iid-1"),
        call(InstanceId="iid-1", NextToken="lambda-next"),
    ]


def test_collects_lex_v1_bots_from_all_pages():
    client = Mock()
    client.list_lex_bots.side_effect = [
        {"LexBots": [{"Name": "FirstBot", "LexRegion": "us-east-1"}], "NextToken": "lex-next"},
        {"LexBots": [{"Name": "SecondBot", "LexRegion": "us-west-2"}]},
    ]
    client.get_bot.return_value = {"status": "READY"}

    integrations = IntegrationAnalyzer(
        _factory_with_connect_client(client)
    )._analyze_lex_integrations("iid-1")

    assert [integration.resource_arn for integration in integrations] == [
        "arn:aws:lex:us-east-1:*:bot:FirstBot",
        "arn:aws:lex:us-west-2:*:bot:SecondBot",
    ]
    assert client.list_lex_bots.call_args_list == [
        call(InstanceId="iid-1"),
        call(InstanceId="iid-1", NextToken="lex-next"),
    ]


def test_collects_current_lex_v2_associations_from_all_pages():
    client = Mock()
    client.list_lambda_functions.return_value = {}
    client.list_lex_bots.return_value = {}
    client.list_instance_storage_configs.return_value = {}
    arn = "arn:aws:lex:us-east-1:123456789012:bot-alias/BOT123/ALIAS456"
    client.list_bots.side_effect = [
        {"LexBots": [], "NextToken": "next"},
        {"LexBots": [{"LexV2Bot": {"AliasArn": arn}}]},
    ]
    analyzer = IntegrationAnalyzer(_factory_with_connect_client(client))

    instance = ConnectInstance("iid-1", "example", None, None, None)
    result = analyzer.analyze(instance)

    assert [item.resource_arn for item in result.integrations] == [arn]
    assert not result.integration_inventory_incomplete
    client.list_bots.assert_called_with(InstanceId="iid-1", LexVersion="V2", NextToken="next")


def test_missing_lex_v2_alias_preserves_partial_integration_inventory(caplog):
    client = Mock()
    client.list_lambda_functions.return_value = {
        "LambdaFunctions": ["arn:aws:lambda:us-east-1:123456789012:function:sample"]
    }
    client.list_lex_bots.return_value = {"LexBots": [{"Name": "LegacyBot"}]}
    client.get_bot.return_value = {"status": "READY"}
    alias_prefix = "arn:aws:lex:us-east-1:123456789012:bot-alias/BOT123/"
    client.list_bots.side_effect = [
        {
            "LexBots": [{"LexV2Bot": {}}, {"LexV2Bot": {"AliasArn": alias_prefix + "first"}}],
            "NextToken": "next",
        },
        {"LexBots": [{"LexV2Bot": {"AliasArn": alias_prefix + "second"}}]},
    ]
    client.list_instance_storage_configs.side_effect = lambda **kwargs: (
        {"StorageConfigs": [{"StorageType": "S3", "S3Config": {"BucketName": "recordings"}}]}
        if kwargs["ResourceType"] == "CALL_RECORDINGS"
        else {}
    )
    factory = _factory_with_connect_client(client)
    factory.get_lambda_function_resilient.return_value = {"Configuration": {}}
    analyzer = IntegrationAnalyzer(factory)
    analyzer._get_s3_bucket_details = Mock(return_value={})

    result = analyzer.analyze(ConnectInstance("iid-1", "example", None, None, None))

    assert [item.resource_id for item in result.integrations] == [
        "sample",
        "LegacyBot",
        "first",
        "second",
        "recordings",
    ]
    assert result.integration_inventory_incomplete
    assert "connect:ListBots returned Lex V2 records without AliasArn." in caplog.text
