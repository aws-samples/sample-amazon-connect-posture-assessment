# Report Formats

The CLI writes reports to `output.directory`, which defaults to `./reports`.
Filename templates are basenames; directory separators are rejected.

All formats use the same 68-control catalog and emit canonical IDs only
(except the ASFF finding `Id`, which keeps the historical provider IDs; see
[ASFF](#asff)). Migration note: the legacy input aliases `journey-sec-001` and
`journey-cost-001` remain accepted for selection, but output uses
`sec-flow-auth-001` and `cost-containment-001`.

Generate one or more formats with:

```bash
amazon-connect-assessment \
  --region us-east-1 \
  --output-format html json csv asff
```

Regardless of filename template, the ASFF file ends in `_asff.json` (a
trailing `.json` in the template is replaced) so it does not overwrite the
full-assessment JSON report from the same run.

## Shared result model

`status` reports execution as `pass`, `fail`, `skipped`, `error`, or
`not_applicable`. `disposition` reports the methodological role as `control`,
`manual_review`, or `informational`. A failed manual-review record is a review
candidate, not proof of a failed control. An informational record is inventory
or planning context.

The posture score counts only `control` records with `pass` or `fail`. Its
numerator is passed controls. Its denominator is passed plus failed controls.
Skipped controls, errors, Not Applicable records, manual reviews, and
informational records do not enter the denominator.
The agent occupancy and after-contact-work guidance records use
`informational` disposition and `skipped` status. Their evidence gives the
historical metric and the review guidance.

When contact flow inventory collection fails, flow-dependent controls report
`skipped`. Other controls can still report outcomes supported by the evidence
they collected. The JSON report retains the analyzer error in `execution_errors`.
The flow checks listed under the [check catalog evidence contract](check-catalog.md#canonical-identity-and-evidence-contract)
report `flows_discovered`, `flows_analyzed`, `flows_unanalyzed`, and
`analysis_complete` in finding evidence. Each entry in `unanalyzed_flows`
includes a flow name, ID, and reason. A failure supported by a readable flow
can have `analysis_complete: false` when other flows were unreadable.
Excessive Agency reports `unresolved_call_sites` with the flow name, flow ID,
and action ID. `inspection_complete` is false if flow content, a Lambda target,
or a policy source could not be examined.
The external transfer review reports normalized JSONPath strings in
`dynamic_transfers` and the flow and action identifiers for unreadable
destinations in `unresolved_transfers`. The `validation_assessed` field is
false because allowlist and validation checks require review of the reachable
routes.
When the check runner catches an unhandled AWS service error, the finding's
`evidence.error_code` contains the AWS error code if the response provides one.

## HTML

HTML is a self-contained interactive report for browser review. It uses the
React/Cloudscape application maintained in `frontend/` and embeds the committed
bundle, fonts, report-data JSON, and Journey Map into one offline file. It includes:

- the scored-control numerator, denominator, and pass rate;
- separate counts for failed controls, unevaluated controls, manual-review
  candidates, informational records, and Not Applicable records;
- a visible disposition guide explaining Control, Manual review, Informational,
  execution status, and score classification;
- a report-wide instance scope that updates summary metrics, charts,
  recommendations, findings, the Journey Map, and printed output;
- summary and chart drill-down actions that apply the exact matching findings
  filters;
- disposition badges and disposition filters;
- observed evidence and remediation or review action;
- adaptive evidence records that remain readable in narrow detail panels and
  preserve complete values in print;
- complete printed descriptions, methodology, remediation or review actions,
  and evidence for every finding in the selected report scope;
- methodology sections for why the control exists, evidence source, proof
  limitations, developer/admin meaning, and verification criteria;
- the Customer Journey Map, covering entry points on every channel, when flow
  analysis is enabled. Each discovered entry point that targets a readable
  contact flow appears, including on instances with no claimed phone number or
  where the phone-number or voice flow-association lookup fails. A failed
  lookup adds a notice for the affected instance.

JSON, CSV, and print/PDF actions follow the selected report scope. The
single-instance JSON download includes scoped findings, journeys, and counts.
Assessment-wide raw data, execution errors, and the posture roadmap are available
in the **All instances** JSON download.
These in-browser exports use the report's own data shape and column set; use
`--output-format json csv` for the JSON and CSV contracts documented below.

An assessment with no discovered instances uses resolved account and Region
metadata in either execution mode. The Journey Map reports `no_instances`
or `skipped_by_config` when flow analysis was disabled.

The report distinguishes measured control failures from review candidates and
inventory. It shows **Not scored** when the denominator is zero.

### Failed-control severity index

The HTML summary shows a **Failed-control severity index**, stored as
`stats.risk_score` in the embedded report data. JSON and CSV reports don't
include it. It's an integer from 0 to 100, calculated for the selected report
scope:

```text
risk_score = min(100, floor(sum(weight of each failed control) / (failed controls × 10) × 100))
```

Only `control` records with `fail` status count: records whose
`score_classification` is `scored_fail`. Each one is weighted by severity:
Critical 10, High 7, Medium 4, Low 1. With no failed controls, the index is 0.
The summary shows it in red at 70 or above.

The index is the average severity of the failed controls, not a count of them.
Passed controls, skipped controls, errors, Not Applicable records, manual
reviews, and informational records don't enter it. As a result:

- Fixing failures doesn't lower the index unless the severity mix changes. With
  ten High failures the index is 70. With eight, it's still 70.
- Adding lower-severity failures lowers it. One Critical failure gives 100; one
  Critical plus nine Low failures gives 19.
- The number of controls assessed has no effect. One High failure gives 70
  whether 1 or 100 controls were scored.

To track progress, use the failed-control count, the severity breakdown, and
the scored-control pass rate.

## JSON

JSON is the complete machine-readable result. Top-level fields are:

| Field | Description |
|---|---|
| `assessment_id` | Unique assessment identifier. |
| `timestamp` | Assessment timestamp as an ISO 8601 UTC value. Naive input datetimes are treated as UTC; timezone-aware values are converted to UTC. |
| `account_id` | AWS account assessed. |
| `region` | AWS region assessed. |
| `summary` | Status, disposition, and scored-control totals. |
| `posture_roadmap` | Per-pillar scored-control posture keyed by pillar: `pillar`, `total_records`, `scored_control_numerator`, `scored_control_denominator`, `pass_rate`, `maturity_level`, and `improvement_actions`. |
| `instances` | Assessed Amazon Connect Customer instance metadata. |
| `findings` | Canonical control outcomes. |
| `journey_map_entries` | Entry-point and flow diagram data for the HTML map, one entry per entry point on any channel, with `channel`, `entry_type`, `entry_identifier`, and `entry_label`. Identifiers are not masked: phone, SMS, and WhatsApp numbers and email addresses appear in full. `phone_number` is empty for non-phone entries, and phone entries also carry type, country code, and description. |
| `journey_map_status` | Object with `reason` (slug), `message`, and `hint` explaining why the Journey Map is empty; `null` when entries exist or the map was not computed. The `incomplete_entry_discovery` reason indicates that an empty map cannot establish whether entry points exist. |
| `journey_map_warnings` | Per-instance notices when channel entry discovery or contact flow inventory is incomplete, or a discovered entry cannot be displayed. Each record has an `instance_id` and a `message`. Warnings can accompany a populated map. |
| `metadata` | Tool version and execution metadata. |
| `execution_errors` | Errors retained while the assessment continued. |

Each finding timestamp follows the same UTC contract. CSV timestamps are UTC
ISO 8601 values, HTML displays finding timestamps with a `UTC` suffix, ASFF uses
UTC `Z` timestamps, and generated filename timestamps use UTC
`YYYYMMDD_HHMMSS`.

Each `findings` item includes:

- `check_id`, `check_name`, `pillar` (`reliability`, `security`, `cost_optimization`,
  `operational_excellence`, or `performance_efficiency`; releases before the
  Reliability rename wrote `resilience`), `severity`, `status`, and `disposition`;
- `instance_id`, `resource_id`, and `resource_type`;
- `description`, `remediation`, `structured_remediation`, and `evidence`;
- `score_classification` and `timestamp`;
- `methodology`, containing `reason`, `evidence_source`,
  `proof_limitations`, `developer_admin_meaning`, `verification_criteria`,
  `responsible_function`, and `primary_lens_reference`.

When `security-data-001` completes user discovery, its evidence includes
`users_total`, `users_without_security_profile`, and
`user_ids_without_profile` with up to 10 unassigned Connect user IDs.

The additive `summary` fields include `total_records`, `control_findings`,
`manual_review_findings`, `informational_findings`,
`manual_review_candidates`, `scored_control_passes`,
`scored_control_failures`, `unevaluated_controls`,
`not_applicable_controls`, `manual_review_non_scoring_records`,
`informational_non_scoring_records`, `not_applicable_records`,
`scored_control_numerator`, `scored_control_denominator`, and
`scored_control_pass_rate`. The legacy status and severity counters
(`total_checks`, `passed_checks`, `failed_checks`, `error_checks`,
`skipped_checks`, `not_applicable_checks`, `critical_findings`,
`high_findings`, `medium_findings`, `low_findings`, `registered_checks`, and
`journey_findings`) remain for backward compatibility; use the
disposition-aware fields for posture reporting.

## CSV

CSV contains one row per canonical control outcome. The columns are:

`Assessment ID`, `Timestamp`, `Account ID`, `Region`, `Instance ID`,
`Instance Alias`, `Check ID`, `Check Name`, `Pillar`, `Severity`, `Status`,
`Resource Type`, `Resource ID`, `Description`, `Remediation`,
`Remediation Targets`, `Evidence`, `Disposition`, `Reason`, `Evidence Source`,
`Proof Limitations`, `Developer/Admin Meaning`, `Verification Criteria`,
`Responsible Function`, and `Primary Lens Reference`.

Journey-backed and BaseCheck outcomes use the same row shape. Journey-map
diagrams and assessment summary counts are available in JSON and HTML, not CSV.

## ASFF

ASFF is an AWS Security Hub CSPM import document. AWS Security Hub (the
OCSF-based service, distinct from Security Hub CSPM) does not accept ASFF or
custom-product findings, so import this file into Security Hub CSPM. It exports
**failed `CONTROL` records only**. Passing controls, skipped controls, errors, Not Applicable records,
manual-review candidates, and informational inventory are omitted. This avoids
presenting non-scoring review candidates as Security Hub CSPM compliance failures.

The ASFF file contains a top-level `Findings` array. If it contains findings,
pass the actual generated filename as CLI input:

```bash
aws securityhub batch-import-findings \
  --cli-input-json file://reports/connect_assessment_20260101_120000_123456789012_asff.json \
  --region us-east-1
```

Replace the example timestamp and account ID with the generated filename.
Security Hub CSPM must be enabled in the target Region, and the import must run
from the assessed account in the assessed Region: findings use that account's
default product ARN, which requires the caller's account to match `AwsAccountId`.
The importing identity needs `securityhub:BatchImportFindings`. The assessment
IAM policy (`cloudformation/AmazonConnectSelfAssessmentPolicy.yaml` and
`docs/iam-policy-template.json`) does not grant it, because the assessment
itself never writes to Security Hub CSPM; grant it separately to whoever runs
the import.
`BatchImportFindings` accepts 1–100 findings per request; split a larger ASFF
file into batches before importing it. An ASFF file with no failed controls has
an empty `Findings` array and needs no import.

When there are findings to export, the assessment result must have a Region
that the AWS SDK can resolve for the product ARN. An empty ASFF report can be
written without a Region.

ASFF uses resource type `Other`, preserves the Connect-specific resource type in
tags, and includes disposition and bounded methodology fields in
`ProductFields`. The default product ARN uses the assessed Region's AWS
partition. Local tests cover that formatting. For assessment support by
partition, see [AWS partition support](user-guide.md#aws-partition-support).

Finding IDs derive from the provider control ID and resource ID.
When the resource ID does not already identify the assessed instance, the tool
adds the instance ID to keep shared-resource findings distinct and stable across
one-instance and multi-instance runs. Existing imports for such resources,
including shared IAM roles, can have the old resource-only ID alongside the new
instance-specific ID. The tool uses a deterministic hash for IDs over 512
characters and keeps the full resource ID in `Resources`. The renamed Journey
controls retain their historical provider IDs. Journey aggregation can change
resource identity from a phone number to an instance, creating a new logical
finding.

## Diff output

`--diff BASELINE_JSON` compares the current run against a previous JSON report
and prints the result to the console. It tracks confirmed failures and
manual-review candidates independently. A matching current `PASS` resolves a
baseline failure, `FAIL` leaves it persistent, and `NOT_APPLICABLE` marks it no
longer applicable. A matching `SKIPPED` or `ERROR`, or a missing matching record,
leaves the baseline failure unverified. A current failure without a matching
baseline failure is new. Informational records are excluded. Records match by
canonical control ID and instance. For each disposition, canonical control ID,
and resource ID, `--diff` looks for instance IDs in both reports. When it finds
exactly one distinct instance ID, it assigns every matching record without an
`instance_id` to that instance for comparison. That lets a legacy failure match
a current outcome on the same instance after the resource ID changes. When
there are multiple known instances, unattributed baseline failures stay
unverified. When neither report identifies an instance, records still match by
resource ID. The diff accepts legacy control IDs.
To produce the comparison, `--diff` always writes a current JSON report to the
output directory, even when `json` is not in `--output-format`. The baseline
must be a different file from every output in the current run.
The CLI checks filenames it can resolve from configuration before starting the
assessment, then checks every resolved output before writing reports.

## Custom report shell templates

Maintainer integrations that construct `ReportGenerator(template_dir=...)` must
provide an existing directory containing `assessment_report.html`. Custom shells
use the static placeholders `@@STYLE_SRC@@`, `@@SCRIPT_SRC@@`,
`@@REPORT_TITLE@@`, `@@APP_CSS@@`, `@@REPORT_DATA_JSON@@`, and `@@APP_JS@@`.
Construction fails fast for a missing directory or shell, missing required or
unsupported placeholders, or legacy Jinja syntax. The renderer does not silently
fall back to the packaged shell, and replacement values are applied once rather
than rescanned.

## Filename templates

Set the template with `output.filename_template` or `--output-filename`. It
may use `{timestamp}`, `{account_id}`, `{region}`, and `{assessment_id}`. For
example:

```yaml
output:
  directory: ./reports
  format: [html, json]
  filename_template: connect_assessment_{timestamp}_{account_id}
```

Use `output.directory` or `--output-dir` to choose the destination directory.
