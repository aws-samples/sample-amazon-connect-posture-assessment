# Amazon Connect Customer Posture Assessment Tool — Troubleshooting Guide

## Table of Contents

- [Quick diagnostic](#quick-diagnostic)
- [Installation issues](#installation-issues)
- [AWS credential issues](#aws-credential-issues)
- [Assessment issues](#assessment-issues)
- [Report issues](#report-issues)
- [Getting more information](#getting-more-information)

---

## Quick diagnostic

Run diagnostics from the repository root with the workspace environment:

```bash
source .venv/bin/activate        # Windows: .venv\Scripts\activate

# Validate Python, dependencies, AWS credentials, and permissions
python scripts/validate_environment.py

# Check credentials and list missing permissions
python -m amazon_connect_assessment.cli --check-permissions --region us-east-1

# Validate without running checks
python -m amazon_connect_assessment.cli --dry-run --region us-east-1
```

---

## Installation issues

### `ModuleNotFoundError: No module named 'amazon_connect_assessment'`

The package isn't installed in the active Python environment.

```bash
# Create and activate the workspace environment
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

# Install the current checkout
python -m pip install -e .

# Confirm the module loaded by this interpreter
python -m amazon_connect_assessment.cli --version
python -c "import amazon_connect_assessment; print(amazon_connect_assessment.__file__)"
```

### `ModuleNotFoundError: No module named 'boto3'` (or another dependency)

Dependencies are not installed in the active workspace environment.

```bash
source .venv/bin/activate
python -m pip install -e .
```

### The global command runs old controls or report code

A global `pipx` or system installation can shadow the repository workspace.
Compare the executable and module locations:

```bash
command -v amazon-connect-assessment
python -c "import amazon_connect_assessment; print(amazon_connect_assessment.__file__)"
python -m amazon_connect_assessment.cli --list-checks
```

The module path should be inside the current repository checkout, and the
interpreter should be `.venv/bin/python` (`where python` on Windows). Activate
`.venv`, reinstall with `python -m pip install -e .`, and use the module command
for repository runs. Do not rely on a stale global executable.

---

## AWS credential issues

### "No valid AWS credentials found" / `NoCredentialsError`

No credentials are configured. The tool reports `No valid AWS credentials
found. Please configure credentials using one of: ...` (wrapping botocore's
`NoCredentialsError` / `Unable to locate credentials`).

```bash
# Check what credentials are active
aws sts get-caller-identity

# Configure if missing
aws configure
# or
aws configure --profile my-profile
```

### "AWS profile '<name>' not found" / `ProfileNotFound`

The profile name doesn't exist in `~/.aws/config`. The tool reports
`AWS profile '<name>' not found: The config profile (<name>) could not be found`.

```bash
# List available profiles
aws configure list-profiles

# Use one that exists, or configure a new one
aws configure --profile new-profile-name
```

### `ExpiredTokenException`, `TokenRetrievalError`, or `UnauthorizedSSOTokenError`

Temporary credentials (SSO, assumed role, CloudShell session) have expired.

```bash
# Refresh SSO login
aws sso login --profile my-sso-profile

# Or re-export new temporary credentials
```

---

## Assessment issues

### Contact flow discovery did not return a complete inventory

The message `Skipped: contact flow discovery did not return a complete inventory.`
means the instance's flow inventory could not be collected. Review the
`ContactFlowAnalyzer failed for` execution error for the underlying API failure,
restore the required access or retry after a transient failure, then rerun.

The message `Skipped: contact flow content could not be parsed for N of M
discovered flow(s).` means that discovery completed, but one or more flow
documents were unavailable or unusable. Check `unanalyzed_flows` in the
finding's JSON evidence for the affected flow IDs. The analyzer can log
`Contact flow content is missing or empty for`,
`Failed to parse contact flow content for`, or
`Contact flow content is not a JSON object for` with the flow ID. Verify the
affected flow content and rerun the assessment.

`Skipped: contact flow content could not be parsed for callback review.` means
the Queue Callback Availability Review encountered unreadable flow content or
could not identify a valid start action. Review the `flows_unanalyzed` count
and verify the content and `StartAction` returned by `DescribeContactFlow`
before rerunning.

### Configuration counts could not be verified

`Skipped: measured configuration quotas have headroom, but some configuration
counts could not be verified.` means the assessment could compare some
counts against their quota, but at least one inventory or count was incomplete.
Check `unmeasured_reasons` in the finding evidence for the affected resource
and the collection gap.

### Lambda function targets could not be resolved

`Skipped: Lambda function targets could not be resolved for N call site(s).`
means Excessive Agency found Lambda actions whose targets could not be
determined from the exported flow. Use `unresolved_call_sites` in the finding's
JSON evidence to locate the actions and identify the execution roles for any
runtime-selected Lambda functions.

### Phone destinations could not be read

`Skipped: Phone destinations could not be read for N external transfer(s).`
means the external transfer review encountered missing or unreadable phone
destinations. Find the affected actions under `unresolved_transfers` in the
finding's JSON evidence and inspect their destination configuration.

### Callback creation has no readable continuation

The journey coverage limitation `callback creation has no readable continuation`
means `CreateCallbackContact` specifies a `NextAction` that the assessment
could not find in the flow graph. Check the callback block's success target.
The assessment still follows any readable error branches.

### `connect:ListBots returned Lex V2 records without AliasArn.`

The analyzer skips those records and keeps the integrations it can identify,
including valid Lex aliases from later pages and S3 storage configurations.
The integration inventory is marked incomplete, so checks that require a
complete inventory report `SKIPPED`.

### Service Quotas access is denied

Capacity checks need `servicequotas:ListAWSDefaultServiceQuotas` and
`servicequotas:ListServiceQuotas` to determine the limits in force. The
skipped finding names the denied action. Restore that access and rerun the
assessment.

### `connect:ListInstances returned a repeated pagination token.`

Instance discovery stopped because Connect returned a token already used in the
same listing. Rerun the assessment. If it recurs, check the regional Connect
endpoint and the service response before relying on instance coverage.

### `Skipped: connect:SearchUsers did not return a complete user inventory.`

The user security profile and cost configuration checks need every page of
user assignments. Confirm
that `aws connect search-users --instance-id <id> --region <region>` completes
with the assessment's credentials, then rerun. If the report says
`Skipped: insufficient permissions. This check requires 'connect:SearchUsers'. Grant it and re-run to evaluate.`,
grant that action through the assessment's read-only policy before retrying.

### `Skipped: connect:SearchUsers did not return security profile assignments for every user.`

`security-data-001` received at least one user without the
`SecurityProfileIds` field. Check the affected user's assignments in Connect
User management and rerun when `SearchUsers` returns the field for every user.

### The CLI warns about the `resilience` pillar

`Pillar 'resilience' in --pillars is deprecated; use 'reliability' (AWS Well-Architected Reliability pillar).`

`Pillar 'resilience' in enabled_pillars is deprecated; use 'reliability' (AWS Well-Architected Reliability pillar).`

Use `reliability` in the command or configuration file. Both spellings select
the same controls.

### "No Connect instances found" / `InstanceSummaryList: []`

Credentials work but no instances are returned. The log shows `Discovered 0
Connect instances` (the parallel engine, the default, also logs `No Connect
instances found`), and the report's Customer Journey Map says `No Amazon Connect
instances were discovered in this account/region, so there is nothing to draw
a customer journey for.`

1. **Wrong region** — Amazon Connect Customer instances are region-specific. Confirm with the [AWS CLI `connect list-instances` command](https://docs.aws.amazon.com/cli/latest/reference/connect/list-instances.html):
   ```bash
   aws connect list-instances --region us-east-1
   ```
2. **Missing permission** — `connect:ListInstances` must be in the IAM policy.
3. **Wrong account** — the assumed role may be in a different account than where Connect is deployed.

### Checks return `Skipped` instead of Pass/Fail

A `Skipped` result means the check could not complete its evaluation. Inspect
the finding's description and evidence: possible causes include a denied API
read, incomplete or unavailable data, or a resource that changed during the
assessment. If the evidence identifies a denied action, grant that read
permission and re-run. Do not treat partial evidence as a passing result.

For the full read-only assessment permission set, see
`docs/iam-policy-template.json` or deploy
`cloudformation/AmazonConnectSelfAssessmentPolicy.yaml`. The opt-in
`--s3-output` path additionally requires the S3 write permissions listed in
the user guide; those are intentionally not included in the read-only policy.
The read-only artifacts are kept in sync with the canonical permission
catalog in `amazon_connect_assessment/iam_permissions.py` (the JSON file is
generated from it — see that module's docstring to add a permission).

### `Report UI bundle not found` / `Could not find report template`

The report generator could not find the pre-built Cloudscape application bundle
or its thin HTML shell, so no report is written and the run exits with code 1
after logging one of these errors:

```text
Assessment failed: Report UI bundle not found: <path>. Rebuild it with `npm ci && npm run build` in frontend/.
Assessment failed: Could not find report template at <path>
```

Ensure the package is installed correctly:

```bash
pip install -e .
# Confirm the committed runtime assets exist
ls amazon_connect_assessment/templates/html/assessment_report.html
ls amazon_connect_assessment/templates/app/report-app.{js,css}
```

If you changed `frontend/src/`, rebuild the committed bundle:

```bash
cd frontend
npm ci
npm audit --audit-level=high
npm test
npm run build
npm run check
```

### Assessment is very slow

Several options:

```bash
# Target one instance instead of all
python -m amazon_connect_assessment.cli --region us-east-1 --instance-id <id>

# Skip flow analysis, every flow-dependent control, and most flow-content API
# work. This excludes res-hardcoded-routing-001.
python -m amazon_connect_assessment.cli --region us-east-1 --skip-flow-analysis

# Increase parallelism (default is min(32, 2x CPU cores))
python -m amazon_connect_assessment.cli --region us-east-1 --max-workers 16 --batch-size 20

# Focus on one pillar
python -m amazon_connect_assessment.cli --region us-east-1 --pillars security
```

### `ThrottlingException` / rate limiting errors

The tool is hitting AWS API rate limits. Reduce parallelism:

```bash
python -m amazon_connect_assessment.cli \
  --region us-east-1 \
  --max-workers 4 \
  --batch-size 5 \
  --retry-base-delay 2.0 \
  --retry-max-delay 120.0
```

---

## Report issues

### `ASFF export requires a valid AWS Region. Set --region and rerun.`

ASFF needs the assessed Region to construct the Security Hub CSPM product ARN
for failed controls. Set `--region` to the Region of the assessed Connect
instance and rerun. When calling the exporter directly, supply that Region in
the assessment result.

### HTML report doesn't open / shows blank

The report is a self-contained HTML file — open it directly in a browser:

```bash
open reports/connect_assessment_*.html        # macOS
xdg-open reports/connect_assessment_*.html   # Linux
start reports\connect_assessment_*.html       # Windows
```

Don't double-click from a file manager on some systems — drag it into the browser instead.

### Charts do not render in the report

The report does not load Chart.js or any other CDN dependency. React,
Cloudscape, chart code, styles, and report data are embedded in the
self-contained HTML artifact.

Confirm the committed bundle exists and matches the maintained frontend source:

```bash
ls amazon_connect_assessment/templates/app/report-app.{js,css}
cd frontend
npm ci
npm test
npm run check
```

If `npm run check` reports a stale bundle, rebuild and verify it:

```bash
npm run build
npm run check
```

Then return to the repository root and regenerate the HTML report. Also inspect
the browser console for a visible report-data schema or bundle error.

### Customer Journey Map reports incomplete coverage

The **Incomplete journey map coverage** notice names the affected instance and
identifies a failed voice lookup, channel discovery gap, incomplete flow
inventory, or discovered entries the map could not display. The report still
displays available entries. If access was denied,
check the named Connect permission on the assessing role and rerun the assessment.
If the map reports `incomplete_flow_inventory`, inspect the assessment errors
for the failed inventory request before retrying.
If the map reports `incomplete_entry_discovery`, review the coverage warning
for the affected instance and channels. Check the assessment logs for the
failed lookup before retrying.
If the map reports `no_renderable_flows`, check that the targeted contact flows
are readable and that the role is allowed `connect:DescribeContactFlow`.

### Report scope or drill-down shows unexpected findings

**Report scope** applies to the executive summary, metrics, charts,
recommendations, journey map, and findings table. Clicking a metric value or
chart segment replaces the findings property-filter query with the exact
classification, status, disposition, severity, and/or pillar filter for that
visual. Selecting another instance resets the query to that scope's default.

If the table appears empty, select the **All** pillar tab and clear the property
filter. Remember that top-level JSON and CSV exports remain full-run and are not
narrowed by report scope or table filters; only **Export page (CSV)** follows
the current table collection.

### Evidence cards or tables are clipped or do not switch layout

Evidence switches between a Cloudscape table and cards according to the detail
panel's available width. Widen or narrow the split panel rather than only the
browser window. Long values wrap and can be copied in either layout. If the
layout does not update, close and reopen the detail panel or reload the report.

### Printed/PDF findings differ from the on-screen table

This is expected. Browser print/save-as-PDF includes every finding with its
complete description, methodology, remediation or review action, and evidence
in the current **Report scope**, not only the current property filter, pillar
tab, sort order, or page. Choose the intended instance before printing. Use the
table's **Export page (CSV)** action when you need the current filtered page
instead.

### Generated report would overwrite the --diff baseline

The configured output directory and filename resolve to the baseline file.
The CLI checks filenames it can resolve from configuration before the assessment.
Names that depend on the assessment result are checked before reports are written.
Use a different `--output-dir` or `--output-filename` so the comparison can
preserve both reports.

### Custom report template fails before assessment

A custom `template_dir` is strict. It must exist, contain
`assessment_report.html`, and use every required static `@@NAME@@` placeholder
without unsupported placeholders or legacy Jinja syntax. The report generator
fails fast and does not fall back to the packaged shell. Migrate custom shells
to the placeholder list in [Report Formats](report-formats.md#custom-report-shell-templates).

### `--s3-output`: upload didn't complete

`--s3-output` is a consequential opt-in write. Before upload, it hardens an
existing selected bucket as well as a newly created bucket by applying Block
Public Access and versioning and ensuring default encryption. If hardening a
newly created bucket fails, the tool tries to delete that bucket. Changes to an
existing bucket are not rolled back, including when the later upload fails. The assessment still
succeeds and local reports are written. Common causes:

- **Missing permissions** — the identity needs `s3:CreateBucket`, `s3:PutObject`, `s3:ListBucket` (for `HeadBucket`), `s3:GetEncryptionConfiguration`, the bucket-hardening puts (`s3:PutBucketPublicAccessBlock`, `s3:PutEncryptionConfiguration`, `s3:PutBucketVersioning`), and `s3:DeleteBucket` if you want a failed new-bucket hardening to clean up on `arn:aws:s3:::amazon-connect-assessment-report-*`. These are separate from the read-only assessment policy and must be granted explicitly when `--s3-output` is enabled.
- **Bucket name taken** — S3 bucket names are globally unique. If `amazon-connect-assessment-report-<account_id>` is already owned elsewhere, pass `--s3-bucket <your-unique-name>`.
- **Wrong region** — the bucket is created in the run region (`--region`). A pre-existing bucket in another region can make the upload fail with an S3 redirect or region error (reported as `S3 upload did not complete: ...`); use `--s3-bucket` to point at a bucket in the run region.

---

## Getting more information

```bash
# INFO logging (already the default unless global_settings.log_level lowers it)
python -m amazon_connect_assessment.cli --region us-east-1 -v

# Debug output — the tool's own DEBUG logging; AWS SDK (botocore/boto3/urllib3)
# logging stays at WARNING, so individual API calls are not logged
python -m amazon_connect_assessment.cli --region us-east-1 -vv

# Also write logs to a file
python -m amazon_connect_assessment.cli --region us-east-1 -vv --log-file debug.log

# JSON log format (useful for piping to jq or a log aggregator)
python -m amazon_connect_assessment.cli --region us-east-1 --log-format json
```
