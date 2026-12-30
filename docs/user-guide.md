# Amazon Connect Customer Posture Assessment Tool — User Guide

[Back to the documentation index](README.md)

This guide covers installation, AWS access, assessment execution, report
operations, and CI/CD usage. For configuration keys, see
[configuration.md](configuration.md). For implemented checks, see
[check-catalog.md](check-catalog.md).

## Table of Contents

- [Installation](#installation)
  - [pipx (recommended)](#pipx-recommended)
  - [Repository workspace](#repository-workspace)
  - [AWS CloudShell](#aws-cloudshell)
  - [Contributor dependencies](#contributor-dependencies)
- [AWS partition support](#aws-partition-support)
- [AWS Access](#aws-access)
- [Running Assessments](#running-assessments)
- [Report Operations](#report-operations)
- [CI/CD](#cicd)
- [Further Help](#further-help)

## Installation

To run the tool, install it with `pipx`. To inspect or modify the source, use a
virtual environment in a repository workspace instead. When you work from a
checkout, run the module from the activated environment: a global `pipx` or
system installation can remain on `PATH` after the repository changes and run
older controls or report code. Use Python 3.12 or later; replace `python3.12`
below with a newer installed interpreter if needed.

### pipx (recommended)

[pipx](https://pipx.pypa.io/) keeps the tool in its own isolated environment and
puts the command on your `PATH`. Check whether it is already installed. Run only
the command inside the code block; do not copy the `bash` label or the triple
backticks:

```bash
pipx --version
```

If the command prints a version, skip to installing the tool. If it reports
`command not found`, install `pipx` for your operating system, then open a new
terminal and run `pipx --version` again.

**macOS:**

```bash
brew install pipx
pipx ensurepath
```

**Linux:**

```bash
python3 -m pip install --user pipx
python3 -m pipx ensurepath
```

Installing from a `git+` URL also needs Git on your `PATH`, because `pipx`
clones the repository to build it. Check with `git --version`; if it reports
`command not found`, install Git (`brew install git` on macOS, or your
distribution's `git` package on Linux).

Install the assessment tool. You do not need to clone the repository yourself:

```bash
pipx install git+https://github.com/aws-samples/sample-amazon-connect-posture-assessment
```

Confirm that your shell can find the CLI and display the installed release:

```bash
amazon-connect-assessment --version
```

Include this output when reporting an installation problem. This guide
intentionally does not name an expected version, so these instructions remain
correct when a new release is published.

To install a local checkout with `pipx` instead, run `pipx install .` from the
repository root.

### Repository workspace

```bash
git clone https://github.com/aws-samples/sample-amazon-connect-posture-assessment
cd sample-amazon-connect-posture-assessment
python3.12 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
python -m pip install -e .
python -m amazon_connect_assessment.cli --version
```

Run the module from the repository root with the activated environment. The
editable install also creates an environment-local
`.venv/bin/amazon-connect-assessment` console entry point.

After pulling changes, keep the same environment current:

```bash
git pull
source .venv/bin/activate
python -m pip install -e .
```

### AWS CloudShell

CloudShell has Python and the AWS CLI available and uses the credentials of the
signed-in AWS Console session.

```bash
git clone https://github.com/aws-samples/sample-amazon-connect-posture-assessment
cd sample-amazon-connect-posture-assessment
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
python -m amazon_connect_assessment.cli \
  --region us-east-1 \
  --output-dir ./reports
```

Download generated reports from the CloudShell **Actions → Download file**
menu. CloudShell sessions are ephemeral, so this path is best for one-off runs.

### Contributor dependencies

Contributors use the same workspace and invocation, with development and test
extras:

```bash
python3.12 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
python -m pip install -e ".[dev,test]"
python -m amazon_connect_assessment.cli --help
```

For installation failures, see [troubleshooting.md](troubleshooting.md).

## AWS partition support

This assessment release targets the commercial AWS partition (`aws`) in
Regions that offer Amazon Connect Customer. Live end-to-end release testing
covered US East (N. Virginia) (`us-east-1`).

| Partition | Assessment release scope |
|---|---|
| AWS GovCloud (US) (`aws-us-gov`) | Unsupported and uncertified. Amazon Connect Customer is available in AWS GovCloud (US-West) (`us-gov-west-1`). This assessment has no end-to-end validation in that partition. |
| AWS China (`aws-cn`) | Unsupported and uncertified. AWS lists no Amazon Connect Customer endpoint in the China (Beijing) or China (Ningxia) Region. |

Local tests cover partition-aware ARN formatting for ASFF exports. Other
assessment behavior depends on the availability of Connect features and the
supporting AWS APIs in the target Region and partition.

See [Amazon Connect Customer endpoints and quotas](https://docs.aws.amazon.com/general/latest/gr/connect_region.html)
and [feature availability by Region](https://docs.aws.amazon.com/connect/latest/adminguide/regions.html).

## AWS Access

The assessment uses read-only `List`, `Get`, `Describe`, and `Search`
operations, plus `cloudtrail:LookupEvents` and `budgets:ViewBudget`,
against the
[Amazon Connect Customer](https://docs.aws.amazon.com/connect/latest/adminguide/what-is-amazon-connect.html)
resources and supporting services it inspects. The consequential opt-in
`--s3-output` feature creates or hardens the selected report bucket and uploads
reports.

Confirm the active identity and region access:

```bash
aws sts get-caller-identity
aws connect list-instances --region us-east-1
```

AWS documents this command under the
[`connect list-instances` CLI reference](https://docs.aws.amazon.com/cli/latest/reference/connect/list-instances.html).

If access is denied, deploy the self-assessment policy. A `pipx` installation
does not place repository files in your current directory, so download the
template first. The commands below pass the downloaded
`AmazonConnectSelfAssessmentPolicy.yaml`; from a repository checkout, use
`cloudformation/AmazonConnectSelfAssessmentPolicy.yaml` instead:

```bash
curl --fail --location --silent --show-error \
  --output AmazonConnectSelfAssessmentPolicy.yaml \
  https://raw.githubusercontent.com/aws-samples/sample-amazon-connect-posture-assessment/main/cloudformation/AmazonConnectSelfAssessmentPolicy.yaml
```

To grant the policy to an IAM user (the template creates an IAM group that holds
the policy and adds the user to it):

```bash
aws cloudformation deploy \
  --stack-name amazon-connect-assessment-permissions \
  --template-file AmazonConnectSelfAssessmentPolicy.yaml \
  --parameter-overrides AttachToUserName=YOUR_USERNAME \
  --capabilities CAPABILITY_NAMED_IAM \
  --region us-east-1
```

To attach the policy to a role instead:

```bash
aws cloudformation deploy \
  --stack-name amazon-connect-assessment-permissions \
  --template-file AmazonConnectSelfAssessmentPolicy.yaml \
  --parameter-overrides AttachToRoleName=YOUR_ROLE_NAME \
  --capabilities CAPABILITY_NAMED_IAM \
  --region us-east-1
```

To create the policy without attaching it:

```bash
aws cloudformation deploy \
  --stack-name amazon-connect-assessment-permissions \
  --template-file AmazonConnectSelfAssessmentPolicy.yaml \
  --capabilities CAPABILITY_NAMED_IAM \
  --region us-east-1

aws cloudformation describe-stacks \
  --stack-name amazon-connect-assessment-permissions \
  --query 'Stacks[0].Outputs[?OutputKey==`PolicyArn`].OutputValue' \
  --output text \
  --region us-east-1
```

The canonical read-permission source is
`amazon_connect_assessment/iam_permissions.py`. It generates
[iam-policy-template.json](iam-policy-template.json), and drift tests keep the
CloudFormation template action-equivalent. Use the JSON template to fold the
exact action list into an existing role or permission set. The template does
not grant the additional S3 write permissions required by `--s3-output`.

### Profiles, SSO, and environment variables

```bash
# Default profile
python -m amazon_connect_assessment.cli --region us-east-1 --output-dir ./reports

# Named profile
python -m amazon_connect_assessment.cli --profile my-profile --region us-east-1

# SSO profile
aws sso login --profile my-sso-profile
python -m amazon_connect_assessment.cli --profile my-sso-profile --region us-east-1
```

For CI/CD or temporary credentials:

```bash
export AWS_ACCESS_KEY_ID="AKIA..."
export AWS_SECRET_ACCESS_KEY="..."
export AWS_DEFAULT_REGION="us-east-1"
export AWS_SESSION_TOKEN="..."   # temporary credentials only

python -m amazon_connect_assessment.cli --output-dir ./reports
```

Validate access before a long run:

```bash
python -m amazon_connect_assessment.cli --check-permissions --region us-east-1
python -m amazon_connect_assessment.cli --dry-run --region us-east-1
```

## Running Assessments

Basic assessment:

```bash
python -m amazon_connect_assessment.cli --region us-east-1 --output-dir ./reports
```

Common options:

```bash
# List controls selected by the effective configuration without calling AWS
# From the repository root, the bundled config selects 67 of 68 controls
python -m amazon_connect_assessment.cli --list-checks

# Select canonical controls (BaseCheck and Journey-backed IDs behave the same)
python -m amazon_connect_assessment.cli \
  --region us-east-1 \
  --checks sec-cloudtrail-001 journey-res-001

# Assess one instance
python -m amazon_connect_assessment.cli \
  --region us-east-1 \
  --instance-id <id> \
  --output-dir ./reports

# Select pillars and severities
python -m amazon_connect_assessment.cli \
  --region us-east-1 \
  --pillars security reliability \
  --severity critical high

# Skip flow analysis and every flow-dependent control, including
# res-hardcoded-routing-001.
python -m amazon_connect_assessment.cli \
  --region us-east-1 \
  --skip-flow-analysis

# Generate all report formats
python -m amazon_connect_assessment.cli \
  --region us-east-1 \
  --output-format html json csv asff

# Tune journey-scoring bounds
python -m amazon_connect_assessment.cli \
  --region us-east-1 \
  --config config/assessment_config.yaml
```

With `--skip-flow-analysis`, the unused resources, inefficient allocation,
and oversized configuration checks still read non-flow inventory when
selected. Their results omit heuristics that require a contact flow count.

Use `python -m amazon_connect_assessment.cli --help` for the complete CLI reference,
including control selection, worker controls, retries, logging, checkpoints,
configuration inspection, and report options.

The catalog contains 68 canonical controls: 64 BaseCheck executors and 4
Journey-backed executors. `--pillars`, `--severity`, `--checks`,
`--exclude-checks`, config enablement, and `--skip-flow-analysis` form one
AND-filtered selection. Journey-backed controls appear in `--list-checks` with
their pillar, severity, and disposition.

For backward compatibility, `journey-sec-001` selects `sec-flow-auth-001` and
`journey-cost-001` selects `cost-containment-001`. Listings, current examples,
and reports emit only canonical IDs.

Journey analysis statically enumerates paths with maximum depth 50, 200 paths
per entry point, and 5,000 paths per instance. Cycle edges are pruned per path
without reducing structural node reachability. A reached cap, dynamic target,
or unresolved flow reference makes the result incomplete; the tool retains
partial evidence and does not claim that every runtime route was evaluated.

## Report Operations

### Open a report

```bash
open reports/connect_assessment_*.html        # macOS
xdg-open reports/connect_assessment_*.html    # Linux
```

The HTML report is self-contained and can be viewed offline. It separates
scored control outcomes from manual-review candidates and informational
inventory. `CheckStatus` explains whether execution passed, failed, was
skipped, errored, or was not applicable; disposition explains whether the
record contributes to posture scoring. Only passed and failed `CONTROL`
records enter the scored-control denominator.

The summary's **Failed-control severity index** (0–100) is the average severity
of the failed controls, weighted Critical 10, High 7, Medium 4, and Low 1. Fixing
failures doesn't lower the index unless the severity mix changes. For example,
ten or eight High failures both give 70. To measure progress, use the
failed-control count, the severity breakdown, and the pass rate. See
[Failed-control severity index](report-formats.md#failed-control-severity-index)
for the formula.

Each finding includes methodology explaining why it is assessed, the evidence
source, proof limitations, developer/admin meaning, and verification criteria.

### Customer Journey Map

Most assessment tooling inspects resources. The Customer Journey Map inspects
the **experience**, starting from wherever a customer actually makes contact —
on any channel.

- **Every channel's entry points.** Journeys start from each place a contact
  enters the instance:

  | Entry point | Channel | Discovered from |
  |---|---|---|
  | DID / toll-free number | VOICE | `connect:ListFlowAssociations` `VOICE_PHONE_NUMBER` |
  | SMS number | CHAT | `ListFlowAssociations` `SMS_PHONE_NUMBER` |
  | WhatsApp number | CHAT | `ListFlowAssociations` `WHATSAPP_MESSAGING_PHONE_NUMBER` |
  | Email address | EMAIL | `ListFlowAssociations` `INBOUND_EMAIL`, labelled via `connect:SearchEmailAddresses` |
  | Observed entry flow | any | `connect:GetMetricDataV2` `FLOWS_STARTED` by flow and channel |

  Each association is resolved with `connect:ListFlowAssociations`, rather than
  assuming `ListPhoneNumbersV2.TargetArn` points at a flow, and is kept per
  channel, so a number with both a voice and an SMS flow gets two journeys.
  Web chat, tasks, and API-started contacts have no association to discover —
  `StartChatContact` takes the flow ID from the caller — so a contact flow
  that starts contacts on a channel without being reachable from that
  channel's associations is mapped as an *observed* entry point. Queue, hold,
  and whisper flows are never treated as entry points.
  Reachability follows static flow transfers whether the target is stored as
  a flow ID or a contact flow ARN. Starts on a sub-flow already reachable for
  that channel do not create a second entry.
- **Channel-appropriate scoring.** Each journey is scored with its channel's
  rules. Authentication and self-service containment apply to voice and chat;
  callback offers to voice only; dead ends to every channel. A finding names
  the channels it evaluated, gives a per-channel breakdown, and says which
  channels it excluded and why.
- **Bounded static path enumeration.** Default, conditional, and error
  transitions are followed from each entry point with limits of depth 50, 200
  paths per entry point, and 5,000 paths per instance. Cycle edges are pruned
  without losing structural node reachability. A reached cap, dynamic target,
  or unresolved flow reference marks enumeration incomplete **for the channels
  it affects**: a dynamic transfer inside a chat flow does not make voice
  results incomplete.
- **Canonical Journey outcomes.** Four catalog controls use the Journey executor:
  `sec-flow-auth-001`, `cost-containment-001`, `journey-res-001`, and
  `journey-scope-001`. Each produces one aggregate outcome per selected
  instance, subject to the same catalog filters as every other control. See
  [Journey-backed execution](check-catalog.md#journey-backed-execution).
- **Interactive, offline map.** The CLI server-renders a deterministic
  caller-focused projection into the HTML report. In the browser you can switch
  between entry points on any channel, zoom and fit without distorting the layout, open a
  node and connector inspector, and export SVG, PNG, or an editable draw.io
  diagram.
- **Every channel reaches the map.** The HTML map renders each entry point that
  targets a readable contact flow, independent of phone-number coverage. An
  instance with no claimed phone number still contributes its SMS, WhatsApp,
  email, and observed entry points, and a failed or denied `ListPhoneNumbersV2`
  or voice `ListFlowAssociations` lookup leaves available entries visible and
  adds a notice that voice entries may be missing for the affected instance.

No separate web service or launcher is required — the map is part of the
standard HTML report. Finding evidence masks phone numbers to the last four
digits and email addresses to their first character and domain
(`j***@example.com`), but the Customer Journey Map data
embedded in the HTML and JSON reports contains each entry point in full: every
claimed phone, SMS, or WhatsApp number, and every inbound email address.
The user security profile assignment check can include Connect user IDs for
users without a profile. Treat reports as sensitive.

### Scope and drill-downs

A report opens at **All instances**. Use **Report scope** to select one instance;
the executive summary, charts, recommendations, journey map, and findings are
recomputed for that scope. Scope covers only the AWS account and region used by
the assessment run.

Clickable metric values and chart segments open the findings table with exact
filters. Depending on the selected value, these filters use
`score_classification`, `status`, `disposition`, `severity`, and
`pillarLabel`. Changing report scope resets the findings query to the selected
scope's default filter. The table's **Export page (CSV)** action follows the
current scope, pillar, filter, sort order, and page.

Evidence automatically uses a Cloudscape table when the detail panel is wide
enough and responsive cards when it is narrow. Long values remain available
for copying. Print output expands complete descriptions, methodology,
remediation or review actions, and evidence rather than abbreviated display
values.

### Export scope

The top-level **Export** menu follows **Report scope**:

- **Report data for selected scope (JSON)** exports scoped findings, counts,
  and journeys. Select **All instances** for the full download, including the
  assessment-wide raw data, execution errors, and posture roadmap when present.
- **Findings for selected scope (CSV)** exports every finding in the selected
  report scope, independent of the findings table filter.
- **Print scoped report / save as PDF** prints every finding in the current
  instance scope, independent of the on-screen filter and pagination. At **All
  instances**, it prints all instances.

CLI-generated JSON and CSV files also contain the complete assessment run. If
the run used `--instance-id`, that complete run is already single-instance.
Assessment and finding timestamps are exported as UTC ISO 8601 values; HTML
labels them `UTC`, ASFF uses `Z`, and generated filename timestamps use UTC.
PDF is a browser print/save operation, not a CLI output format.

See [report-formats.md](report-formats.md) for the JSON, CSV, HTML, and ASFF
contracts. ASFF contains failed controls only.

### Agentic CX proof boundary

The three ACXD controls inspect reachable
`ConnectParticipantWithAgenticCX` actions in parsed customer-authored Connect
flows. They report Connect-side handoff inventory, required error routes, and
whether an authored condition contains the case-insensitive exact token
`Escalation` for manual review. That token does not prove a successful
escalated-to-agent runtime outcome. The controls do not call Agentic CX Designer
APIs or prove application internals, builds, deployments, alias resolution,
runtime containment, or guardrails. Context-variable values are not retained
in evidence.

### Publish reports to S3

```bash
python -m amazon_connect_assessment.cli \
  --region us-east-1 \
  --output-format html json \
  --s3-output
```

The default bucket is
`amazon-connect-assessment-report-<account_id>`. Override it with
`--s3-bucket`. Before upload, the publisher applies Block Public Access and
versioning to a new or existing selected bucket and preserves existing default
encryption or adds SSE-S3 when none is configured. Each report object is
uploaded with SSE-S3 (`AES256`) even when the bucket default is SSE-KMS, so a
bucket policy that requires SSE-KMS rejects the upload. Objects are written
under a UTC `YYYY/MM/DD/HHMMSSZ/` key prefix.

Enabling this option can therefore modify an existing bucket, and those
hardening changes do not roll back automatically if upload later fails. If
hardening a newly created bucket fails, the publisher attempts to delete that
bucket and reports the error. Review the selected bucket and grant write access
deliberately.

Required additional permissions include:

- `s3:CreateBucket`
- `s3:PutObject`
- `s3:ListBucket`
- `s3:PutBucketPublicAccessBlock`
- `s3:GetEncryptionConfiguration`
- `s3:PutEncryptionConfiguration`
- `s3:PutBucketVersioning`
- `s3:DeleteBucket` (optional; used only to roll back a newly created bucket
  whose hardening failed)

Local reports remain available if an S3 upload fails.

### Compare assessment runs

Generate a JSON baseline, then compare a later run:

```bash
# Baseline
python -m amazon_connect_assessment.cli \
  --region us-east-1 \
  --output-format html json \
  --output-dir ./reports

# Later run
python -m amazon_connect_assessment.cli \
  --region us-east-1 \
  --output-format html \
  --diff reports/connect_assessment_<baseline>.json \
  --output-dir ./reports
```

The command prints changes to confirmed failures and manual-review candidates.
A matching current `PASS` resolves a baseline failure, `NOT_APPLICABLE` marks it
no longer applicable, and missing or incomplete evaluation leaves it
unverified. `--diff` always writes a current JSON report to the output
directory for the comparison, even when `json` is not in `--output-format`.

## CI/CD

Exit codes:

| Code | Meaning |
|---|---|
| `0` | The assessment completed. Failed controls and S3 upload failures do not change the exit code. |
| `1` | Configuration, validation, initialization, or assessment error. |
| `2` | Invalid command-line arguments. |
| `130` | Interrupted (Ctrl-C). |

Gate pipelines on the JSON or ASFF contents, not the exit code.

### GitHub Actions

```yaml
name: Amazon Connect Customer Posture Assessment Tool

on:
  schedule:
    - cron: "0 6 * * 1"
  workflow_dispatch:

permissions:
  id-token: write
  contents: read

jobs:
  assess:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Install
        run: pip install .
      - name: Configure AWS credentials
        uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: ${{ secrets.AMAZON_CONNECT_ROLE_ARN }}
          aws-region: us-east-1
      - name: Run assessment
        run: |
          python -m amazon_connect_assessment.cli \
            --region us-east-1 \
            --output-format html json \
            --output-dir ./reports \
            --quiet
      - name: Upload report
        uses: actions/upload-artifact@v4
        with:
          name: amazon-connect-report-${{ github.run_id }}
          path: reports/
          retention-days: 90
```

## Further Help

- [Configuration](configuration.md)
- [Check catalog](check-catalog.md)
- [Report formats](report-formats.md)
- [Performance guide](performance-optimization.md)
- [Troubleshooting](troubleshooting.md)
