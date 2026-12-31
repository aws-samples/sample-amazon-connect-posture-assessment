# Amazon Connect Customer Posture Assessment Tool — Check Catalog

The assessment has **68 canonical controls** in one catalog. The catalog contains
64 `BaseCheck` executors and 4 Journey-backed executors. Every selected control
produces one outcome per assessed Amazon Connect Customer instance when the
control applies to that execution path.

The catalog has 23 `CONTROL`, 30 `MANUAL_REVIEW`, and 15 `INFORMATIONAL`
records. The pillar totals are Security 23, Reliability 18, Cost Optimization 16,
Operational Excellence 8, and Performance Efficiency 3.

Run `amazon-connect-assessment --list-checks` to see the controls selected from
this catalog after configuration and CLI filters. Journey-backed controls
appear in that output and use the same filters as BaseCheck controls.

## Status and disposition

`CheckStatus` describes what happened when the executor ran:

- **Pass**: evaluation completed and did not find the control's root condition.
- **Fail**: the available evidence establishes the root condition or flags a
  candidate for review, depending on disposition.
- **Not Applicable**: evaluation completed, but the control did not apply to the
  instance. This result is excluded from the scored-control denominator.
- **Skipped**: evaluation could not complete because evidence, permission, or a
  stable resource state was unavailable, or measurement is outside the
  assessment. Partial evidence and any guidance are retained.
- **Error**: an unexpected execution failure occurred. Treat this as an
  unevaluated result and investigate the error.

Disposition describes how to interpret that outcome. It is separate from
`CheckStatus`:

- **CONTROL**: a pass or fail can affect posture scoring.
- **MANUAL_REVIEW**: the result identifies a review candidate. It does not prove
  that a defect, risk, or savings opportunity exists.
- **INFORMATIONAL**: the result is inventory or context. It does not assert a
  required change.

Only `CONTROL` records with `Pass` or `Fail` enter the score. The numerator is
passed controls. The denominator is passed controls plus failed controls.
Skipped controls and errors are unevaluated. Not Applicable records,
manual-review records, and informational records do not enter the denominator.
A report with no scored controls shows **Not scored**, not 100%.

## Canonical identity and evidence contract

Each catalog record owns one canonical control ID and one canonical root
condition. A root condition cannot belong to two controls. Each emitted outcome
uses the canonical ID, even when a user selected the control through a legacy
alias.

`journey-sec-001` and `journey-cost-001` remain accepted as input aliases for
backward compatibility:

- `journey-sec-001` resolves to `sec-flow-auth-001`.
- `journey-cost-001` resolves to `cost-containment-001`.

The aliases are never emitted in findings, `--list-checks`, JSON, CSV, or the
catalog. `journey-res-001` and `journey-scope-001` are canonical IDs.

Each outcome carries the catalog's pillar, disposition, and methodology.
Severity is the effective severity: the catalog default, or a configured
BaseCheck override. Seven controls set severity from measured risk, so an
emitted severity can differ from the default: the three `res-quota-*` controls
escalate with utilization or growth (up to Critical), and `sec-federation-001`,
`sec-ip-access-001`, `sec-outbound-dest-001`, and `sec-fraud-alerting-001` can
emit Medium below their High default (see
[Telephony toll-fraud controls](#telephony-toll-fraud-controls)). The methodology fields are:

- **reason**: why the question is assessed;
- **evidence source**: the API, configuration, or path evidence inspected;
- **proof limitations**: what the evidence cannot establish;
- **developer/admin meaning**: how to interpret the result;
- **verification criteria**: what closes the control or review;
- optional **responsible function** and **primary lens reference**.

This evidence contract distinguishes measured proof from review candidates and
inventory. A `Fail` on a manual-review record remains a candidate for human
validation. A `Pass` on an informational record means inventory completed.

When flow content is unavailable or unparseable, the Lambda fallback, external
transfer, sensitive attribute, voice prompt PII, excessive agency, and loop
checks skip the result unless they found a matching condition in a readable
flow. For excessive agency, the matching condition comes from the policies of
a Lambda referenced by a readable flow. The returning-caller review skips
whenever flow parsing is incomplete and reports how many readable flows
contained a hint.

## Unified catalog

### Security — 23 controls

| Control ID | Name | Severity | Disposition | Executor |
|---|---|---|---|---|
| `security-iam-001` | IAM Service Role Presence and ARN Format | Critical | Control | BaseCheck |
| `security-data-001` | User Security Profile Assignment | Medium | Control | BaseCheck |
| `sec-iam-deep-001` | IAM Service Role Policy Inspection | High | Control | BaseCheck |
| `sec-storage-001` | Instance Storage Encryption Check | High | Control | BaseCheck |
| `sec-origins-001` | Approved Origins / CCP Access Control Check | High | Manual Review | BaseCheck |
| `sec-cloudtrail-001` | CloudTrail Connect Management Write-Event Coverage | High | Control | BaseCheck |
| `sec-federation-001` | Identity Federation / MFA Check | High | Manual Review | BaseCheck |
| `sec-profile-audit-001` | Security Profile Permissions Audit | High | Manual Review | BaseCheck |
| `sec-ip-access-001` | IP-Based Access Control for Agent Sign-In | High | Manual Review | BaseCheck |
| `sec-outbound-scope-001` | Outbound Calling Permission Scope | Medium | Manual Review | BaseCheck |
| `sec-outbound-dest-001` | Outbound Call Destination Review | High | Manual Review | BaseCheck |
| `sec-fraud-alerting-001` | Toll-Fraud Cost Alerting | High | Manual Review | BaseCheck |
| `ai-ops-guardrail-001` | Connect AI Agents Guardrail Coverage | High | Control | BaseCheck |
| `ai-ops-encryption-001` | Connect AI Agents Customer-Managed Key Encryption | Medium | Manual Review | BaseCheck |
| `sec-lex-convlogs-001` | Lex Conversation Log Encryption | Medium | Control | BaseCheck |
| `sec-prompt-inject-001` | Potential Unsafe Dynamic Content in Prompts | Medium | Manual Review | BaseCheck |
| `sec-lambda-validation-001` | Lambda Branch Default Fallback Review | Medium | Manual Review | BaseCheck |
| `sec-toll-fraud-001` | External Transfer Toll Fraud Risk | Critical | Manual Review | BaseCheck |
| `sec-sensitive-data-001` | Sensitive Data in Contact Attributes | High | Manual Review | BaseCheck |
| `sec-pii-prompts-001` | PII Exposure in Voice Prompts | High | Manual Review | BaseCheck |
| `sec-excessive-agency-001` | Excessive Agency / Lambda Identity-Policy Scope | High | Control | BaseCheck |
| `sec-flow-auth-001` | Contact Flow Authentication Pattern | Low | Manual Review | Journey |
| `cx-personalization-001` | Personalization & Transfer Analysis | Low | Informational | BaseCheck |

`security-data-001` shares the paginated `connect:SearchUsers` inventory
with the cost configuration checks. An empty `SecurityProfileIds` list
identifies an unassigned user. Incomplete pagination or a missing
assignment field yields SKIPPED.

`sec-iam-deep-001` inspects only a customer-managed Connect service role. When
the role ARN's IAM path starts with `/aws-service-role/`, the control returns
NOT APPLICABLE without calling IAM because AWS manages the role's permissions.
This result is excluded from the pass rate and risk score. `IAMRole` findings
use the role ARN as `resource_id`. If the check cannot obtain a role name, its
finding identifies the Connect instance instead.

`sec-storage-001` returns PASS only when every returned destination has verified encryption
and every storage-type read completes. A failed read or a Kinesis Data Streams or Firehose destination (whose
encryption is not inspected) returns SKIPPED; an observed unencrypted destination returns
FAIL. If no storage configuration is returned, the control is not applicable.

Excessive Agency and Lambda Error Routing Completeness use the same parser for
static Lambda references. It accepts the `LambdaFunctionARN` and `FunctionArn`
fields, including nested `Value` and `StaticValue` wrappers. Excessive Agency
reports call sites with missing, malformed, or runtime-selected targets as
incomplete inspection. It returns `SKIPPED` when those call sites remain
unresolved and the inspected policies contain no selected high-risk Allow
actions. A high-risk Allow action in an inspected policy still returns `FAIL`.

`sec-toll-fraud-001` identifies authored external phone destinations that use
JSONPath, including references nested inside `Value` or `StaticValue`
objects. Matches yield a manual-review `FAIL` and survive gaps in flow or
destination coverage. With no match, unreadable flows or unresolved
destinations yield `SKIPPED`. Reviewers trace each matched value through
reachable routes to establish whether an approved-number allowlist is enforced.

### Telephony toll-fraud controls

Four controls cover agent-initiated toll fraud — a stolen agent login used to
dial premium-rate destinations — alongside `sec-federation-001`, which covers
the sign-in itself. All four are read-only Manual Review records.

- `sec-ip-access-001` reads the instance's authentication profiles and passes
  when every profile allows sign-in only from listed IP ranges. AWS documents the
  default profile as applying to all users, and the API does not expose which
  users any other profile applies to, so an unrestricted non-default profile
  fails too. A block list alone, or restrictions only on non-default profiles,
  fails. Authentication
  profiles are enabled per account by AWS: when the API reports the account "is
  not allowed to use this feature", the control fails, because no IP control is
  possible until AWS enables it. If no default profile is returned, the control
  is SKIPPED. MEDIUM when outbound calling is disabled, HIGH otherwise
  (including when the setting is not reported).
- `sec-outbound-scope-001` finds the security profiles granting
  `OutboundCallAccess` (CCP "Make outbound calls") and fails when more than half
  of users hold it — typically because Connect's default Agent profile includes
  it. Not applicable when outbound calling is disabled; SKIPPED when the
  instance does not report the setting.
- `sec-outbound-dest-001` samples the 100 most recent agent-dialed, callback,
  API-started, and external-participant (`EXTERNAL_OUTBOUND`) voice contacts from
  the last 14 days, plus every phone-number quick connect, and compares each
  destination's country with those of the instance's own numbers. `+1` is split
  into US/Canada and each Caribbean/Atlantic NANP member (for example `+1-876`
  Jamaica, `+1-809` Dominican Republic), so those calls are not mistaken for
  domestic ones. `TRANSFER` contacts are excluded because their endpoint is the
  original caller, not a destination.
  Calls to non-geographic codes commonly used for fraud (+870, +881, +882, +883,
  +979) fail at HIGH; calls to countries where the instance holds no number fail
  at MEDIUM. The outbound country allowlist itself is AWS-managed and cannot be
  read through the API. If any sampled contact cannot be read, the result is
  SKIPPED rather than a pass on a partial sample. Dialed numbers are reduced to their calling code in
  memory and never stored or logged; the report records counts per code. This
  control needs `connect:SearchContacts` and `connect:DescribeContact`; disable
  it in configuration if contact-record access is not acceptable.
- `sec-fraud-alerting-001` passes when an AWS Cost Anomaly Detection monitor
  covering Amazon Connect has an IMMEDIATE or DAILY alert, or an AWS Budget
  filtered to Amazon Connect (by `CostFilters` or `FilterExpression`) has at
  least one notification; a budget with no notification alerts no one and does
  not count. Alert thresholds are recorded but not judged. If any source cannot
  be read, the result is SKIPPED rather than claiming no alerting. Weekly-only alerts or a monitor with no
  subscription fail at MEDIUM; nothing at all fails at HIGH. Monitors in an AWS
  Organizations management account are not visible from a member account, and
  the evidence is read once per account per run. Both services are
  partition-global; in AWS GovCloud (US), where neither exists, the control is
  SKIPPED. See [AWS partition support](user-guide.md#aws-partition-support) for
  the assessment's release scope.

`sec-federation-001` returns PASS for SAML federation, where MFA is centrally
enforceable and auditable at the IdP. `EXISTING_DIRECTORY` and `CONNECT_MANAGED`
return FAIL, each with its own remediation and severity: directory-backed
instances (MEDIUM) can enforce MFA through RADIUS on the AWS Directory Service
directory, so the gap is that MFA is unverified, while Connect-managed instances
(HIGH) have no agent MFA path, and because identity management cannot be
changed on an existing instance, moving to SAML means a new instance. A missing or
unrecognized identity type returns SKIPPED rather than being treated as
Connect-managed. FAIL carries the Manual Review disposition rather than Control,
because `IdentityManagementType` cannot prove MFA is *absent*, only that the
instance does not evidence it. As a manual review it is non-scoring and is not
exported to Security Hub CSPM. Earlier releases returned PASS for every identity type,
which made a Connect-managed instance with no MFA anywhere read as reassurance.

### Reliability — 18 controls

| Control ID | Name | Severity | Disposition | Executor |
|---|---|---|---|---|
| `ai-ops-cross-region-001` | Bedrock Cross-Region Inference Availability | Low | Informational | BaseCheck |
| `res-quota-config-001` | Configuration Object Quota Utilization | Medium | Control | BaseCheck |
| `res-quota-headroom-001` | Concurrent Calls Quota Headroom | High | Control | BaseCheck |
| `res-quota-growth-001` | Call Volume Growth Against Quota | Medium | Control | BaseCheck |
| `res-acgr-config-001` | Amazon Connect Global Resiliency Configuration | Low | Informational | BaseCheck |
| `res-acgr-identity-001` | ACGR Identity Management (SAML required) | High | Control | BaseCheck |
| `res-acgr-tdg-status-001` | ACGR Traffic Distribution Group Status | High | Control | BaseCheck |
| `res-acgr-traffic-dist-001` | ACGR Traffic Distribution Inventory | High | Informational | BaseCheck |
| `res-acgr-failover-test-001` | ACGR Failover Testing Evidence | High | Control | BaseCheck |
| `res-acgr-numbers-001` | ACGR Phone Number Binding | High | Manual Review | BaseCheck |
| `res-cloudwatch-001` | CloudWatch Alarm Coverage | High | Control | BaseCheck |
| `res-carrier-diversity-001` | Phone Number Country Inventory | Medium | Informational | BaseCheck |
| `res-hardcoded-routing-001` | Hardcoded Routing Configuration | Low | Informational | BaseCheck |
| `res-lambda-dependency-001` | Lambda Error Routing Completeness | Medium | Control | BaseCheck |
| `res-acxd-error-routing-001` | Agentic CX Error and Idle-Timeout Routing | High | Control | BaseCheck |
| `res-flow-errors-001` | Non-Lambda Error Routing Completeness | High | Control | BaseCheck |
| `res-flow-loops-001` | Contact Flow Loop Detection | Medium | Control | BaseCheck |
| `journey-res-001` | Dead-End Caller Path | High | Control | Journey |

Configuration quota utilization compares standard queues with the named
instance queue quota. It treats `Flows per instance` and `Contact flows per
instance` as names for the same quota and applies any instance-specific limit.
It reports headroom only for measured resources. If any count is incomplete,
it returns `SKIPPED` when the measured resources have headroom and `FAIL`
when a measured resource reaches the warning threshold.
Unexpected user or phone-number count failures produce an `ERROR` finding
with the AWS error code when available. An access denial leaves the affected
count unmeasured.
Phone number utilization requires a complete instance listing and confirmation
that no traffic distribution groups are involved. The ACGR binding review and
directly claimed number country inventory report `SKIPPED` when their phone
number lists are incomplete.

### Cost Optimization — 16 controls

| Control ID | Name | Severity | Disposition | Executor |
|---|---|---|---|---|
| `cost-unused-001` | Unused Resources Check | Low | Manual Review | BaseCheck |
| `cost-inefficient-001` | Inefficient Resource Allocation Check | Medium | Manual Review | BaseCheck |
| `cost-oversized-001` | Oversized Configuration Check | Low | Manual Review | BaseCheck |
| `cost-usage-metrics-001` | CloudWatch Usage Metrics Analysis | Medium | Manual Review | BaseCheck |
| `cost-unused-numbers-001` | Claimed Phone Number Inventory | Medium | Informational | BaseCheck |
| `cost-premium-features-001` | Premium Feature Enablement Inventory | Low | Informational | BaseCheck |
| `cost-hours-mismatch-001` | Hours of Operation Inventory | Low | Informational | BaseCheck |
| `ai-ops-model-cost-001` | AI Prompt Model Cost Review | Low | Manual Review | BaseCheck |
| `cost-containment-001` | Self-Service Containment Analysis | High | Manual Review | Journey |
| `cost-wait-time-001` | Queue Callback Availability Review | High | Manual Review | BaseCheck |
| `cost-occupancy-001` | Agent Occupancy Monitoring Guidance | Medium | Informational | BaseCheck |
| `cost-fcr-001` | Returning Caller Pattern Review | Medium | Manual Review | BaseCheck |
| `cost-acw-001` | After-Contact-Work Monitoring Guidance | Low | Informational | BaseCheck |
| `cost-data-continuity-001` | IVR-to-Agent Data Continuity | Medium | Manual Review | BaseCheck |
| `cost-self-service-tier-001` | Legacy DTMF-Only Self-Service | Low | Manual Review | BaseCheck |
| `journey-scope-001` | Dormant Flows Detected | Low | Manual Review | Journey |

The unused resources, inefficient allocation, and oversized configuration
checks share a paginated `connect:SearchUsers` inventory per instance. The
checks use user counts and routing-profile assignments and report aggregate
evidence. They are skipped if the user inventory cannot be read completely.

Queue Callback Availability Review records any callback gaps found in readable
flows with a valid start action. Without a detected gap, unreadable flow content
or a missing or invalid start action yields `SKIPPED`. A complete review with
no reachable queue transfers yields `NOT_APPLICABLE`.

IVR-to-Agent Data Continuity records how many flows could be analyzed. It
reports candidates found in readable flows with a valid start action. If any
flow is unreadable or lacks a valid start action and no candidate was found,
the result is `SKIPPED`.

`cost-occupancy-001` and `cost-acw-001` return informational `SKIPPED`
outcomes because the assessment leaves these measurements to a separate
historical review. The guidance points to Occupancy (`AGENT_OCCUPANCY`) and
Average after contact work time (`AVG_AFTER_CONTACT_WORK_TIME`). Both
executors produce the guidance locally. [Amazon Connect metric definitions](https://docs.aws.amazon.com/connect/latest/adminguide/metrics-definitions.html)

The CloudWatch usage check uses 30 days of voice concurrency. A zero peak or
missing datapoints triggers manual review of activity across all channels. The
phone-number and hours-of-operation inventories follow pagination. The phone
inventory covers numbers claimed directly to the instance. Its 30-day holding
cost reference covers only U.S. DID numbers at the published US West (Oregon)
rate. Traffic distribution group numbers and actual charges require separate
reconciliation. [Amazon Connect Customer pricing](https://aws.amazon.com/products/connect/customer/pricing/appendix/#Global_Telephony)

### Operational Excellence — 8 controls

| Control ID | Name | Severity | Disposition | Executor |
|---|---|---|---|---|
| `ops-logging-001` | Contact Flow Logging | High | Control | BaseCheck |
| `ops-early-media-001` | Early Media for Outbound Calls | Low | Manual Review | BaseCheck |
| `ops-auto-resolve-001` | Best Available Text-to-Speech Voice | Low | Informational | BaseCheck |
| `ai-ops-kb-sync-001` | Connect AI Agents Knowledge Base Lifecycle and Ingestion Health | Medium | Control | BaseCheck |
| `ai-ops-bedrock-logging-001` | Bedrock Model Invocation Logging | Medium | Control | BaseCheck |
| `ops-acxd-handoff-001` | Agentic CX Handoff Inventory | Low | Informational | BaseCheck |
| `ops-acxd-escalation-001` | Agentic CX Escalation Path Review | Medium | Manual Review | BaseCheck |
| `ops-unreachable-blocks-001` | Unreachable Contact Flow Blocks | Low | Manual Review | BaseCheck |

### Performance Efficiency — 3 controls

| Control ID | Name | Severity | Disposition | Executor |
|---|---|---|---|---|
| `perf-lambda-count-001` | Lambda Usage Structure Review | Low | Informational | BaseCheck |
| `perf-sequential-lambda-001` | Sequential Lambda Invocations | Low | Manual Review | BaseCheck |
| `perf-flow-complexity-001` | Contact Flow Structure Review | Low | Informational | BaseCheck |

## Generative AI coverage

Contact centres are where generative AI reached production first, and the
failure modes are new: caller-controlled text reaching a prompt unchanged, a
knowledge base quietly failing to ingest, an unguarded model answering customers
directly, a model invocation with no record of what was said.

Nine controls cover it. Three inspect only the Amazon Connect side of an Agentic
CX Designer handoff; the other six use existing Connect AI agents (formerly
Amazon Q in Connect) and Bedrock read APIs. They are deliberately **not** a
separate pillar — an unguarded model is a security finding, a stalled knowledge
base is an operational one, and reporting them anywhere else would hide them
from the people who own the fix. This section is a cross-cutting index into the
pillar tables above, not an additional set of controls: every control below is
counted exactly once, in its own pillar.

| Check | Pillar | Severity | What it looks for |
|---|---|---|---|
| `ai-ops-guardrail-001` | Security | High | Connect AI agent assistants serving customers with no AI guardrail attached |
| `ai-ops-encryption-001` | Security | Medium | Connect AI agents on AWS-owned keys instead of a customer-managed KMS key |
| `ai-ops-kb-sync-001` | Operational Excellence | Medium | Knowledge-base ingestion health and content lifecycle — a stale base answers confidently and wrongly |
| `ai-ops-bedrock-logging-001` | Operational Excellence | Medium | Bedrock model-invocation logging disabled, leaving no record of what was said |
| `ai-ops-model-cost-001` | Cost Optimization | Low | Prompt model selection against the work each prompt actually does |
| `ai-ops-cross-region-001` | Reliability | Low | Cross-region inference profile availability for the models in use |
| `ops-acxd-handoff-001` | Operational Excellence | Low | Redacted inventory of reachable Connect handoffs, configured workspace/application/alias references, and optional feature presence |
| `ops-acxd-escalation-001` | Operational Excellence | Medium | Manual review of reachable Agentic CX handoffs without an authored condition whose exact token is `Escalation`; this does not prove a successful escalated-to-agent runtime outcome |
| `res-acxd-error-routing-001` | Reliability | High | Reachable Agentic CX handoffs missing idle-timeout or catch-all error routes |

Run only this set:

```bash
amazon-connect-assessment --region us-east-1 --checks \
  ai-ops-guardrail-001 ai-ops-encryption-001 ai-ops-kb-sync-001 \
  ai-ops-bedrock-logging-001 ai-ops-model-cost-001 ai-ops-cross-region-001 \
  ops-acxd-handoff-001 ops-acxd-escalation-001 res-acxd-error-routing-001
```

The six Connect AI agents and Bedrock controls report **Not Applicable** when no
relevant integration exists. The three Agentic CX controls report **Not
Applicable** only after complete flow analysis finds no reachable
`ConnectParticipantWithAgenticCX` action. Incomplete clean evidence is Skipped;
a known structural defect still fails. These controls call no Agentic CX APIs
and do not inspect application internals or expose context-variable values.

`sec-prompt-inject-001` is deliberately **not** listed here. It reviews
potentially unsafe dynamic content in SSML and agent-facing prompts. No model is
involved, and a review candidate is not proof of an exploit. It is a Security
manual-review record and appears in that pillar's table.

Amazon Lex guardrail posture is **not** covered. An earlier check that claimed
to cover it could not read a bot's configuration, so it failed every Lex
integration it found regardless of how that bot was actually configured; it was
removed rather than left in the report. Reimplementing it requires reading the
bot's own configuration rather than inferring posture from the Connect
integration alone.

What *is* covered for Lex is where a bot's conversations end up:
`sec-lex-convlogs-001` reads each associated bot alias's conversation-log
settings and fails when audio logging writes caller recordings to S3 with no
customer-managed key. It appears under Security rather than here, for the same
reason as `sec-prompt-inject-001` — Lex is intent recognition, not a generative
model, and counting it as AI coverage would overstate what this tool inspects.

## Connect-side Agentic CX execution

The three Agentic CX controls inspect reachable
`ConnectParticipantWithAgenticCX` actions in parsed customer-authored flows.
They exclude Amazon default sample flows and aggregate one outcome per control
and instance. `ops-acxd-handoff-001` inventories the reachable Connect-side
workspace, application, and alias references plus optional feature presence and
context-variable names; values are never retained. `ops-acxd-escalation-001`
checks whether a reachable handoff has an authored condition operand whose
case-insensitive exact token is `Escalation`. It reports missing exact tokens as
manual-review candidates because the token does not prove that escalation
succeeded or reached an agent at runtime, and human escalation depends on
workload intent.
`res-acxd-error-routing-001` requires `InputTimeLimitExceeded` and
`NoMatchingError` routes. `NoMatchingCondition` is reported as the readable
**Other outcome** branch but does not substitute for either required reliability
route.

The evidence retains flow/action identity, configured field names, and raw route
tokens, but never context-variable values. Optional `ContextVariables`,
`SpeechRecognitionConfiguration`, and `AudioFillerConfiguration` are inventoried
without becoming required. A known defect fails even if another flow is
incomplete. A clean incomplete scan is Skipped. Not Applicable is emitted only
when complete analysis finds no reachable Agentic CX action. These controls call
no Agentic CX APIs and cannot prove anything about application prompts, tools,
logic, deployment, or runtime outcomes.

## Hardcoded routing execution

`res-hardcoded-routing-001` requires parsed customer-authored flow content, so
`--skip-flow-analysis` excludes it from the selected execution plan. When flow
analysis is enabled, it is an informational inventory control: a complete empty
flow inventory reports `Pass` with zero observed literals, while observed
literals remain review context rather than a scored failure. Incomplete parsing
reports `Skipped` with the partial inventory retained. AWS sample flows are
excluded and phone-number values are masked.

## Journey-backed execution

The four Journey-backed controls use entry-point and contact-flow topology, but
they are catalog records rather than a second findings model:

- `sec-flow-auth-001` evaluates authentication patterns under Security.
- `cost-containment-001` evaluates self-service opportunities under Cost
  Optimization.
- `journey-res-001` evaluates structural dead ends under Reliability.
- `journey-scope-001` inventories flows not reachable from any discovered
  entry point under Cost Optimization.

The journey pipeline discovers entry points on every channel (voice, SMS,
WhatsApp, and inbound email flow associations, plus flows observed starting
contacts through `GetMetricDataV2`), builds an instance-wide
flow graph, and performs bounded static path enumeration. Topology and path
construction resolve static `ContactFlowId` values supplied as bare IDs or
Connect contact flow ARNs against the same parsed inventory. Enumeration defaults
to a maximum depth of 50 and 200 paths per entry point, with a fixed cap of
5,000 paths per instance. Path-local cycle
edges are pruned, while the separate iterative structural closure still reaches
every statically resolvable node. A depth, path, or step cap, dynamic target, or
unresolved flow reference marks enumeration incomplete. A successful queue
transfer ends the path, while configured at-capacity and error branches are
followed. Successful `CreateCallbackContact` continues through its authored
next action, or records a callback outcome when the flow supplies no
`NextAction`. Error branches are still traversed. A configured success target
that is missing from the graph marks journey coverage incomplete. External
phone transfers follow configured failure routes and continue
after the remote party disconnects when **Resume flow after disconnect** is enabled.
A resumable voice transfer also has an external-transfer outcome for callers
who hang up before the flow resumes.
When `TransferParticipantToThirdParty` omits `ContinueFlowExecution`, an
authored default transition (`NextAction`) indicates resume mode. An omitted
setting with no default transition means the transfer ends the flow. A resumable
transfer with no readable default continuation marks journey coverage incomplete.
The model classifies `EndFlowExecution` as a disconnect. The actual contact
outcome can depend on runtime state.
Connect flow modules are outside the fetched contact-flow inventory and
remain unresolved. These limits prevent an exhaustive-runtime claim: a known
structural defect can still fail, while clean
but incomplete evidence is not treated as proof that every possible route is
safe. The pipeline emits one aggregate outcome for each selected Journey-backed
control. `--skip-flow-analysis` excludes all controls that require flow analysis,
including these four.

## Filter behavior

Selection uses AND semantics. The tool first applies flow-analysis availability,
then pillar, effective severity, explicit `--checks` inclusion,
`--exclude-checks`, and config `enabled: false` settings. A control must survive
every active filter. Severity filtering uses the declared or configured
severity, not a dynamically escalated one.

`--checks`, `--exclude-checks`, config keys, and validation accept canonical IDs
and the two legacy aliases described in [Canonical identity and evidence
contract](#canonical-identity-and-evidence-contract). Inputs are normalized and
deduplicated before selection. `--list-checks` displays the unified selected
controls, including Journey-backed controls, with effective severity and
disposition. It never displays an alias. The table above shows catalog default
severities; configuration can override a BaseCheck severity. In this checkout,
`config/assessment_config.yaml` disables `ops-auto-resolve-001` and raises
`cost-unused-001` from Low to Medium.

Examples:

```bash
# List controls selected by the effective configuration without calling AWS
# From the repository root, the bundled config selects 67 of 68 controls
amazon-connect-assessment --list-checks

# Select one BaseCheck control and one Journey-backed control
amazon-connect-assessment --region us-east-1 \
  --checks sec-cloudtrail-001 journey-res-001

# Exclude flow analysis and every flow-dependent control, including
# res-hardcoded-routing-001
amazon-connect-assessment --region us-east-1 --skip-flow-analysis
```

## Permissions and closure

[`docs/iam-policy-template.json`](iam-policy-template.json) is the canonical
read-permission document. The equivalent deployable template is
[`cloudformation/AmazonConnectSelfAssessmentPolicy.yaml`](../cloudformation/AmazonConnectSelfAssessmentPolicy.yaml).
A denied or incomplete read produces `Skipped`, not an unqualified pass.

Use each record's methodology in the HTML, JSON, or CSV report when validating a
result. Control evidence can support posture closure. Manual-review evidence
identifies what a person must verify. Informational evidence records inventory
and planning context.
