# Architecture

AWSherlock keeps AWS authentication, collection, normalized facts, evaluation
and presentation separate. Python >=3.11 is required. The investigation engine
adds no dependencies or AWS API calls.

## Data flow

1. `aws/session.py` verifies the caller/expected account and creates `ScanContext`.
   Collectors receive that context and use its cached SDK clients.
2. `registry.py` describes 22 services, seven default selections, 78 checks and
   normalized fact allowlists. Collectors retain valid facts alongside sanitized
   `CollectionIssue` failures. No secret-value retrieval occurs.
3. `snapshot.py` saves normalized Resources and positive Relationships as schema
   v2. Readers validate historical v1/v2 without enrichment. `relationships.py`
   reconciles exact logical endpoints and locators; missing edges are unknown.
4. `evaluation.py` reuses registered deterministic rules to produce a scope-local
   `Report`. Required missing facts and failed reads remain incomplete coverage.
5. `leads.py` correlates that exact Report with its snapshot through immutable
   indexes in `correlation.py`. Five existing Lead patterns and IDs are unchanged.
6. `investigation_engine.py` adapts those Leads once per scope. The engine uses
   `investigation.py`'s support adapter and `lead_delta.py`'s locator gates, then
   attaches typed evidence references, conditions, priority factors and actions.
   `investigation_models.py` serializes detached, deterministic schema-v1 results.
7. `reporting.py` renders contextual JSON/HTML. `html_report.py` preserves exact
   live/offline scope reports and assembles existing sections plus investigations.
   `investigation_graph.py` builds bounded graph data; Jinja2 escapes HTML and
   script JSON, while inline JavaScript creates SVG with DOM APIs/textContent.

Report-only HTML callers still work with an explicit context-unavailable state.
Supplied evaluation reports retain check/resource selectors and suppression
annotations; investigations do not reevaluate excluded findings into existence.
Default scan JSON, Lead v2, Evidence Pack v1, Coverage Diagnostics v1, diff and
Lead Delta contracts remain unchanged. Contextual output is a separate artifact.

## Agent

`agent/` answers questions with the pipeline above. `session.py` owns in-memory scans,
the allowed regions and the scan limit. `tools.py` wraps collection, findings, leads,
investigations and coverage as read-only JSON functions. `loop.py` runs Claude on Amazon
Bedrock or the Anthropic API and is the only module that imports the optional Anthropic
SDK. `server.py` offers the same tools over MCP and is the only module that imports the MCP
SDK. `citations.py` compares cited IDs with reports, and `command.py` prints citations and
gaps itself. Neither SDK is loaded by any other command.

The model selects and explains; it cannot create findings, change severities, widen the
scope, write files or call other AWS APIs. Collected text reaches it only as JSON tool
results. A region is scanned as one scope together with IAM, because role correlation is
scope-local. See the [design](superpowers/specs/2026-12-23-agent-core-design.md).

`load/` measures CloudWatch metrics. `collect.py` turns 14 days into one value per day,
`rules.py` turns those into trends and findings without AWS, and saved measurements go through
the same rules. See the [design](superpowers/specs/2026-12-23-load-design.md).

`subscription.py` asks the user's own Codex or Kiro instead, or opens Claude Code with the question and takes its answer back. `plans.py` finds
out which of them are signed in. Codex gets our instructions as its model instructions; if a
newer version refuses a setting, the question is sent once more without them.
`exchange.py` shares the scans with the MCP server that program starts, through a private
temporary folder. See the [design](superpowers/specs/2026-12-23-subscriptions-design.md).

## Interactive screen

`screen/` is the default entrance for a person at a terminal. `app.py` has the
layout, the input and the scope. The rest of the app is in classes it inherits from: `looking.py` has the commands
that scan and show, `keeping.py` those that save, `settings.py` the profile and model, `asking.py` questions and
goals, and `working.py` what runs in the background. `commands.py` lists what can be typed. `views.py` turns existing
results into text, and `theme.py`, `hero.py` and `night.py` hold the look.
`cards.py` draws the boxes from dots; their paper, `theme.LENS`, keeps the particles out.
`backdrop.py` paints the particles into empty cells as Textual's last drawing step, and between
Textual's updates writes only the changed dots straight to the terminal. It uses a private class
and the app's private `_display`, so check both when Textual is upgraded. It reuses `agent/session.py`, so scans, limits and answer
checks are the same for every model. AWS text is always passed as literal text, never markup.
Textual is imported only here, and by no command.

`cli.py` opens the screen for a person. For other programs it has `scan`, `cicd` and `mcp`, which the help page
does not list. `terminal.py` prints the few lines there are without the screen, in the same colors. See the
[design](superpowers/specs/2026-12-23-harness-screen-design.md).

`updates.py` asks PyPI for the newest version at most every four hours, only for a person at the screen,
and installs it only on `/update` or `--update`, with the installer AWSherlock came from.

`escalation.py` reads the IAM facts of a whole snapshot for ways to become administrator. It is not a
check, because it needs all identities at once.

`fixes.py` writes corrections as AWS operations with parameters. Tests hold each one against botocore's
service definitions. Names from the account are checked before they reach a command.

## Pipelines

CodeBuild and CodePipeline are ordinary registered services. `BatchGetProjects` returns
plaintext variable values and webhook secrets, so `collectors/codebuild.py` turns the
response into facts immediately and keeps names only.

`workflows/` reads GitHub Actions files from one local folder: `reader.py` parses bounded,
untrusted YAML, `rules.py` holds the five AWSH-GHA checks, and `links.py` joins a job to a
role in an existing scan by exact ARN. Workflow findings are not `Finding` objects, because
a file has no AWS account, and they are never saved in snapshots. See the
[design](superpowers/specs/2026-12-23-cicd-design.md).

## Evidence boundaries

Observed conditions cite exact Finding or Relationship references. Inferred
review associations cite the conjunction's evidence and list assumptions.
Unassessed access, reachability, criticality and exploitability remain unknown.
Identity conflicts block priority and move candidate observations to unknown;
no conflicting candidate relationship becomes a solid observed graph edge.

Coverage is scoped. Service COMPLETE means selected supported evaluation, never
exhaustive inventory, effective access, or account security. Scope gaps remain
visible even when no investigation can be generated. Relevant incomplete
coverage, missing policy context and unsupported relationship schemas are
attached to each investigation. No temporal resolution state is invented:
Lead Delta continues to require a validated false predicate for disappearance.

## Maintenance boundaries

New Lead patterns belong in the existing correlation registry. An adapter must
map each new observed statement to explicit supporting predicates before the
engine accepts it; unmapped statements fail closed. Priority categories should
remain small, bounded and versioned independently from finding severity.

The Evidence Pack and engine deliberately reuse current Lead Delta support
gates through `assess_lead_support`; a future extraction into a dedicated support
module may reduce private-helper coupling. This release avoids moving existing
comparison policy or changing its semantics. Historical snapshots lack optional
relationship-family completion and IAM incarnation IDs; these remain explicit
limitations. No routing/NACL analysis, effective-policy simulator, arbitrary tag
criticality inference, remediation or confirmed attack-path model is included.

Scope-wide contextual coverage shares `coverage_intelligence.coverage_issue_rows`
with Coverage Diagnostics, using exact bounded reason and operation allowlists
for all supported services. The historical Evidence Pack export policy remains
separate for compatibility. Collectors additionally normalize known throttling
and request-timeout codes; no new retry loop or global retry override was added.
