# Containerized agent runtime

Version 0.3 defaults to direct project editing. The TUI and CLI mount their launch directory read/write at /workspace. The operator can select another directory with /workspace or --project. CLI --isolated, and engagement runs without --project, work in a local untracked directory under .argo/<project>/<run>/ (the tree carries its own .gitignore and is never pushed). /isolated, --import and --continue use disposable mode. Generated code executes inside Docker; the trusted controller communicates with Docker, model endpoints and the separate MCP broker.

## Model selection

F2 or /model opens persistent endpoint settings. The coordinator and coder roles can share one profile or use two, and the reviewer and named specialists point at their own. Every role resolves to an endpoint; Argo has no built-in model.

| Protocol | Generation | Discovery | Credential |
| --- | --- | --- | --- |
| Ollama | /api/chat, schema-constrained NDJSON | /api/tags | Optional Bearer |
| OpenAI-compatible | /chat/completions, SSE or JSON | /models | Optional Bearer |
| Anthropic-compatible | /messages, SSE or JSON | /models | Optional x-api-key |

HTTP(S) URLs accept custom hosts, ports and proxy prefixes. An empty path defaults to /v1 for compatible APIs. Existing API-root paths are preserved; full generation URLs are accepted. No model-name allowlist or silent provider fallback applies to coding. Manual IDs work when discovery is unsupported.

OpenAI output modes are prompt-only JSON, JSON object and JSON schema. Prompt-only is the broadest default because compatible servers differ in response_format support. The token field can be max_tokens or max_completion_tokens. Anthropic uses a separate system field, merged adjacent turns and anthropic-version 2023-06-01. Responses API-only endpoints and proprietary authentication extensions are not supported by the Chat Completions adapter.

Outputs are parsed and validated against the controller's JSON schema. The reader handles Ollama NDJSON, OpenAI deltas and Anthropic text deltas, rejecting incomplete streams and explicit provider errors. HTTP errors do not expose response bodies. Requests have a 5-second connect deadline, a 300-second metadata/discovery budget, a 1,200-second generation stream budget (no per-chunk idle cap) and a 16 MiB HTTP response bound (the authenticated child output remains bounded at 8 MiB). Generated code and tool output cannot reconfigure providers.

References: [OpenAI Chat Completions](https://developers.openai.com/api/reference/resources/chat), [Anthropic Messages](https://platform.claude.com/docs/en/api/messages/create), [Anthropic streaming](https://platform.claude.com/docs/en/build-with-claude/streaming).

## Settings and credentials

The controller atomically persists ~/.argo/models.json with private permissions. ModelSettings contains an active profile name and up to 30 uniquely named CodingProfile objects. Each profile contains name, protocol, base_url, model, credential, output_mode, token_parameter, optional max_tokens and optional context_window. The credential field is a Hush secret name, never an API key.

The TUI provides profiles, discovery, an explicit synthetic model test and manual entry. Its main form shows only profile, connection, endpoint, model and credential name. Advanced settings hold profile naming, OpenAI-specific compatibility fields and token overrides. Discovery choices appear only after a successful listing. Save affects subsequent tasks; an active task's profile is immutable. Model selection does not change the project. Settings are global and used by the CLI; explicit --planner retains a local coordinator override.

Authenticated calls invoke hush run --name NAME --env ARGO_PROVIDER_KEY --redact with the fixed argo.provider_worker module. The request arrives over stdin; the key is injected into that native child, removed from its environment after reading, and used only for the selected endpoint. The child returns filtered results and cannot execute model code or arbitrary commands. Neither keys nor the Hush vault enter Docker. Unauthenticated profiles make no credential lookup.

Selecting a remote profile authorizes sending task context and selected source to its endpoint. Source redaction is pattern-based, not complete data-loss prevention. Model tests send a synthetic JSON request without project source.

## Agent loop and tools

The coordinator chooses an action and parameters. The controller validates both the envelope and selected tool schema, executes a reviewed adapter, and retains bounded assistant/action/result turns. The coder receives the original task, edit instruction, selected source and latest test feedback.

Coder output for each requested path is exactly one of `edits` (preferred for existing files), `content` (a complete source string) or `lines` (an array of source-code lines). Each edit is an exact unique `old_text`/`new_text` replacement against the current workspace; empty `old_text` may only create a new or empty file. Duplicate or missing matches fail closed and retry. Complete `content`/`lines` remain valid for new files. The controller always generates coding output in prompt mode, even when the selected profile requests JSON object or JSON schema, so constrained decoding cannot rewrite source identifiers. Line arrays are joined with newline characters. The existing file-content budget still applies after joining or patching; model-selected paths remain restricted to the requested edit paths.

`code.edit` optionally accepts `context_paths`, an explicit list of existing visible files to supply alongside the files being edited. This lets a focused repair include its actual dependencies and tests without resending unrelated source. Omitting it preserves the prior behavior of filling the available coding context from the workspace. The model's API-derived capacity and output ceiling remain unchanged, and every requested context path must resolve in the visible workspace.

For OpenRouter profiles using JSON output modes, coordination generation sets `provider.require_parameters=true` so routing requires support for the requested parameters, as described in [OpenRouter's structured-output guidance](https://openrouter.ai/docs/guides/features/structured-outputs). Coding generation always uses prompt mode. No upstream provider is pinned and other compatible endpoints receive no routing option. Numeric HTTP failures embedded inside a generation stream retain their sanitized status through Hush; transient failures use the existing bounded retry policy, while authentication, billing and rate-limit failures remain non-retryable. Anthropic `api_error` and `overloaded_error` events receive the same transient treatment. Unknown errors still fail explicitly, without exposing provider response bodies.

| Tool | Behavior |
| --- | --- |
| workspace.list / workspace.read | Bounded relative-path source access |
| code.edit | Selected coder applies unique `old_text`/`new_text` patches, or complete contents for new files |
| python.run | Fixed Python executable with one workspace script |
| python.tests | Fixed pytest invocation over the project |
| node.tests | Serial Node test runner over 1–40 tests/argo-security/*.test.cjs files, with a suite deadline of min(300, 50s per file) |
| project.tests | Installed Vitest suite with the existing project configuration and bounded serial execution |
| security.inventory | Technologies, resolved packages, manifest hashes and coverage gaps |
| security.cves | Refresh/reuse inventory-matched advisories; pages of 30 candidates |
| security.advisory | Known candidate detail with CVE-based NVD/EPSS/KEV enrichment |
| security.validation | Attach same-run test evidence and an interpretation to a known CVE candidate |
| findings.list | Page through persisted finding IDs, hypotheses and verification states |
| findings.test | Execute a dedicated regression and positive/negative controls for one finding |
| findings.verdict | Interpret that finding's latest unchanged runtime test evidence |
| findings.defer | Record an observed blocker and required prerequisite as incomplete coverage |
| bandit.scan | Recursive Bandit scan |
| security.review | One local reviewer: foundation, vulnllm or qwen; optional 1–3 known candidate IDs |
| security.review_all | All three reviewers concurrently on the selected paths and advisory context |
| web.request | One HTTP GET/HEAD/OPTIONS to an authorized origin through the engagement broker |
| web.crawl | Same-origin link crawl through the broker, bounded to depth 2 and 10 pages |
| mcp.TOOL | Remote tool intersected with operator policy |
| finish | Saves the result and code diff |

Python implementation changes require passing pytest against unchanged file contents. Dedicated finding regressions can intentionally fail while demonstrating a defect, as described below. Non-Python text edits can complete with a recorded lack of runtime verification. Python 3.12, standard library, pytest, Bandit and a digest-pinned Node.js 22 binary are installed. Node tests use already available project dependencies; npm and network installation are unavailable. Targeted Node controls do not run the full project suite. `node.tests` runs those files serially with `--test-concurrency=1` and a suite deadline of min(300, 50 seconds per file); a reached limit returns exit 124 with partial TAP and keeps the worker. `project.tests(runner="vitest")` runs the installed `node_modules/vitest/vitest.mjs` with the project's existing configuration, one worker, no file parallelism and a private JSON report. It accepts no arbitrary command or flags. Success requires a nonempty suite with every test passing, no pending tests, exit zero and unchanged exported source/manifests. Once attempted during an edit, a failed, empty, skipped or outdated project suite blocks completion until a successful rerun. Other languages still record missing runtime coverage. Generated tests are not independent security proof.

## Scoped web tools

`web.request` and `web.crawl` exist only when `run_agent` receives an `Engagement` whose actions enable `web_observe` or `web_validate`. The controller checks the engagement authorization before the run starts; a draft, expired or modified engagement refuses to start instead of running without web tools. The CLI selects it with `argo agent 'TASK' --engagement ENGAGEMENT.json`; the TUI passes the case loaded with `/open` once authorized.

Every request leaves through `HTTPBroker`, the same adapter the legacy engagement validation uses. It accepts only the exact declared origins, refuses excluded route prefixes, permits only the methods the engagement declares, chosen from GET, HEAD, OPTIONS and the non-destructive writes POST, PUT and PATCH, rejects credentials and fragments in URLs, resolves the hostname for each request, refuses link-local, multicast, unspecified, reserved and unscoped private addresses (metadata endpoints included), never contacts host management ports 22, 2375, 2376 and 11434, and connects only to the validated address, verifying the connected peer. Redirects stay inside the same checks, are limited to three hops and consume the request budget; transport errors and HTTP 502/503/504 are retried at most twice and also consume it. A write method needs a declared content type (`application/json`, `application/x-www-form-urlencoded` or `text/plain`) and accepts a text body of at most 8 KiB; it is sent exactly once, is never retried and never follows a redirect, so a write cannot be replayed twice or to another location, and its response keeps the request body hash and `followed_redirects: 0` as evidence. When the engagement declares `scope.write_path_prefixes`, a write is refused unless its path starts with one of those canonical prefixes, in `normalize`, again in the broker before any traffic and in probe validation; an absent list keeps the released method-only behaviour and the run records it as a coverage gap, never as clean scope. DELETE and every other method stay refused. Requests are rate-limited per target and capped by `limits.max_total_target_requests`. Responses over 64 KiB are refused; logged headers are an allowlist without cookies or authorization; model-visible bodies are truncated to 8 KiB and remain untrusted data.

`web.crawl` fetches same-origin HTML links only, respects the same scope, exclusions and request budget, deduplicates URLs, never leaves the starting origin and stops at depth 2, 10 pages or the engagement budget, marking the result truncated. Every page observation is recorded as `web_observation` evidence; findings cite the `web.request` or `web.crawl` evidence ID.

With `web_validate`, `web.nuclei` and `web.zap` are offered as well. Nuclei runs the curated template subset pinned in `data/nuclei-templates.lock.json` (source commit, per-file SHA-256 and aggregate; every file is verified before launch and includes no OAST, headless, fuzzing or code-execution templates). ZAP runs the baseline spider and passive scan. Both run in digest-pinned images from `data/scanners.lock.json` on an internal Docker bridge network with the operator UID/GID, read-only root, dropped capabilities and bounded CPU, memory, PIDs and time. Their only route out of the container is `BrokerProxy`, which accepts absolute-URI GET/HEAD/OPTIONS requests and forwards each one through `HTTPBroker`; other methods are refused. For an approved HTTPS origin the proxy accepts CONNECT, terminates TLS with a short-lived certificate authority whose public certificate is the only material mounted into the scanner, checks the Host header against the tunnel origin, and passes every decrypted GET/HEAD/OPTIONS request through the same `HTTPBroker`; CONNECT to any other origin, mismatched Host headers and other methods are refused. On a Linux Docker engine the proxy binds the bridge gateway address; on Docker Desktop the bridge lives inside its VM, so the proxy binds loopback and a hardened relay container attached to both the internal scanner network and the host bridge forwards scanner traffic to it, leaving the scanner no direct route to the host or the target. Every refused request, missing template or image, non-zero exit, invalid report or exhausted budget is recorded as a coverage gap; a scan that completes without any brokered request is rejected. Findings cite `web_scan` evidence and stay suspected until independently reproduced.

With `web_validate` and an operator-declared `authorization_matrix`, `web.matrix` executes those rows exactly as declared: each row names a role, an origin, a method declared by the engagement, a path and the expected decision (`allowed` or `denied`), optionally forbidding response fields. Credentials are `credential_refs` entries binding a role to one Hush secret and one authorized origin (`Authorization: Bearer` or `X-Api-Key`). A credential with `auth: magic_link` carries a single-use link instead: the child exchanges it at `/api/auth/magic-link/verify`, keeps the returned refresh token in a mode-600 file inside its own cache directory and reuses `/api/auth/refresh` before spending the secret again, so the controller only ever sees the protected response. A `preview_hush_ref` adds a second Hush secret read by a nested child that logs in to the preview gate at `/api/preview/login`; the returned `__Host-portal_preview` session stays in memory and travels to the target origin as `X-Portal-Preview`. Neither the link, the access token nor the preview session reaches the controller, the evidence or the model. Every authenticated row runs in a separate `hush run --name NAME --env ARGO_WEB_CREDENTIAL --redact -- python -I -m argo.webauth_worker` child that removes the secret from its environment, attaches it only to that origin (also across redirects, which never forward it to another origin), and scrubs it from the returned response; the controller and the model never see the value. The child shares the engagement's request budget and deadline. All rows are ordinary `web_matrix_check` evidence. A `denied` row that receives an allowed status produces a suspected `argo.web.matrix-access` finding only when an allowed row on the same method and path succeeded, so a catch-all or broken route is not mistaken for an access-control defect; without that control it is a coverage gap. An `allowed` row whose response contains declared forbidden fields produces a suspected `argo.web.matrix-fields` finding reporting field names, never values. Unexpected statuses and unexecuted matrices are coverage gaps, never clean coverage. Web findings from `web.matrix`, Nuclei or ZAP are verified with the same gate as source findings, using
probes instead of workspace tests: `findings.web_test` runs three separate controller-executed probes
through the broker with the same role-bound credentials — `positive_control` (allowed access works),
`negative_control` (denial works) and `regression` (expected secure behavior: denial, or an allowed
response without the declared forbidden fields). Each probe is recorded as `web_probe` evidence and
consumes the engagement budget. `findings.web_verdict` accepts `reproduced` (controls passed, regression
failed), `refuted` (all passed), `fixed` (the unchanged original reproduction probes now all pass) or
`inconclusive`; conclusive verdicts require bound reviewer approval, and the original probes are locked for
retesting a fix. Because the same session authors the probes and the quote it asserts, `findings.web_retest`
re-checks the recorded finding with two clean-room lanes. Lane 1 is deterministic and model-free: it takes the
verbatim string the discovery relied on (a forbidden body string or header value on the allowed proof probe),
then replays the frozen triple `baseline -> proof -> baseline` three times through the same broker. It confirms
only when the string appears in every fresh proof response, in no fresh baseline response, and both exchanges
keep the status class they had at discovery; each of the nine exchanges is recorded as `web_retest_probe`
evidence, separate from the original `web_probe` records. Lane 2 runs when the finding declares no verbatim
string: a separate isolated session, configured with `argo models --set-role retester PROFILE`, receives only
the recorded exchanges, their statuses and the strings they declare — never the finding id, title, severity,
description or remediation — and answers `confirmed`, `refuted` or `inconclusive` naming the exchange it used.
A failed replay never refutes a finding: it falls back to the reviewer gate. A string that cannot sit inside
the 8 KiB body window a probe records is refused when the finding is tested, so a quote is never asserted
about bytes the evidence does not hold. Reports distinguish a finding confirmed by clean-room replay from one
only the reviewer confirmed, and from an inconclusive one. A reproduced or fixed finding becomes `confirmed`, a refuted one `rejected`. Reports
list findings under Confirmed, Hypotheses, Rejected and Incomplete checks, with coverage gaps in the
last section. General network discovery is still not enabled.

## Project mount

Only an operator-selected canonical directory is mounted. Home and filesystem root are rejected. Models cannot choose another host path, Docker flag or image. Worker inspection checks that exactly one writable bind mount maps the selected project to /workspace. Disposable mode has no bind mounts.

Project mode uses the operator UID/GID; disposable mode uses 65532. Both use offline networking, read-only root, dropped capabilities, no-new-privileges, private process namespaces, default seccomp, 768 MiB memory including swap, two CPUs, 64 processes and bounded /tmp. The project intentionally exposes all its contents to generated Python or Node code, including hidden files. It is not a boundary between files within the project.

The immutable adapter lives in the pinned worker image outside the mount. Model-facing file operations reject traversal, hidden path components, symlinks and hard links, using directory descriptors and O_NOFOLLOW. Edits compare selected files with pre-generation contents before writing; known concurrent changes produce a conflict. This is a best-effort check, not a filesystem transaction or lock against external editors.

Snapshots skip hidden/dependency/build directories, binary/unreadable files and files above 96 KiB. Limits are 1,000 text files in project mode (100 in disposable mode), 2 MiB aggregate and 6 MiB serialized. Oversized snapshots fail visibly. The separate manifests action reads only known manifest/lockfile basenames, with a 2 MiB per-file/aggregate and 100-file limit; this includes lockfiles larger than the source export limit. It preserves descriptor-relative no-follow access and records skipped files. These adapter bounds do not limit executed code to the same files; code can access the whole selected project.

Individual execution has a 50-second deadline; the installed Vitest suite has 300 seconds. Both retain bounded output and descendant cleanup. Cancellation removes the container and detached descendants. Already-written project changes remain after cancellation, timeout or test failure. There is no automatic rollback. Abrupt controller failure can leave a container. This is a development container, not a malware-analysis VM.

Engagement blocks: `--phase matrix`, `--phase scan --origin URL [--nuclei-subset PATH]` and `--phase verify --findings-from RUN_ID [--findings-limit N]` run one bounded part of an engagement. A scan block refuses requests to other authorized origins before any traffic; `--nuclei-subset` limits Nuclei to curated templates under one subdirectory (for example `http/exposures`) and records a coverage gap for the templates outside it, so a slow engagement rate limit does not push one block past the scanner tool deadline. A verify block carries unresolved findings of an earlier saved run in the same state directory, keeps their IDs, processes at most the limit and leaves the rest pending for the next block. A scanner stopped by the tool deadline is recorded as an incomplete coverage gap, not as clean coverage. Default product budget is 30 minutes; an explicit `--deadline` overrides it. Runs write `verification/` scripts with the locked probes of each finding.

## Reports and continuation

Each run stores code snapshots, changes.diff, model metadata, tool records, test-file hashes and integrity evidence. Reports retain kind: isolated_agent for compatibility and add project and coding_profile.

Reopening a mounted-project report does not change the selected directory. Report paths never authorize mounts. Disposable snapshots are verified before restoration. --continue always restores into disposable mode; it never overwrites the current project. /reset clears context without reverting files.

The internal SQL validation fixture in agent_demo.py always uses disposable mode and independently verifies generated code in a fresh container. Failing-then-passing unchanged regressions, production changes and independent controls gate its completion.

## External MCP

MCP runs in a separate immutable bridge-network container without the project. Its adapter implements bounded HTTPS Streamable HTTP initialization, sessions, JSON/SSE discovery and calls. It rejects redirects and non-public DNS, pins a validated address for TLS, and never executes server callbacks, sampling or local commands.

Default DeepWiki exposes only read_wiki_structure with four permitted public repositories. Custom public profiles explicitly select endpoint, tools and schemas. Calls must pass both operator and discovered schemas; references and regex constraints are rejected. Responses cannot alter model, mount or permission settings.

Authenticated/stdio MCP and the CVE sidecar remain unimplemented. MCP authentication is separate from coding-provider authentication.

## Model activity and context

The TUI shows the coordinator, the coder, the mandatory reviewer and every configured specialist as separate roles, with independent activity and live messages during concurrent reviews. F3 or /models opens live output and readiness. Source-review callbacks publish whatever reasoning the endpoint exposes, separately from provisional summaries and findings; endpoints that publish no reasoning simply stream the answer. Reasoning is transient, sanitized output, never validated evidence or an instruction source. Loading shows elapsed time before output arrives. Completed reviews are read back from verified evidence when reopening a run. The former agent-demo command is removed from the public CLI and TUI; its internal validation module remains for regression checks.

Provider limits are read from model metadata and cached per endpoint, model, credential reference and override for five minutes, with a task-start refresh. OpenRouter context_length/top_provider.context_length and max_completion_tokens are supported, alongside compatible context_window, max_input_tokens and max_output_tokens fields. Unknown endpoint metadata produces a visible 16,384-token fallback. Profile overrides preserve manual support for any compatible endpoint. API failures never cause provider substitution.

The context estimate is serialized UTF-8 bytes divided by three, with framing allowance and 10% context headroom; it is not an exact tokenizer. Automatic output budgets use the advertised output ceiling and remaining context. Initial generation output scales with input size and the model window, bounded by the remaining context and advertised maximum. Truncated inference can grow up to that ceiling over at most four requests, without replaying a tool. HTTP 429 retains Retry-After and identifies the shared upstream pool when advertised. Generation retries 429 with that delay or a bounded backoff, without switching providers. Authentication, billing and not-found failures remain non-retryable. Token-limit, filtering, malformed JSON, schema, network and timeout errors remain distinguishable through the Hush child without returning private response bodies.

Coordination retains complete observed results instead of clipping every result to 5,000 characters or taking only eight turns. Source selection follows the model's input budget. Independent worker file, transport and execution limits remain enforced. Specialist reviews split oversized source into bounded batches and aggregate suspected findings; a batch may contain a partial file, which limits cross-file reasoning.

Local review recovery first increases the output allowance and asks for a concise completed answer. If the larger allowance is exhausted, Argo splits only the failed source batch, with at most two subdivision levels. Multiple files are separated; a single file is divided near a line boundary when possible, without dropping characters. Previously completed batches are retained. Review evidence records source ranges, hashes of redacted source segments, subdivision attempts and completed/unreviewed paths. A terminal failure retains successful segments and suspected findings but remains failed and cannot satisfy a required specialist review. Fragment prompts include line ranges and explicitly distinguish missing context from a demonstrated defect. Local transport failures and HTTP 429/500/502/503/504 receive one cancellable retry per output allowance; other HTTP failures and exhausted deadlines are not retried. Recovery never repeats code edits or test execution.

At 90% of its input budget, Conversation summarizes older observations in model-sized fragments, retaining the original operator task and recent observations. Completed tool status comes from the controller's ledger, not from model memory. Summaries are untrusted reference material and cannot grant authorization. A successful compaction persists context_compaction evidence, context.json and report context_compactions IDs. A failed or cancelled summary leaves the original in-memory observations intact. Older records remain in evidence. Compaction happens within a run; new tasks do not automatically import prior run memory.

Each run gives OpenRouter separate stable `x-session-id` values for coordination, coding and auto-compaction. They contain only the random run ID and role; retries reuse them, and new runs receive new identifiers. Coordinator instructions, tool schemas and the original task remain at the start of the prompt, while changing controller state stays at the end. Compaction necessarily changes the history prefix and may lower cache reuse; do not delay required compaction or retain obsolete source to increase cache hits.

`provider_usage` evidence stores an allowlist of provider-reported generation metadata and usage counters outside model context. The credential child carries these records on both success and generation failure. `report.json` references the evidence and includes `usage_summary`; the Markdown report displays the weighted cached-input ratio. Missing or inconsistent cache counters are excluded from that ratio, and available costs can be partial. Anthropic input totals include uncached, cache-read and cache-write tokens. OpenRouter OpenAI-compatible streaming requests explicitly request usage; other endpoints keep their original request shape. This does not enable whole-response caching, force a provider, configure explicit Anthropic cache breakpoints or change context/output budgets.

## Recorded findings

The coordinator uses `findings.record` with source path, optional line, title, severity, explanation, remediation and existing tool evidence IDs. The controller rejects unknown evidence and source paths outside the current workspace. Local specialist responses and structured `python.run` output with a `findings` array also populate the report and live Findings tab. Model/script observations always start as suspected; unspecified severity is shown as info, not inferred severity. Passing static assertion scripts never upgrades a finding to confirmed.

Every new finding has a typed `verification` record, initially `pending`. Controller context includes a bounded queue and total/counts; `findings.list` returns 20 full entries per page, so compaction cannot discard pending IDs. For mounted projects, the default action limit starts at 24 plus the visible file count, capped at 256 before adding eight per finding; the total remains capped at 1,024. Disposable fixtures retain the 24-step base. An explicit `--max-steps` remains a strict 1–40 limit. Existing deadlines, source/export limits and model context budgets still apply.

The controller also supplies the next finding with explicit suggested filenames and the required create/run/interpret sequence. Findings with completed tests awaiting interpretation take priority. Queue entries retain exact latest test evidence IDs, while current runtime guidance exposes outcomes and eligible interpretations across compaction. Eligibility does not establish the claim or replace the mandatory reviewer. While verification is pending, `code.edit` accepts changes only under `tests/argo-security/`; implementation changes wait until findings are assessed. The coder rejects dedicated Python test files containing only imports/comments/placeholders and makes bounded repair attempts before any write. This structural check does not prove semantic test quality. Captured existing test helpers and conftest files also participate in invalidation; newly added, unrelated dedicated finding test files are exempt.

Dedicated Node tests also require real newlines and `test`/`it` registrations on separate lines. Explicit `process.exit`/`process.reallyExit` calls are rejected; tests must release resources through hooks. Returned CJS/MJS is syntax-checked with `node --check` in a private temporary worker file before any project write, without executing the source. Validation failures receive bounded coder repair attempts. These checks prevent common empty or malformed output, but runtime execution still decides whether tests actually ran. Node TAP diagnostics distinguish assertion failures in nested tests/suites from parent aggregate failures, setup errors and other runtime exceptions.

Node can flatten the original exception inside a failed `assert.doesNotThrow` or `assert.doesNotReject` assertion into duplicate TAP diagnostic keys. The safe loader preserves the outer error's first keys so the nested exception does not overwrite its assertion identity. Uncaught runtime errors, setup failures and mixed assertion/runtime failures remain inconclusive.

For each entry the coordinator writes three distinct files under `tests/argo-security/`: a secure-behavior regression, a positive control and a negative control. Python files use `test_NAME.py`; Node files use `NAME.test.cjs`. `findings.test` binds the finding ID, hypothesis, expected secure behavior, affected source paths and those files, then executes each role through fixed pytest/Node adapters. Each executed case receives durable evidence, and the aggregate includes original source/manifest hashes, test hashes, output, exit codes and whether the observed workspace remained unchanged. Tests must import actual project behavior. Copying implementation, static searches, mocks of the suspected behavior or unrelated assertions cannot establish the claim.

Coordinator observations retain the test diagnostics, counts, test hashes and exact aggregate evidence ID. Repeated full source/support hash maps stay in durable evidence and the mandatory reviewer's context. This reduces irrelevant repetition without changing model capacity or omitting source evidence from review. Rejected verdicts return the current finding's exact test ID and deterministic recovery guidance; unknown, stale or unrelated IDs remain invalid.

`findings.verdict` only accepts that finding's latest same-run `findings.test` evidence. `reproduced` requires a genuine assertion failure in the secure-behavior regression and passing controls; `refuted` requires the regression and both controls to pass. The coordinator must inspect the assertions and outputs before making that interpretation. Empty/skipped/expected-failure tests, collection/setup errors, runtime exceptions and contradictory verdicts cannot satisfy these gates. These outcomes describe the tested scenario; model-generated tests remain fallible and do not provide independent confirmation, general absence of vulnerabilities or proof about deployed systems. The original Finding status remains suspected; the TUI State column and detail pane expose the separate runtime outcome.

Finding tests and the installed project suite that exceed the execution deadline or output budget retain bounded partial output with `execution_limit`, exit code 124 and an inconclusive outcome. The process group is killed before the tool returns, while the workspace remains available for an explicit retest. Partial passing TAP output cannot establish success. Provider retries do not automatically rerun tests; the coordinator must inspect the evidence and prepare the fixture before retrying unchanged controls. Outer adapter failures and cancellation still close the workspace.

Source/manifest changes or edits to the associated tests mark verification stale and require fresh execution. Creating unrelated test files does not invalidate earlier findings. Hash coverage excludes hidden/oversized/non-exported files and installed dependency contents; the runtime evidence states this boundary. Prior executions and verdicts remain linked in evidence. Repeated observations of the same finding preserve verification rather than resetting it. A test that passes after a fix is not automatically classified as a verified fix.

The first `reproduced` verdict freezes an original reproduction record: failing test and verdict evidence, source hashes, declared source paths, all three role/path mappings, test hashes and existing test-support hashes. Subsequent `code.edit` calls cannot change those tests or helpers. After changing the declared implementation, the coordinator reruns exactly the same roles, paths and controls with `findings.test`, then requests `findings.verdict(interpretation="fixed")`. The controller requires a real declared source change, passing regression and controls, unchanged original tests/support, and no newly injected helper/configuration. New unrelated dedicated tests remain allowed. A reproduced finding cannot be relabeled `refuted` after repair. Further source changes make `fixed` stale again. The Findings tab and reports retain both the original failure and the passing retest evidence; this state verifies that tested scenario, not the deployment or all possible attacks.

Tool evidence records controller-computed finding invalidation IDs after potentially mutating actions. Recovery can therefore preserve a verified fix after a nonmutating test run, while legacy records without this information remain conservatively stale. These IDs are controller metadata, not a model-selected interpretation.

Pending, tested-but-uninterpreted and stale entries block `finish`. `findings.defer` records an actual blocker, existing evidence and the required prerequisite; deferred or otherwise inconclusive findings produce incomplete coverage. Exhausting the action/time budget preserves unresolved IDs and states. The older `security.validation` attachment alone cannot satisfy this per-finding gate. Dedicated tests may intentionally fail to demonstrate a defect without blocking an audit of unchanged implementation; Python implementation edits still require the full passing pytest gate.

Five consecutive rejected actions stop the run as incomplete, including repeated premature completion attempts. A successful action resets the count. Reports index the rejected actions and recovery feedback in `action_errors`; saved evidence remains available. This guard does not reinterpret test results, execute corrective actions itself or replay completed tools.

An invalid coding reference returns its exact path and nearby existing workspace paths before any coder call or write. The coordinator must choose a corrected action; suggestions do not replace paths automatically. Malformed or schema-invalid provider output receives explicit action/parameters formatting guidance. Schema failures preserve expected constraints through authenticated provider requests without exposing the rejected response body.

Older agent reports with an empty findings list are reconstructed at read time from content-verified tool records. Supported legacy aliases are `titolo`, `file` and `evidenza`. Free-form final summaries are not parsed into findings, arbitrary evidence citations in tool output are discarded, and invalid paths are ignored. Original reports and manifests are not rewritten. Runs displays the recovered count.

Specialist source reviews reserve space for an output increase from 4,096 to 8,192 tokens. A length stop retries only that inference once; errors distinguish truncation, malformed JSON, incomplete streams, HTTP errors, connection failures and timeouts. Each review uses the context window its endpoint publishes, or the labelled 16,384-token fallback, plus a 2 MiB stream budget, a 120-second idle-read timeout and prompt cancellation checks. These limits stay independent of the coordinator's context.


## Mandatory reviewer and concurrent reviews

By default, the controller invokes the configured reviewer automatically for every conclusive `findings.verdict`. The `finding` phase evaluates `reproduced` or `refuted`; the `fix` phase evaluates `fixed` after the original unchanged controls pass. Existing deterministic test/hash checks run first. Each mandatory review includes the scoped finding, declared source, test/support files, manifests and runtime records. Fix reviews also include the original source/test evidence from the accepted finding review. The controller records the assessment as `security.review` with explicit `finding_review` metadata. Manual source reviews cannot substitute for either phase.

## Following a run in progress

Each run publishes progress beside its evidence so another process can follow it. `live.json` is
replaced atomically and carries the run status, the step reached, a per-model snapshot of the latest
answer and reasoning, and a finding summary grouped by verification state. `actions.jsonl` appends one
line per significant action. Streaming token updates refresh the snapshot without appending, so a run
lasting days does not grow the action log; both the per-field text and the log itself are bounded, and
the first event is always published.

The TUI `/attach` command follows a run it did not start: it replays `actions.jsonl` from a byte offset
through the existing progress rendering path, then polls for new actions and the current snapshot. It
selects the publishing run when no identifier is given and refuses when none is publishing. `/resume`
continues to reopen a finished run's saved results.

The task deadline is operator-selected with `--deadline <hours>` or `run_agent(task_deadline=…)`,
bounded to one minute and thirty days. Provider-retry expansion and specialist review ceilings follow
the same value. The selection enters the policy fingerprint and both report formats.

## Inference endpoint selection

Specialist inference resolves its endpoint at request time. `~/.argo/models.json` holds the
endpoint profiles and the `roles` (`coordinator`, `coder`, `reviewer`) plus `specialists` maps that
point each role at one profile. Argo ships no model and installs none: every role needs an endpoint
you configured, which may be a loopback server or a remote OpenAI- or Anthropic-compatible host.
Credentials continue to come from Hush by name and are never stored in settings.

A project directory may select among already-defined profiles in `.argo/configs.json`, using only
the `coordinator`, `coder`, `reviewer` and `specialists` keys. It cannot define a base URL, a credential or a new endpoint, and
unknown profile names, unknown roles, extra keys, symlinks, oversized files and malformed JSON are
rejected before the run starts. Argo reviews untrusted repositories, so project content is never
permitted to redirect inference or to influence the mandatory review gate.

The resolved selection enters the run policy fingerprint, both report formats and `argo doctor`.
A non-loopback endpoint records an explicit coverage gap stating that project source, test output
and evidence were sent to that host. Cached review approvals are matched against the selected
reviewer model, so changing reviewers does not inherit an earlier model's approval.
Context and output overrides on a profile bound what is requested from that endpoint; exceeding an
endpoint's ceiling produces the existing visible capacity blocker.

An explicit operator override, `--skip-reviews` (alias `--skip-local-reviews`) or session-local `/reviews off`, disables specialist source calls and the mandatory reviewer for new isolated-agent tasks. The Python entrypoint accepts `skip_local_reviews=True`; non-boolean values and conflicting `required_reviews` are rejected before work begins. The tool catalog and controller enforce the choice, and no model action can toggle it. The run policy/fingerprint, JSON/Markdown reports, TUI reopening and coverage gaps record `skipped_by_operator`; no synthetic approval or reviewer entry is created. Database applicability assessments remain visibly absent when specialists are skipped, while candidate runtime verification is still required. All deterministic reproduction/fix, original-test lock, stale-source, deferral and finish gates remain active. Default runs still require both bound reviewer phases. Opening an old report never carries its override into a new session. This option does not change the selected coding endpoint, stop an existing process or affect legacy audit/chat commands.

A separate operator override, `--audit`, session-local `/audit on`, or `run_agent(audit_only=True)`, restricts an isolated-agent task to findings, dedicated tests and the report. Production `code.edit` paths are rejected; `findings.verdict(interpretation="fixed")` is rejected; a reproduced finding may finish as a completed audit result. The policy fingerprint, JSON/Markdown reports and coverage gaps record `findings_and_report_only`. Default tasks still allow implementation repair. Model actions, saved reports and project content cannot toggle this setting. `/audit off` restores repair for later TUI tasks in the same session.

When reviews are enabled, only a complete, schema-valid `agree` response from the configured reviewer permits the verdict. Disagreement, missing context, provider failure, truncation or source changes during review preserve a failed/open verification. `findings.defer` records an incomplete result and does not authorize editing an unreviewed finding's implementation. Finish requires both bound phases for fixed findings. These gates do not make model-generated tests independent evidence or remove the code worker's ability to execute project code.

Accepted reviews are reused only for the same finding/verdict, same-run test evidence and identical context fingerprint; the persisted record must pass integrity checks. Retests, changed claims and relevant source changes require new assessment. Mandatory contexts are indivisible: if complete source/tests, before/after evidence and the reserved output budget exceed the reviewer endpoint's context, record a blocker or narrow the finding with sufficient dependencies. Do not silently truncate tests or accept a partial review. Generic source reviews retain their existing batching and subdivision behavior.

Large review prompts use `shared-json-v1` when it saves space: repeated JSON values appear once in `shared_values`, with explicit `$argo_ref` references in the review document. The representation is lossless, including all support tests, lockfiles, diagnostics and before/after content. Complete manifests and stable support files precede changing verdict fields, with stable document ordering and shared-value references to preserve a reusable prompt prefix; this does not by itself prove a cache hit. The original expanded `review_context` and approval fingerprint stay in evidence; `review_input` records the wire encoding, payload hash and token estimate. Capacity checks use the serialized prompt plus schema, output reserve and headroom. Unique content that still exceeds capacity remains a blocker. Reference-like keys already present in structured evidence disable encoding to avoid ambiguous interpretation.

Reports and the Findings detail pane retain both review phases, decisions, test assessments, remaining concerns and evidence IDs, including historical reviews. Models displays live reasoning when the endpoint exposes it, plus the validated response. Reasoning remains transient and is excluded from durable evidence and coordinator context. Loading older reports does not invent a reviewer approval.

`security.review` accepts `model` with the name of a configured specialist role, and runs that review on the role's endpoint and model. A review requests the context its endpoint publishes, or the labelled 16,384-token fallback when the endpoint publishes none; oversized prompts fail before generation without dropping source or test evidence. Output starts at 8,192 tokens, with one truncation-only retry at 16,384. Cancellation and the overall task deadline remain hard bounds, and the transport limit remains 8 MiB to accommodate reasoning deltas.

`security.review_all` accepts `paths` (1–6 existing relative source paths) and optional `candidate_ids` (1–3 known catalog IDs). Three fixed worker threads call the configured reviewers against the same snapshot; they receive no workspace-writing or execution tools. A bounded queue delivers activity and results back to the controller thread. SQLite and evidence writes remain on that thread. Each completed or failed reviewer receives its own `agent_tool` record under `security.review`; the aggregate result includes `reviews`, `execution: concurrent`, and `status: complete|partial`. Each review carries model, status and evidence_id, plus a validated answer or sanitized error. Failures become coverage gaps; successful findings remain suspected. Cancellation retains already recorded responses and stops the remaining requests.

The local HTTP reader polls cancellation during connection, model loading and silent stream periods every 0.2 seconds, and cancels/closes pending asynchronous requests. The synchronous public review API runs this reader in its own worker event loop. Interleaved TUI updates reuse a message per reviewer and never mark another reviewer finished merely because its peer emits a token.

Connected security audits and tasks declaring required specialist or reviewer reviews receive a four-hour overall deadline from the start, including initial inventory and source reading. Other tasks start at 30 minutes and expand to four hours when they first invoke a specialist or the reviewer. Per-request and explicit step bounds remain enforced. Specialist reviews keep the 4,096→8,192 output budgets above. Concurrent dispatch does not prove simultaneous inference: the endpoints decide that.

Run the owned SQL-injection and object-ownership controls with:

```sh
uv run python scripts/evaluate_reviewers.py --role analyst --output /tmp/argo-analyst-evaluation
uv run python scripts/evaluate_reviewers.py --role all --output /tmp/argo-parallel-evaluation
```

Use a fresh output directory for each evaluation. `--sequential` provides a serial comparison. The harness executes both vulnerable and fixed controls before inference, saves source hashes, elapsed times and separate model answers, and leaves issue interpretation to a reviewer. It does not score substring matches as security accuracy.

## Temporary MongoDB for integration tests

The operator can select `--test-database mongodb` in the CLI or `/test-db mongodb` in the TUI. The default is `off`; TUI selection lasts only for the current app session and is not restored from reports. Model tools cannot change this setting. Install the fixed multi-platform MongoDB image with `scripts/install_test_database.py` before enabling it.

The controller starts MongoDB with `--network container:<worker ID>` after verifying the worker still uses `--network none`. Only loopback is available. MongoDB binds `127.0.0.1:27017`, has no published ports, host/project mounts, credentials or persistent volumes, and uses bounded tmpfs data storage, a read-only root, dropped capabilities and resource limits. It never connects to a user's existing database. The controller validates Docker isolation, waits for loopback readiness, and removes the database before the worker on success, failure or cancellation.

Every execution inside the enabled worker receives `ARGO_TEST_MONGODB_URI=mongodb://127.0.0.1:27017/argo_test`. Tests use their installed driver directly. Data persists between tool calls within one task, and a subsequent task starts empty. The selected mode is recorded in policy/report data; immutable `test_database` evidence records the image, container and fixture URI. Missing images fail explicitly without automatic downloads. Other database engines and arbitrary connection strings are unsupported.

`test.database.reset` takes no arguments and requires an active, operator-selected MongoDB fixture. It removes and restarts only that task's generated database container; the code worker and project files are preserved. Tool evidence records the new container ID and reset count. Tests must seed their required records again. Use this before repeating unchanged regression tests when earlier calls left persistent records; resetting the fixture does not replace a test execution or alter its verdict. Startup failures and cancellation retain normal container cleanup.

This fixes test-database connectivity; it does not make macOS native Node dependencies executable on Linux. Project test runners and their platform dependencies must already be available. The integration controls exercise real MongoDB insert/find operations, isolation, fresh-task state, startup failure cleanup and cancellation. They do not establish compatibility with a project's deployed database version.

## Inventory, advisory context and runtime evidence

`project_inventory.py` parses npm package-lock/shrinkwrap, Yarn v1, uv.lock, poetry.lock and exact requirements.txt pins. It records source manifests/hashes, direct dependency groups, literal import hints and coverage gaps. pnpm/bun are recognized but not parsed; ranges and unsupported sources are not silently resolved. Unknown scoped npm packages and private/custom registries are excluded from external queries. Known Docker runtime images get CPE candidates only with exact versions. Imports, lockfiles and CPE matches do not establish deployment or reachability.

`advisories.py` uses the native OSV/NVD/EPSS/CISA KEV clients, independently of the disabled external MCP sidecar. Settings persist privately in ~/.argo/intelligence-settings.json. Library calls default to offline; TUI/CLI load the saved mode, with `/cve` and `--intelligence` controls. Connected security tasks perform inventory and lookup before the coordinator request; reviews can also trigger lookup. Manifest fingerprints invalidate the run's catalog.

OSV querybatch requests contain at most 100 exact package tuples and follow up to five pages per query; advisory detail is hydrated separately. Limits are 1,500 inventory entries, 100 advisory records and 200 package/advisory candidates, with explicit truncation gaps. Runtime CPE queries use up to 20 NVD records per technology. Candidate pages show 30 entries; complete evidence is saved. EPSS and KEV enrichment is bounded to 100 CVE IDs. Public origins and request paths are controller-defined. No source text, arbitrary model URL, discovered credential or installation script is sent to intelligence providers.

Each private cache entry retains provider, retrieval time, source and response. Fresh entries are reused for 24 hours. Connected refresh failures can use explicitly stale records; offline mode distinguishes cached, stale and absent data. Malformed, withdrawn, mismatched or incomplete records cannot become a clean negative result. EPSS/KEV are prioritization signals, not project-specific exploitability proof.

Reviews receive up to three known candidate IDs, package/version/source metadata and bounded advisory text inside their existing context budgets. Their schema requires an applicability assessment for every supplied candidate: potentially_applicable, not_applicable or insufficient_context, with reasoning, prerequisites and a local positive/negative test plan. Advisory text is untrusted evidence. Each completed reviewer persists independently and updates its Finding; failed or unreviewed candidates remain coverage gaps.

`security.validation` accepts one known candidate, 1–5 same-run Python/Node test evidence IDs, an interpretation (reproduced, not_reproduced or blocked), and an explanation. Test records must contain actual test hashes; non-blocked interpretations require a passing control run. This records the model's interpretation of observed execution and does not promote the Finding to confirmed. Reports include intelligence inventory/catalog and typed per-model applicability assessments. Subsequent catalog views preserve previous reviews and runtime evidence.
