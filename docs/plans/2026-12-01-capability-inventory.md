# Kubernetes Policy Hub: capability map for the operator + Claude Code skill redesign

Factual inventory, not a design. It covers every capability of today's web app (Next.js + tRPC + Prisma, `src/`) and Go operator (`operator/`), grouped by the user outcome it serves. Source: the verified 267-record inventory supplied to this step. Paths are relative to `nomothetes/`.

**Spot-checks.** I re-read these claims in the code before building the map, and all of them hold:

- `operator/internal/sync/reconciler.go:401` updates an existing ManagedPolicy only when `existing.Spec.Version < saasPolicy.Version`.
- `src/app/api/operator/policies/route.ts:31` desired set is `status in [PENDING, DEPLOYED, UNDEPLOYING]`, and `:58` sends `version: p.deployedVersion ?? 1` with `content: p.content`.
- `protectedProcedure = orgProtectedProcedure` (org membership only, any role) in template.ts:11, cluster.ts:8, deployment.ts:8, marketplace.ts:6, recommendations.ts:11, simulation.ts:10 and validation.ts:6. policy.ts:15-17 uses org-only for reads and POLICY_EDITOR for writes, but `importGatewayResource` (policy.ts:909) uses the org-only procedure.
- `src/middleware.ts:66` `PUBLIC_PREFIXES = ["/api/operator", "/api/cron"]`.
- `src/app/policies`, `src/app/simulation` and `src/app/clusters` have no `new` route (only `page.tsx`, `[id]`, plus `generate`/`install`).
- `operator/internal/telemetry/collector/normalizer.go:98-103` overwrites `event.Action` with `categorizeBinary(...)`.
- `operator/internal/telemetry/collector/hubble.go:199-218` `buildWhitelist` filters by namespace only (nil means all flows) and has no node filter.
- `src/app/api/operator/simulation/results/route.ts:361-375` GET reads a simulation by id with no auth call.
- `src/app/deployments/page.tsx:11-22` `statusConfig` has no UNDEPLOYING/UNDEPLOYED entries.
- `src/server/routers/recommendations.ts:240` `archivePolicy` uses the org-only procedure.

**Legend.** *Runtime today*: `web` = Next.js server, `operator` = Go manager or collector, `both` = needs both, `ui-only` = browser or workstation script only. *Long-running?* = needs a continuously running process today. *SaaS-only?* = exists only because of the central backend. *Quality*: working / partial / broken / stub, as verified in the inventory.

## Totals

- **267 records**, **266 unique ids** (`undeploy-policy` appears twice), **243 distinct capabilities** after merging 24 overlapping records (see Deduplication).
- **Runtime** (records / distinct): web 164/156, operator 50/43, both 31/26, ui-only 22/18.
- **Long-running**: 70 records / 62 distinct.
- **SaaS-only**: 50 records / 45 distinct.
- **Quality** (records / distinct): working 90/87, partial 137/122, broken 21/17, stub 19/17.
- **LLM**: one capability calls a model (`ai-generate-policy-llm`). One distinct capability (2 records) builds prompts for it. Status endpoints report LLM configuration. Nothing else touches an LLM.

| # | Outcome group | Records | Distinct | Working | Partial | Broken | Stub | Long-running | SaaS-only |
|---|---|---|---|---|---|---|---|---|---|
| 1 | Write a policy | 25 | 23 | 11 | 12 | 2 | 0 | 7 | 0 |
| 2 | Know what traffic and processes are running | 20 | 19 | 2 | 13 | 2 | 3 | 16 | 1 |
| 3 | Know whether policies cover and enforce what is running | 36 | 33 | 13 | 16 | 5 | 2 | 13 | 1 |
| 4 | Prove a policy is safe before enforcing it | 28 | 26 | 8 | 13 | 1 | 6 | 8 | 0 |
| 5 | Roll a policy out and keep it there | 38 | 32 | 7 | 23 | 7 | 1 | 14 | 5 |
| 6 | Reuse policies across clusters (templates and packs) | 32 | 31 | 18 | 12 | 1 | 1 | 0 | 4 |
| 7 | Manage clusters | 35 | 32 | 10 | 21 | 2 | 2 | 6 | 15 |
| 8 | Identity, tenancy and audit | 35 | 32 | 14 | 18 | 0 | 3 | 1 | 18 |
| 9 | Run and maintain the tooling itself | 18 | 15 | 7 | 9 | 1 | 1 | 5 | 6 |

## Deduplication

These records describe the same capability as another record, from a different subsystem's point of view. Each is listed in its group's table with `merged into` and is excluded from distinct counts.

| Record | Merged into | Group |
|---|---|---|
| `topology-flow-to-policy-prefill` | `create-policy-from-topology-flow` | 1 |
| `process-event-to-tetragon-policy-prompt` | `generate-tetragon-prompt-from-telemetry` | 1 |
| `operator-telemetry-validation-startup` | `manager-embedded-hubble-aggregation` | 2 |
| `collector-flow-validation-agent` | `flow-verdict-matching-agent` | 3 |
| `gateway-api-route-validation` | `operator-gateway-route-live-validation` | 3 |
| `collector-process-validation-reporter` | `process-validation-reporting` | 3 |
| `collector-simulation-worker` | `operator-simulation-worker-loop` | 4 |
| `topology-simulation-mode` | `topology-simulation-mode-toggle` | 4 |
| `deploy-policy-status-flip` | `request-policy-deploy` | 5 |
| `bulk-deploy-policies` | `bulk-policy-actions` | 5 |
| `undeploy-policy (dup record)` | `undeploy-policy` | 5 |
| `adopt-existing-resource-as-deployed` | `gateway-import-create` | 5 |
| `managedpolicy-status-phase-and-conditions` | `inspect-managedpolicy-cr` | 5 |
| `operator-report-gateway-api-status-dead` | `gateway-api-resource-sync` | 5 |
| `org-subscription-tier` | `provision-subscription-row` | 6 |
| `stale-cluster-cron` | `stale-cluster-detection` | 7 |
| `superadmin-list-clusters` | `superadmin-cross-org-cluster-view` | 7 |
| `helm-telemetry-enabled-dead-toggle` | `agent-chart-dead-feature-toggles` | 7 |
| `deployment-audit-trail` | `audit-log-writing` | 8 |
| `fleet-audit-trail` | `audit-log-writing` | 8 |
| `email-delivery-provider` | `invitation-email-delivery` | 8 |
| `web-control-plane-health-probes` | `liveness-readiness-probes` | 9 |
| `llm-status` | `provider-status-endpoints` | 9 |
| `email-config-status-check` | `provider-status-endpoints` | 9 |

Related but kept separate (different entry point or different outcome): `archive-policy` / `archive-policy-from-recommendation` / `remove-undesired-policies-from-cluster`; `update-policy-new-version` / `push-edit-to-deployed-policy`; `validate-policy-yaml` / `operator-preflight-validate-policy`; `local-telemetry-query-grpc-api` / `grpc-simulate-policy`; `coverage-gap-recommendations` / `network-coverage-gaps`; `policy-targeting` / `policyhubconfig-target-namespaces-unimplemented`; `operator-control-loop` / `operator-sync-policies-to-crs`; `get-policy-detail` / `policy-recent-simulations`.

## 1. Write a policy

**Outcome.** Author, generate, validate and version Cilium, Tetragon and Gateway API policy YAML before it reaches a cluster.

**User actions (deduplicated).**

- List, search and filter policies; page through them
- Open a policy: current YAML, last 10 versions, recent simulations, AI provenance
- Create a policy from YAML, starting from per-type starter YAML
- Prefill an allow or deny CiliumNetworkPolicy from an observed flow
- Describe a policy in English and get YAML from an LLM; save it with prompt/model provenance
- Turn a suspicious process event into a Tetragon generation prompt
- Validate YAML (syntax, kind/apiVersion, type/kind match, Gateway parentRefs)
- Edit a policy (new version when content changes); set target namespaces
- Delete a non-deployed policy; export current YAML; see counts by status and type
- See static validation of stored Gateway routes per cluster
- Author any of 7 types: CNP, CCNP, TracingPolicy(Namespaced), HTTP/GRPC/TCP/TLSRoute
- Clone a policy (link 404s)

**Needs a continuously running process.** None for authoring itself. The 7 type records are flagged long-running only because applying them depends on the operator's pull/apply/drift loop (see Roll out). Validation, generation and versioning are request-time.

**Exists only because of the central backend.** No record is flagged saas-only. What exists only because of the central DB: Policy/PolicyVersion rows, org scoping, cursor pagination, the generatedFrom/generatedModel columns, stats aggregates. Outcome that remains: versioned policy files with provenance, validated before they reach a cluster.

**Implementation quality.** 11 working, 12 partial, 2 broken. Only CNP and CCNP work end to end. Tetragon and every Gateway type are partial: the Helm operator ClusterRole lacks tracingpolicies and gateway.networking.k8s.io, and TLSRoute has no operator kind check and no AI generation. The web validator is shallow and is skipped on template, template-sync and import paths. Editing a deployed policy saves a version that never reaches the cluster. /policies/new does not exist. The regex generator is wrong on 3 of its 4 documented examples.

**LLM involvement.** One model call: POST /api/policies/generate-ai calls provider.generate() with POLICY_GENERATION_SYSTEM_PROMPT (src/lib/llm/prompts/policy-generation.ts:8-125). Providers are Anthropic (default claude-3-haiku-20240307), OpenAI, Ollama and OpenAI-compatible (src/lib/llm/index.ts:26-84). The telemetry prompt builders (ProcessEventsPanel.tsx:42-229) feed it. The flow prefill and the regex generator are deterministic. In the redesign Claude Code is the model, and the system prompt and Tetragon kprobe recipes become reference material.

| id | What it does | Runtime today | Long-running? | SaaS-only? | Quality | Key entrypoint | Notes |
|---|---|---|---|---|---|---|---|
| `list-policies` | List, filter and search org policies (cursor-paginated) | web | no | no | working | `trpc policy.list src/server/routers/policy.ts:88` |  |
| `get-policy-detail` | One policy with last 10 versions and last 5 simulations | web | no | no | working | `trpc policy.getById policy.ts:149` |  |
| `create-policy-manual` | Create DRAFT policy + v1 from YAML with validation and audit | web | no | no | working | `trpc policy.create policy.ts:206` |  |
| `create-policy-from-topology-flow` | Prefill allow/deny CiliumNetworkPolicy YAML from an observed flow | ui-only | no | no | working | `policy-form.tsx:92 generatePolicyFromFlow` |  |
| `topology-flow-to-policy-prefill` | Same flow-to-CNP prefill, seen from the topology edge panel | ui-only | no | no | partial | `DetailPanel.tsx:13` | merged into `create-policy-from-topology-flow`; pod names are always 'unknown' so selectors are app: unknown; external-world edges produce wrong YAML (DetailPanel.tsx:16-22) |
| `validate-policy-yaml` | Shallow YAML/kind/type checks (web) plus operator structural check | both | no | no | partial | `src/lib/policy-validator.ts:434` | shallow, no CRD schema; skipped on template, template-sync, import and type-only update paths (template.ts:233, policy.ts:361,954) |
| `update-policy-new-version` | Edit a policy; new PolicyVersion when content changes | web | no | no | partial | `trpc policy.update policy.ts:321` | non-transactional version write; accepts raw status field (policy.ts:71); edits to a deployed policy never reach the cluster |
| `delete-policy` | Delete a non-DEPLOYED policy, cascading versions, deployments and simulations | web | no | no | working | `trpc policy.delete policy.ts:432` |  |
| `policy-stats` | Policy counts by status and type | web | no | no | working | `trpc policy.getStats policy.ts:481` |  |
| `export-policy-yaml` | Download current Policy.content as a YAML file | ui-only | no | no | working | `policies/[id]/page.tsx:243` |  |
| `clone-policy` | Clone / new-policy / coverage-gap links to /policies/new | ui-only | no | no | broken | `policies/[id]/page.tsx:256` | route /policies/new does not exist (src/app/policies holds only page.tsx, [id], generate); cloneFrom/prefill never read |
| `ai-generate-policy-llm` | English prompt to policy YAML via configured LLM (BYOM) | web | no | no | partial | `POST /api/policies/generate-ai route.ts:28` | no TLSRoute; output not validated server-side; no in-handler auth (open when auth=none); null provider cached until restart |
| `ai-generate-save-policy` | Save generated YAML as DRAFT with prompt/model provenance | web | no | no | working | `generate/page.tsx:172 -> policy.create` |  |
| `generate-tetragon-prompt-from-telemetry` | Build Tetragon kprobe prompts from suspicious process events | ui-only | no | no | working | `ProcessEventsPanel.tsx:42-229` |  |
| `process-event-to-tetragon-policy-prompt` | Same telemetry-to-prompt handoff (telemetry record) | ui-only | no | no | partial | `ProcessEventsPanel.tsx:42` | merged into `generate-tetragon-prompt-from-telemetry`; 'generate for all' uses only the first namespace (ProcessEventsPanel.tsx:186-188); prompts are static templates |
| `rule-based-nl-policy-generation` | Regex English-to-CNP generator, API only | web | no | no | broken | `POST /api/policies/generate route.ts:464` | 3 of its 4 documented examples produce wrong or empty policies; no UI caller; output never validated |
| `gateway-validation-status` | Static validation of stored GATEWAY_* routes per cluster | web | no | no | partial | `trpc policy.getGatewayValidationStatus policy.ts:701` | static only, no controller Accepted condition; 'pending' always 0 (policy.ts:782-802) |
| `policy-targeting` | targetNamespaces / targetLabels on a policy | both | no | no | partial | `policy-form.tsx:479; deployer.go:173` | operator uses only targetNamespaces[0]; empty does not mean all; targetLabels never consumed |
| `type-cilium-network` | CiliumNetworkPolicy end to end | both | yes | no | working | `policy-validator.ts:49; deployer.go:285` |  |
| `type-cilium-clusterwide` | CiliumClusterwideNetworkPolicy end to end | both | yes | no | working | `policy-validator.ts:67; deployer.go:289` |  |
| `type-tetragon` | TracingPolicy / TracingPolicyNamespaced end to end | both | yes | no | partial | `policy-validator.ts:81; deployer.go:293` | Helm operator ClusterRole lacks tracingpolicies (rbac.yaml:22-68); TracingPolicy missing from isClusterScoped; boilerplate matchNamespaces likely invalid |
| `type-gateway-httproute` | HTTPRoute end to end | both | yes | no | partial | `gateway-api-validator.ts:160; deployer.go:297` | Helm operator ClusterRole has no gateway.networking.k8s.io rules; status is static only |
| `type-gateway-grpcroute` | GRPCRoute end to end | both | yes | no | partial | `policy-validator.ts:102; deployer.go:304` | apiVersion inconsistent across form/template/prompt; no apiGroup check; Helm RBAC gap |
| `type-gateway-tcproute` | TCPRoute end to end | both | yes | no | partial | `policy-validator.ts:108; deployer.go:308` | Helm RBAC gap; import command omits tcproutes; v1alpha2 only |
| `type-gateway-tlsroute` | TLSRoute authoring (no AI generation, no operator kind check) | both | yes | no | partial | `policy-validator.ts:114` | absent from generate-ai; no operator kind case (deployer.go:279-315); no tlsroutes RBAC in kustomize role or Helm chart |

## 2. Know what traffic and processes are running

**Outcome.** Observe actual pod-to-pod and pod-to-world traffic and the binaries, syscalls and files workloads use, and keep a history of it.

**User actions (deduplicated).**

- Collect Hubble flows and Tetragon exec/exit/kprobe events on each node
- Keep a node-local raw history (Parquet + SQLite) with retention and disk caps
- Roll flows into per-minute namespace-level summaries with L7 HTTP/DNS breakdowns
- Redact secrets in argv, URLs and DNS names before data leaves the node
- Push summaries into Postgres
- View a namespace-level traffic map, filtered by time, verdict and namespace
- List namespaces seen in traffic or policies
- View recent process executions per pod, with a suspicious-only filter
- (Intended) query raw node history over gRPC
- (Write-only) record when a cluster last sent telemetry

**Needs a continuously running process.** Almost all of it (16 of 20 records): Hubble/Tetragon streaming, the ring buffer and Parquet writer, the retention worker, the 1-minute aggregation push, the manager's embedded Hubble stream and the Postgres ingest endpoints. Only redaction (stateless) and the read-side views run at request time, and those views read data that exists only if collection ran continuously.

**Exists only because of the central backend.** Only dead-duplicate-aggregate-submitters is flagged. But the summary push, the ingest route, the Postgres FlowSummary/ProcessSummary tables (no retention), Cluster.lastTelemetryAt and the topology/process views over Postgres all exist because data is centralized. Outcome that remains: an in-cluster, queryable history of who talks to whom and what runs where, readable by an agent without raw data leaving the cluster.

**Implementation quality.** 2 working (redaction, namespace list), 13 partial, 2 broken, 3 stub. Systemic defects: every collector pod streams the cluster-wide Relay with no node filter (hubble.go:199-218, confirmed), so stored and summarized counts are about (nodes+1)x. Byte/packet totals are always 0. Reply flows count as separate traffic. The normalizer overwrites Tetragon Action (normalizer.go:98-103, confirmed). The current day's Parquet file cannot be read until UTC midnight or a restart. Summaries carry no pod names, so the map is namespace-level only. The only in-cluster query API cannot marshal over the wire.

**LLM involvement.** None.

| id | What it does | Runtime today | Long-running? | SaaS-only? | Quality | Key entrypoint | Notes |
|---|---|---|---|---|---|---|---|
| `collect-hubble-flows` | Stream Hubble Relay flows into TelemetryEvents in each collector pod | operator | yes | no | partial | `hubble.go:136 StreamFlows` | every pod streams the cluster-wide Relay with no node filter (hubble.go:199-218), so data is (nodes+1)x; bytes/packets never set; first connect failure is terminal |
| `collect-tetragon-process-events` | Stream Tetragon exec/exit/kprobe events per node | operator | yes | no | partial | `tetragon.go:129 StreamEvents` | receipt-time timestamps; any SIGKILL exit labelled enforcement; Action overwritten by normalizer |
| `normalize-enrich-events` | Normalize event fields and categorize binaries (Tetragon only) | operator | yes | no | partial | `normalizer.go:22,82` | overwrites Action with binary category (normalizer.go:98-103), breaking process verdicts; sensitive_access never fires; substring categorizer |
| `persist-raw-events-locally` | Ring buffer to node-local Parquet plus 10% SQLite index | operator | yes | no | partial | `storage/manager.go:153 Write` | today's file unreadable until UTC midnight or restart; 100k-row cap per file; unfinalized on crash; raw unredacted 0644 files |
| `local-hourly-stats-rollup` | Unsampled per-hour namespace-pair counters in node SQLite | operator | yes | no | partial | `sqlite.go:391 UpdateHourlyStats` | no reader (GetHourlyStats test-only); bytes/packets always 0; counts multiplied across nodes |
| `local-retention-and-storage-limits` | Hourly retention and disk caps for node-local telemetry | operator | yes | no | partial | `retention.go:110 RunCleanup` | index time retention compares microseconds to seconds so never deletes (retention.go:334-339); can unlink today's open file |
| `aggregate-and-push-telemetry-summaries` | 1-minute namespace-level flow/process summaries POSTed to the web app | operator | yes | no | partial | `saas_sender.go:145 sendAggregates` | counts about (nodes+1)x; bytes 0; reply flows become separate buckets; failed batches dropped |
| `l7-http-dns-summaries` | Top HTTP paths/methods/status and DNS names per flow bucket | both | yes | no | partial | `summarizer.go:154-170,286-307` | stored but never read by any router or page; DNS type never set |
| `redact-egress-telemetry` | Redact secrets in argv, paths and DNS names before egress | operator | no | no | working | `redact/redact.go:202` |  |
| `local-telemetry-query-grpc-api` | gRPC QueryEvents/StreamEvents/GetEventCount/SimulatePolicy on :9091 | operator | yes | no | broken | `query/server.go:72` | no proto codec so wire calls fail to marshal (verified for SimulatePolicy); no caller; unauthenticated by default |
| `manager-embedded-hubble-aggregation` | Operator manager's own Hubble stream and summary push | operator | yes | no | partial | `policyhubconfig_controller.go:180-306` | duplicates collector data (N+1x); batchSize unread; no redactor passed |
| `operator-telemetry-validation-startup` | Manager start-up of Hubble telemetry and validation agent (fleet record) | operator | yes | no | broken | `policyhubconfig_controller.go:181,309` | merged into `manager-embedded-hubble-aggregation`; starts only with literal spec.clusterId or after a restart; validation agent never fed and posts to a wrong URL (reporter.go:64) |
| `ingest-telemetry-aggregates` | POST aggregates into Postgres FlowSummary/ProcessSummary | web | yes | no | partial | `api/operator/telemetry/aggregates/route.ts:60` | drops summaries without topBinaries; several fields validated but not stored; no retention; skipDuplicates ineffective |
| `cluster-telemetry-freshness` | Cluster.lastTelemetryAt set on each aggregate POST | web | yes | no | partial | `aggregates/route.ts:197-201` | write-only: nothing reads it; per cluster only |
| `topology-graph` | Namespace-level traffic graph from FlowSummary | web | no | no | partial | `trpc topology.getGraph topology.ts:49` | pods always 'unknown'; intra-namespace traffic dropped; 'no-policy' edges effectively dead; counts inflated |
| `topology-namespaces` | Namespaces seen in traffic or policy YAML | web | no | no | working | `trpc topology.getNamespaces topology.ts:420` |  |
| `runtime-process-events-view` | Recent process events per pod with a suspicious filter | web | no | no | partial | `trpc topology.getProcessEvents topology.ts:478` | upstream verdicts wrong (SIGKILL exits show ALLOWED); sampled; execCount hard-coded 1 |
| `dead-duplicate-aggregate-submitters` | Two unused alternative aggregate POST clients | operator | yes | yes | stub | `saas/client.go:637; saas_sender.go:308` | no non-test caller |
| `dead-event-batcher` | Unused EventBatcher wrapper over RingBuffer | operator | yes | no | stub | `collector/buffer.go:323` | no caller; racy if wired (buffer.go:356-363) |
| `crd-flowcollection-batchsize-unimplemented` | PolicyHubConfig flowCollection.batchSize field | operator | yes | no | stub | `policyhubconfig_types.go:109-114` | validated by the API server, read by nothing |

## 3. Know whether policies cover and enforce what is running

**Outcome.** Know which observed flows and processes are allowed, blocked or ungoverned by deployed policy, and act on gaps.

**User actions (deduplicated).**

- Get a live verdict per flow (allowed, blocked, no policy) and the matching policy
- See coverage %, coverage gaps and top blocked flows per cluster and time window
- Inspect recent blocked flows and sampled verdict events
- Do the same for processes: blocked processes, binaries with no TracingPolicy
- Compare verdict totals across clusters (API only)
- Get recommendations for coverage gaps, unused policies and overlapping selectors
- Archive an unused policy from a recommendation; dismiss recommendations (per browser)
- Check that HTTPRoutes reference real Gateways and Services (computed, then dropped)
- Read blocked flows and processes in collector logs
- Run live attack probes to prove enforcement (demo script)

**Needs a continuously running process.** The verdict engines (flow matcher, policy cache refresh, network and process reporters, blocked-verdict logs, collector metrics) and the ingest endpoints: 13 records. Summaries, gaps, top blocked, org stats, recommendations and the dashboard run at request time but read continuously collected verdict rows. Gateway route validation is a point-in-time check. The attack probe is an on-demand script.

**Exists only because of the central backend.** operator-read-validation-totals is flagged (the operator reading its own data back from the hub). Central-backend artifacts: the POST ingest routes, the Postgres ValidationSummary/ValidationEvent tables (no retention), per-cluster-hour merging, and agents that run only when a SaaS endpoint is configured (cmd/collector/main.go:294,346). Outcome that remains: per-cluster coverage and blocked-traffic answers, plus cross-cluster comparison.

**Implementation quality.** 13 working (mostly thin read queries), 16 partial, 5 broken, 2 stub. The flow matcher's semantics differ from Cilium: first match rather than union, CIDR/entities rules match anything, protocol defaults to TCP, prefixed labels never match, and reply flows produce false BLOCKED verdicts and ephemeral-port gaps. Every count is multiplied by the node count. Process verdicts are broken by the normalizer, so process coverage gaps are always empty and process coverage reads about 100%. Gateway route results are dropped at ingest. Gap and top-blocked readers see at most 10 hourly rows. Nothing ever deletes validation data.

**LLM involvement.** None. Recommendations are rule-based and generate-coverage-gap-policy is a template.

| id | What it does | Runtime today | Long-running? | SaaS-only? | Quality | Key entrypoint | Notes |
|---|---|---|---|---|---|---|---|
| `flow-verdict-matching-agent` | Match each Hubble flow to ALLOWED/BLOCKED/NO_POLICY against cached CNP/CCNP | operator | yes | no | partial | `validation/matcher.go:130 Match` | first match instead of union; CIDR/entities-only rules match anything; protocol defaults to TCP; prefix-stripped labels never match; reply flows; Nx duplication; no tests |
| `collector-flow-validation-agent` | Collector wiring of the flow validation agent (telemetry record) | operator | yes | no | partial | `cmd/collector/main.go:292-342` | merged into `flow-verdict-matching-agent`; same defects; off without a SaaS endpoint (main.go:294) |
| `validation-policy-cache-refresh` | List CNP/CCNP every 30s into the matcher cache | operator | yes | no | partial | `matcher.go:47 RefreshPolicies` | list-and-replace, not a watch; 'specs:' policies skipped; namespace selector key mismatch |
| `network-validation-reporting` | Aggregate verdicts, gaps and blocked flows; POST every minute | operator | yes | no | partial | `validation/reporter.go:187 Flush` | 'top 20' is random map order; state reset before send so failed POSTs lose data; mis-bucketed hours |
| `blocked-verdict-logging` | Collector log lines for blocked flows/processes and flush totals | operator | yes | no | partial | `reporter.go:97-102; process_reporter.go:183` | only with a SaaS endpoint; inherits false BLOCKED and Nx duplication; OVERRIDE not logged |
| `operator-gateway-route-live-validation` | Live HTTPRoute parent/backend reference checks (authoring record) | operator | yes | no | broken | `validation/gateway.go:110` | results stripped by the ingest zod schema (validation/route.ts:58-61); HTTPRoute only |
| `gateway-api-route-validation` | Same live HTTPRoute check (validation record) | operator | no | no | broken | `validation/gateway.go:110 ValidateAll` | merged into `operator-gateway-route-live-validation`; computed, then dropped server-side; no ReferenceGrant or parent-kind checks |
| `manager-side-validation-agent` | Second validation agent inside the operator manager | operator | yes | no | broken | `policyhubconfig_controller.go:309-353` | never fed flows; wrong endpoint URL; forbidden gateway list may block the first reconcile (plausible) |
| `collector-process-validation-reporter` | Collector wiring of process verdict reporting (telemetry record) | operator | yes | no | partial | `cmd/collector/main.go:344-367` | merged into `process-validation-reporting`; verdict defeated by the normalizer overwrite |
| `process-validation-reporting` | Derive BLOCKED/NO_POLICY/ALLOWED for Tetragon events and POST | operator | yes | no | broken | `process_reporter.go:140` | Action overwritten upstream (normalizer.go:98-103): SIGKILL exits count ALLOWED, NO_POLICY unreachable, each process counted twice |
| `validation-collector-metrics` | Prometheus counters for the validation agent | operator | yes | no | working | `cmd/collector/main.go:840-874` |  |
| `ingest-network-validation` | POST validation summaries and events into Postgres | web | yes | no | partial | `api/operator/validation/route.ts:137` | non-transactional read-modify-write races across pods; gatewayValidation dropped; N copies of each event |
| `ingest-process-validation` | POST process validation summaries and events | web | yes | no | partial | `api/operator/process-validation/route.ts:64` | topBlocked/coverageGaps overwritten, not merged (route.ts:113-114) |
| `operator-read-validation-totals` | Operator-token GET of its own cluster's verdict totals | web | no | yes | working | `api/operator/validation/route.ts:276` |  |
| `network-validation-summary` | Allowed/blocked/no-policy totals and coverage percentage | web | no | no | working | `trpc validation.getSummary validation.ts:30` |  |
| `network-coverage-gaps` | Top NO_POLICY src/dst/port pairs | web | no | no | partial | `trpc validation.getCoverageGaps validation.ts:134` | reads at most 10 hourly rows whatever the window (validation.ts:168); input is a random 20 per flush |
| `network-top-blocked` | Most frequent blocked patterns and the blocking policy | web | no | no | partial | `trpc validation.getTopBlocked validation.ts:202` | take:10 truncation; dst pod/port collapsed upstream; false BLOCKED entries |
| `network-blocked-flow-events` | Recent individual BLOCKED flow events | web | no | no | working | `trpc validation.getBlockedFlows validation.ts:270` |  |
| `network-recent-events` | Recent sampled verdict events (API only) | web | no | no | working | `trpc validation.getRecentEvents validation.ts:326` |  |
| `network-org-stats` | Cross-cluster verdict rollup (API only) | web | no | no | working | `trpc validation.getOrgStats validation.ts:378` |  |
| `process-validation-summary` | Process verdict totals and coverage percentage | web | no | no | partial | `trpc processValidation.getSummary process-validation.ts:27` | coverage reads about 100% and means nothing (upstream verdict bug) |
| `process-coverage-gaps` | Binaries running with no TracingPolicy | web | no | no | broken | `trpc processValidation.getCoverageGaps process-validation.ts:131` | upstream data always empty (NO_POLICY unreachable) |
| `process-blocked-events` | Recent BLOCKED process events | web | no | no | partial | `trpc processValidation.getBlockedProcesses process-validation.ts:202` | only kprobe SIGKILL/OVERRIDE reach BLOCKED; reason never populated |
| `process-recent-events` | Recent sampled process events (API only) | web | no | no | working | `trpc processValidation.getRecentEvents process-validation.ts:261` |  |
| `process-org-stats` | Cross-cluster process verdict rollup (API only) | web | no | no | working | `trpc processValidation.getOrgStats process-validation.ts:320` |  |
| `process-top-blocked-binaries` | Most-blocked binaries by namespace and policy | web | no | no | partial | `trpc processValidation.getTopBlockedBinaries process-validation.ts:396` | undercounted because ingest overwrites; OVERRIDE excluded |
| `validation-dashboard-page` | /validation dashboard with network and process views | ui-only | no | no | working | `src/app/validation/page.tsx:821` |  |
| `validation-data-retention` | Intended TTL cleanup of the four validation tables | web | yes | no | stub | `prisma/schema.prisma:535,976` | no code deletes rows; tables grow unbounded |
| `coverage-gap-recommendations` | COVERAGE_GAP recommendations ranked by severity | web | no | no | partial | `recommendations.ts:271` | random-20 gap input; id omits pod so collisions; Nx counts |
| `unused-policy-recommendations` | Flag deployed policies with no matched validation events | web | no | no | partial | `recommendations.ts:356` | sampled events; Tetragon/Gateway policies always 'unused'; DB name vs YAML name mismatch |
| `consolidation-recommendations` | Jaccard similarity of CNP endpointSelector labels | web | no | no | working | `recommendations.ts:446` |  |
| `recommendation-stats` | Recommendation counts by type and severity | web | no | no | working | `recommendations.ts:135,158` |  |
| `generate-coverage-gap-policy` | Skeleton CNP for a coverage gap | web | no | no | stub | `recommendations.ts:222 getGeneratedPolicy` | no UI caller; the UI link goes to the nonexistent /policies/new |
| `archive-policy-from-recommendation` | Archive an 'unused' policy from Recommendations (removes it from the cluster) | web | no | no | working | `recommendations.ts:240 archivePolicy` |  |
| `dismiss-recommendations` | Dismiss/restore recommendations in browser localStorage | ui-only | no | no | working | `recommendations/page.tsx:45` |  |
| `active-attack-simulation-enforcement-probe` | 7 live attack probes against the demo LLM stack | ui-only | no | no | partial | `demo/scripts/demo-attacks.sh:479` | exit-status verdicts; probes 1b and 4 misreport with the shipped policies; hard-coded to the demo stack; prints SA token and /etc/shadow |

## 4. Prove a policy is safe before enforcing it

**Outcome.** Replay a candidate policy against real recorded traffic or process activity and see what it would change.

**User actions (deduplicated).**

- Simulate a Cilium policy against a cluster's last 1-30 days of recorded flows
- Simulate a Tetragon TracingPolicy against recorded process executions
- Watch status; read verdict-transition, per-namespace and sample-flow impact (or Tetragon block share and binaries)
- List, filter, cancel and delete simulations; export as JSON or CSV
- See recent simulations on a policy and dashboard counts
- (Scripts) force-complete or requeue a simulation
- Toggle topology 'simulation mode' (no effect)

**Needs a continuously running process.** The network engine runs on demand, but it has input only if the collector ran continuously and stored node-local flows. Today jobs reach it through a 30s poll loop in every collector pod (8 records flagged). Tetragon simulation runs synchronously in the request but needs ProcessSummary rows that are pushed continuously. Aggregation finalizes only when a node POSTs, and no sweeper exists.

**Exists only because of the central backend.** None flagged. Central-backend artifacts: the PENDING/RUNNING queue, the poll endpoint, per-node merging with expectedNodes and a deadline, the unauthenticated results GET (route.ts:361, confirmed), and Postgres ProcessSummary as Tetragon input. Outcome that remains: an on-demand impact summary for a candidate policy against recorded traffic or processes.

**Implementation quality.** 8 working (CRUD and views), 13 partial, 1 broken, 6 stub. The engine diverges from Cilium: today's flows are invisible; L7 rules never match real data, so any policy with a DNS rule falls to default deny; 'ingress: - {}' becomes allow-all; CIDR rules are not evaluated; protocol defaults to TCP; replies are treated as new connections. Results summed across nodes over-count N-fold, and simulations can stay RUNNING forever and starve the queue. The Tetragon evaluator matches every process for syscall kprobes with a non-zero arg index and ignores podSelector. SIMULATING status, the maxConcurrent setting, topology simulation mode and /simulation/new are dead.

**LLM involvement.** None.

| id | What it does | Runtime today | Long-running? | SaaS-only? | Quality | Key entrypoint | Notes |
|---|---|---|---|---|---|---|---|
| `create-network-flow-simulation` | Queue a PENDING Simulation for a policy and time window | both | yes | no | partial | `trpc simulation.create simulation.ts:139` | no policy-type check (Gateway FAILs, Tetragon yields zero); content not snapshotted; any org member |
| `operator-fetch-pending-simulations` | Collectors poll for pending simulation jobs | web | no | no | partial | `GET /api/operator/simulation/pending route.ts:38` | take:10 before the node filter starves the queue; unguarded RUNNING reset race; expectedNodes = k8s node count |
| `collector-simulation-worker` | Collector simulation worker (telemetry record) | operator | yes | no | partial | `cmd/collector/main.go:259-290` | merged into `operator-simulation-worker-loop`; inherits storage read defects |
| `operator-simulation-worker-loop` | Poll, run engine on local storage, POST result | operator | yes | no | working | `simulation/worker.go:89` |  |
| `network-flow-simulation-engine` | Replay CNP/CCNP against stored flows | operator | yes | no | partial | `simulation/engine.go:39 Simulate` | today's flows invisible; L7 rules never match; 'ingress: - {}' becomes allow-all; CIDR ignored; protocol defaults to TCP; replies treated as new connections |
| `aggregate-node-simulation-results` | Merge per-node results into one answer | web | no | no | partial | `POST /api/operator/simulation/results route.ts:200` | Nx over-count; lost-update race; can stay RUNNING forever; overwrites CANCELLED |
| `read-simulation-results-rest` | GET a simulation by id over REST | web | no | no | working | `GET results/route.ts:361` |  |
| `grpc-simulate-policy` | Collector gRPC SimulatePolicy on :9091 | operator | yes | no | broken | `query/server.go:346` | marshal error verified (no codec); no caller |
| `worker-direct-run-helpers` | RunOnce / RunAndReport helpers | operator | yes | no | stub | `simulation/worker.go:288` | no caller; random id 404s on report |
| `tetragon-process-simulation` | Evaluate a TracingPolicy against ProcessSummary rows | web | yes | no | partial | `trpc simulation.simulateTetragonPolicy simulation.ts:462` | syscall kprobes with a non-0 arg index match every process; podSelector ignored; Tetragon off by default so no input |
| `list-simulations` | List and filter simulations (5s poll) | web | no | no | partial | `trpc simulation.list simulation.ts:38` | UI never pages past 50 |
| `get-simulation-detail` | One simulation with results | web | no | no | working | `trpc simulation.getById simulation.ts:93` |  |
| `cancel-simulation` | Set PENDING/RUNNING to CANCELLED | web | no | no | partial | `trpc simulation.cancel simulation.ts:209` | no signal to nodes; a late node POST overwrites CANCELLED |
| `delete-simulation` | Delete a simulation row | web | no | no | working | `trpc simulation.delete simulation.ts:245` |  |
| `simulation-stats` | Dashboard simulation counts | web | no | no | working | `trpc simulation.getStats simulation.ts:270` |  |
| `export-simulation-results` | Export results as JSON or CSV | web | no | no | partial | `trpc simulation.exportResults simulation.ts:310` | Tetragon CSV is header-only; at most 100 sample flows; exports current, not simulated, YAML |
| `simulation-list-summary-ui` | Summary cards and per-row stats | ui-only | no | no | partial | `simulation/page.tsx:118-125` | counts only the loaded page; 'Impacts' sums flowsDenied; static 50% progress bar |
| `network-results-view-ui` | Verdict-change, namespace and sample-flow views | ui-only | no | no | working | `simulation/[id]/page.tsx:133-403` |  |
| `tetragon-results-view-ui` | Tetragon block share and process tables | ui-only | no | no | working | `simulation/[id]/page.tsx:406-578` |  |
| `policy-recent-simulations` | Last 5 simulations on the policy detail page | web | no | no | working | `policy.ts:178-191` |  |
| `collector-simulation-metrics` | Prometheus counters for the simulation worker | operator | yes | no | partial | `cmd/collector/main.go:821-838` | errors_total always 0 |
| `topology-simulation-mode-toggle` | Live/Simulation toggle on the topology map (telemetry record) | ui-only | no | no | stub | `topology/page.tsx:74-96` | server ignores mode (topology.ts:53); only pauses refresh |
| `topology-simulation-mode` | Same toggle (simulation record) | ui-only | no | no | stub | `topology.ts:53` | merged into `topology-simulation-mode-toggle`; same |
| `max-concurrent-simulations-setting` | SystemConfig key simulation.maxConcurrent | web | no | no | stub | `admin/settings/page.tsx:52` | nothing reads it |
| `simulation-navigation` | Navigation entry points to /simulation | ui-only | no | no | partial | `command-palette.tsx:213` | 'Start New Simulation' goes to the nonexistent /simulation/new |
| `policy-status-simulating` | PolicyStatus SIMULATING | web | no | no | stub | `prisma/schema.prisma:293` | no code ever sets it |
| `force-complete-simulation-bypassing-operator` | Scripts writing fabricated or zero results to hard-coded simulation ids | web | no | no | stub | `scripts/complete-simulation.ts:5` | hard-coded ids; fabricated data; bypasses authz and audit |
| `requeue-simulation-to-pending` | Script resetting a simulation to PENDING | web | no | no | partial | `scripts/reset-simulation.ts:5` | hard-coded id; stale processedNodes blocks pickup; old results kept |

## 5. Roll a policy out and keep it there

**Outcome.** Get a policy applied to a cluster, know whether it applied and why not, change or remove it safely, and keep the cluster converged.

**User actions (deduplicated).**

- Deploy a draft or failed policy (single or bulk)
- Undeploy a policy and keep its definition; archive (silently removes it from the cluster)
- (API) deploy a specific version, roll back, retry a failed deployment
- See deployment status, per-policy history, live progress and the fleet deployment list
- Import or adopt existing Gateway routes as deployed policies
- Operator: pull the desired set, create ManagedPolicy CRs, validate, apply, prune orphans, report back
- Detect drift (report only); pause one ManagedPolicy
- Inspect ManagedPolicy status with kubectl; apply a hand-written ManagedPolicy (undocumented)
- Apply demo YAML directly with kubectl (bypassing the operator)

**Needs a continuously running process.** The operator side: the 30s pull loop, ManagedPolicy reconcile and apply, orphan GC, drift re-checks and status callbacks (14 records flagged). A single apply is one-shot; continuous convergence and drift checks need a reconciler. Web-side deploy/undeploy/archive mutations run at request time but take effect only through the operator loop.

**Exists only because of the central backend.** operator-fetch-desired-policies, operator-report-policy-status, operator-sync-policies-to-crs, gateway-api-resource-sync and operator-report-gateway-api-status-dead are flagged. The hub pull/report channel exists because desired state lives in Postgres. Outcome that remains: declare desired policy as Kubernetes objects and have an in-cluster reconciler apply them, prune them and report their status and drift.

**Implementation quality.** 7 working, 23 partial, 7 broken, 1 stub. Root cause: the operator re-applies only when the version increases (reconciler.go:401, confirmed), and the hub sends Policy.content with version deployedVersion ?? 1 (operator/policies/route.ts:58, confirmed). So editing a live policy, versioned deploy and rollback never change the cluster. policy.deploy writes DEPLOYED before anything is applied and records no PolicyDeployment, so history, the progress banner and /deployments show nothing, and /deployments crashes on undeploy rows (page.tsx:11-22, confirmed). A FAILED policy drops out of the desired set and GC erases its error. Helm operator RBAC blocks Tetragon and all Gateway kinds. With no finalizer or ownerReferences, kubectl delete orphans resources. ManagedPolicy conditions are never written.

**LLM involvement.** None.

| id | What it does | Runtime today | Long-running? | SaaS-only? | Quality | Key entrypoint | Notes |
|---|---|---|---|---|---|---|---|
| `request-policy-deploy` | Deploy button: set DEPLOYED + deployedVersion; operator applies on next pull | both | no | no | partial | `trpc policy.deploy policy.ts:517` | DEPLOYED before apply; no polling; failure reason lost; no PolicyDeployment row; API accepts PENDING/ARCHIVED |
| `deploy-policy-status-flip` | Same policy.deploy (authoring record) | both | yes | no | partial | `policy.ts:517` | merged into `request-policy-deploy`; same |
| `bulk-policy-actions` | Multi-select deploy/archive/delete on the current page | ui-only | no | no | working | `policies/page.tsx:245-312` |  |
| `bulk-deploy-policies` | Bulk deploy subset (deployment record) | ui-only | no | no | partial | `policies/page.tsx:271` | merged into `bulk-policy-actions`; first rejection aborts the rest; FAILED excluded |
| `push-edit-to-deployed-policy` | Get edited content onto a live policy | both | no | no | broken | `policy.ts:321; reconciler.go:401` | no path raises deployedVersion; the only workaround (undeploy then deploy) drops enforcement in between |
| `deploy-specific-version` | deployment.deploy of a chosen PolicyVersion | both | no | no | broken | `trpc deployment.deploy deployment.ts:281` | operator always receives Policy.content; can stay PENDING forever; no UI caller; any org member |
| `rollback-policy-deployment` | Roll back to an earlier SUCCEEDED deployment | both | no | no | broken | `trpc deployment.rollback deployment.ts:392` | unreachable in the UI flow; never sends target content; can leave a permanent 'Deploying...' |
| `retry-failed-deployment` | Reset a FAILED deployment to PENDING | both | no | no | partial | `trpc deployment.retry deployment.ts:500` | unreachable in the UI flow; re-applies current content, not the row's version |
| `undeploy-policy` | Undeploy: UNDEPLOYING, operator deletes resources, policy back to DRAFT | both | yes | no | working | `trpc policy.undeploy policy.ts:616` |  |
| `undeploy-policy (dup record)` | Same undeploy (deployment record; duplicate id in inventory) | both | no | no | partial | `reconciler.go:485 handleUndeploy` | merged into `undeploy-policy`; marketplace policies cannot undeploy (no PolicyVersion); UI spinner never clears; failure leaves the row open |
| `archive-policy` | Archive; operator orphan GC removes the resources | both | yes | no | partial | `trpc policy.archive policy.ts:574` | cluster removal is an unmodelled side effect; no deployment record |
| `remove-undesired-policies-from-cluster` | Orphan GC of ManagedPolicies missing from the desired set | both | yes | no | partial | `reconciler.go:445-460` | CR deleted even if resource delete fails; partial applies leak; an empty response wipes the namespace |
| `gateway-import-parse` | Parse pasted kubectl YAML for Gateway routes | web | no | no | partial | `trpc policy.parseGatewayYaml policy.ts:820` | the suggested kubectl output is a List document the parser skips; computed valid flag never shown |
| `gateway-import-create` | Import a route as an already-DEPLOYED policy | web | no | no | partial | `trpc policy.importGatewayResource policy.ts:909` | any role including VIEWER; non-gateway types stored unvalidated as DEPLOYED; no audit |
| `adopt-existing-resource-as-deployed` | Same adoption via operator full Update (deployment record) | both | no | no | partial | `deployer.go:204-214` | merged into `gateway-import-create`; full replace overwrites fields owned by others; TLSRoute fails under RBAC |
| `operator-fetch-desired-policies` | GET the desired set (PENDING/DEPLOYED/UNDEPLOYING) per cluster token | web | no | yes | working | `GET /api/operator/policies route.ts:13` |  |
| `operator-report-policy-status` | PATCH apply/undeploy result back to Policy and PolicyDeployment | web | no | yes | partial | `PATCH /api/operator/policies/[id]/status route.ts:40` | no errorDetails; no state machine (a late DEPLOYED resurrects an archived policy); audit rows miss resourceType |
| `operator-sync-policies-to-crs` | 30s pull loop creating/updating ManagedPolicy CRs | operator | yes | yes | partial | `reconciler.go:356 SyncPolicies` | version-only update check (reconciler.go:401); interval read once |
| `operator-apply-managed-policy` | Reconcile a ManagedPolicy: validate, apply, record status | operator | yes | no | partial | `reconciler.go:524 ReconcilePolicy` | Helm RBAC blocks Tetragon/Gateway; only targetNamespaces[0]; '---' substring split; leaks removed documents; no predicates so hot loops |
| `operator-preflight-validate-policy` | Structural and kind/type check before apply | operator | no | no | partial | `deployer.go:243 ValidatePolicy` | no TLSRoute case; no group check for GRPC/TCP; no schema; no tests |
| `drift-detection` | Report Missing/Modified fields on deployed objects | operator | yes | no | partial | `policy/drift.go:31; reconciler.go:1051` | report-only and never surfaced; cannot be disabled; status writes requeue about once a second |
| `pause-managed-policy` | spec.paused stops apply and drift for one CR | operator | yes | no | working | `reconciler.go:527-531` |  |
| `kubectl-authored-managedpolicy` | Hand-written ManagedPolicy applied by the operator (undocumented) | operator | yes | no | partial | `managedpolicy_controller.go:29` | requires hub registration; GC deletes it in the config namespace; cross-namespace escalation |
| `inspect-managedpolicy-cr` | kubectl get mp for phase, version, resources and drift | operator | no | no | partial | `managedpolicy_types.go:21-203` | FAILED CRs are garbage-collected with their lastError; Pending/Deleting/conditions never set |
| `managedpolicy-status-phase-and-conditions` | Same status surface (coverage-gap record) | operator | yes | no | partial | `reconciler.go:903-915` | merged into `inspect-managedpolicy-cr`; conditions never written; no Paused indicator |
| `view-policy-deployment-status` | Status badge, deployedAt and version in the UI | both | no | no | partial | `policy.ts:88,149` | reflects the DB, not the cluster; no polling; no failure reason; no drift |
| `list-all-deployments` | /deployments page listing PolicyDeployments | web | no | no | broken | `trpc deployment.listAll deployment.ts:12` | statusConfig lacks UNDEPLOYING/UNDEPLOYED, so any undeploy row crashes the page (deployments/page.tsx:11-22) |
| `deployment-stats` | Deployment counts and active list | web | no | no | broken | `trpc deployment.getStats deployment.ts:82` | renders inside the crashing page; succeeded is always 0 in the UI flow |
| `policy-deployment-history` | Per-policy deployment history card | web | no | no | partial | `trpc deployment.listByPolicy deployment.ts:149` | policy.deploy records nothing, so only undeploy rows appear; errorDetails never filled |
| `active-deployment-progress` | Live banner for in-flight deployments | web | no | no | partial | `trpc deployment.getActiveDeployment deployment.ts:605` | never activates for policy.deploy or undeploy; can spin forever |
| `get-deployment-by-id` | One deployment with details (API only) | web | no | no | working | `trpc deployment.getById deployment.ts:223` |  |
| `policy-deployment-summary` | Per-policy deployment counts (API only) | web | no | no | working | `trpc deployment.getSummary deployment.ts:655` |  |
| `gateway-api-resource-sync` | Separate Gateway API sync channel | operator | yes | yes | broken | `reconciler.go:627-760` | no caller; web route /api/operator/gateway-api does not exist |
| `operator-report-gateway-api-status-dead` | Dead PATCH client for the same channel | operator | yes | yes | broken | `saas/client.go:734` | merged into `gateway-api-resource-sync`; no caller; route missing |
| `managedpolicy-delete-cleanup` | Remove resources when a ManagedPolicy is deleted | operator | yes | no | partial | `managedpolicy_controller.go:44-48` | no finalizer or ownerReferences, so kubectl delete orphans resources (SyncOwnerReference never called) |
| `deployed-resource-label-discovery` | Find a policy's resources by policyhub.io/policy-id label | operator | no | no | partial | `deployer.go:319 GetDeployedResources` | no caller; omits TracingPolicyNamespaced, NetworkPolicy and TLSRoute |
| `demo-direct-kubectl-apply-policies` | kubectl apply of static demo policy YAML, bypassing the operator | ui-only | no | no | working | `demo/scripts/apply-policies.sh:163` |  |
| `policyhubconfig-target-namespaces-unimplemented` | Cluster-wide namespace allowlist on PolicyHubConfig | operator | yes | no | stub | `policyhubconfig_types.go:65-68` | declared, read by nothing |

## 6. Reuse policies across clusters (templates and packs)

**Outcome.** Define a policy or a curated bundle once and apply, keep current and retire it across many clusters.

**User actions (deduplicated).**

- Create, list, view and delete templates; (API) update a template or promote a policy to one
- Fan a template out to selected clusters, optionally deploying; see per-cluster sync status and history
- Browse, search and view packs and their YAML; install a pack; deploy a pack to a cluster
- List installations and per-cluster pack deployments
- Author packs: create, edit, publish/unpublish, delete; add, edit, remove items; import an org policy
- See compliance framework and control IDs
- Uninstall a pack (blocked after any deploy)
- See subscription tier; be gated out of ENTERPRISE packs

**Needs a continuously running process.** None (0 flagged). All writes are request-time DB writes. Delivery to clusters rides on the operator pull loop (Roll out).

**Exists only because of the central backend.** enterprise-tier-access-gating, get-subscription-status, provision-subscription-row and org-subscription-tier are flagged (the commercial tier, with no replacement in a fully open-source model). Other central-backend artifacts: cross-tenant publish into a shared catalog, global slug uniqueness, cross-org install counts. Outcome that remains: a library of curated, versioned policy bundles with compliance-control mapping that can be applied to and upgraded across clusters.

**Implementation quality.** 18 working (catalog CRUD), 12 partial, 1 broken, 1 stub. The reuse outcome does not work end to end. Template sync rewrites DB rows but never re-applies already-deployed policies, yet marks them SYNCED. Pack deploy marks DEPLOYED synchronously and puts namespaced items in the operator's own namespace. Packs cannot be redeployed or upgraded, and uninstall is permanently blocked after any deploy. Pack content exists only in the dev seed, and several seeded items would cause cluster-wide outages. Template and pack writes have no role checks and no YAML validation.

**LLM involvement.** None.

| id | What it does | Runtime today | Long-running? | SaaS-only? | Quality | Key entrypoint | Notes |
|---|---|---|---|---|---|---|---|
| `list-templates` | List and filter templates | web | no | no | working | `trpc template.list template.ts:70` |  |
| `get-template-sync-status` | Template with per-cluster SYNCED/OUT_OF_DATE | web | no | no | partial | `trpc template.getById template.ts:122` | SYNCED means the DB row was rewritten, not applied; first match per cluster |
| `create-template` | Create an org template with v1 | web | no | no | partial | `trpc template.create template.ts:213` | only Gateway types validated; non-transactional; any role |
| `update-template` | Update a template and bump its version (API only) | web | no | no | partial | `trpc template.update template.ts:285` | no UI; non-gateway content unvalidated; any role |
| `delete-template` | Delete a template; linked policies become standalone | web | no | no | working | `trpc template.delete template.ts:376` |  |
| `template-sync-to-clusters` | Fan template content out to selected clusters | web | no | no | partial | `trpc template.sync template.ts:427` | no validation; deployed policies never get new content; deployAfterSync sticks in PENDING; VIEWER can push |
| `template-sync-history` | Past sync operations | web | no | no | working | `trpc template.getSyncHistory template.ts:630` |  |
| `create-template-from-policy` | Promote a policy to a template (API only) | web | no | no | partial | `trpc template.createFromPolicy template.ts:672` | no UI; no audit; non-transactional |
| `template-stats` | Template counts | web | no | no | working | `trpc template.getStats template.ts:767` |  |
| `browse-pack-catalog` | Search and filter published packs | web | no | no | working | `trpc marketplace.listPacks marketplace.ts:13` |  |
| `view-pack-details` | Pack items, YAML and installation state | web | no | no | working | `trpc marketplace.getPackDetails marketplace.ts:85` |  |
| `enterprise-tier-access-gating` | ENTERPRISE packs gated on the Subscription row | web | no | yes | partial | `marketplace.ts:22-28,209-221` | nothing can set ENTERPRISE; upgrade link 404s |
| `get-subscription-status` | Show the org's tier badge | web | no | yes | working | `trpc marketplace.getSubscription marketplace.ts:469` |  |
| `provision-subscription-row` | Create a FREE subscription at org creation | web | no | yes | working | `onboarding.ts:128-135; seed-default-auth.ts:36` |  |
| `org-subscription-tier` | Subscription tier model (tenancy record) | web | no | yes | partial | `prisma/schema.prisma:670-700` | merged into `provision-subscription-row`; no path sets ENTERPRISE or the Stripe fields |
| `install-pack` | Install a published pack to the org | web | no | no | working | `trpc marketplace.installPack marketplace.ts:194` |  |
| `uninstall-pack` | Uninstall a pack | web | no | no | broken | `trpc marketplace.uninstallPack marketplace.ts:264` | blocked forever after any deploy (no undeploy path); never removes policies |
| `deploy-pack-to-cluster` | Create one PENDING Policy per pack item for a cluster | both | no | no | partial | `trpc marketplace.deployToCluster marketplace.ts:304` | marked DEPLOYED synchronously; non-transactional; items land in the operator namespace; no redeploy; any role |
| `list-installations-and-deployments` | Installed packs and per-cluster status | web | no | no | partial | `trpc marketplace.getInstallations marketplace.ts:411` | status is bookkeeping, never the operator outcome |
| `list-my-authored-packs` | Packs authored by my org | web | no | no | working | `trpc marketplace.getMyPacks marketplace.ts:486` |  |
| `create-pack` | Create a draft pack | web | no | no | working | `trpc marketplace.createPack marketplace.ts:519` |  |
| `update-pack-metadata` | Edit pack metadata | web | no | no | working | `trpc marketplace.updatePack marketplace.ts:568` |  |
| `publish-unpublish-pack` | Toggle isPublished | web | no | no | working | `marketplace.ts:581,600` |  |
| `delete-pack` | Delete an uninstalled pack | web | no | no | working | `trpc marketplace.deletePack marketplace.ts:611` |  |
| `add-policy-to-pack` | Add a policy item to a pack | web | no | no | working | `trpc marketplace.addPolicyToPack marketplace.ts:652` |  |
| `update-pack-policy` | Edit a pack item | web | no | no | working | `trpc marketplace.updatePackPolicy marketplace.ts:700` |  |
| `remove-pack-policy` | Remove a pack item | web | no | no | working | `trpc marketplace.removePackPolicy marketplace.ts:749` |  |
| `list-org-policies-for-import` | Search org policies for import into a pack | web | no | no | working | `trpc marketplace.listOrgPolicies marketplace.ts:845` |  |
| `import-org-policy-into-pack` | Copy an org policy into a pack | web | no | no | partial | `trpc marketplace.importPolicyToPack marketplace.ts:785` | lossy type mapping: anything not CCNP becomes CILIUM_NETWORK (marketplace.ts:834) |
| `compliance-control-mapping-display` | Compliance framework and control-ID badges | web | no | no | partial | `marketplace.ts:71,146` | display only; lost on deploy; no report |
| `seeded-builtin-pack-catalog` | 8 packs / 22 items in the dev seed | web | no | no | partial | `prisma/seed.ts:528-1196` | not seeded on install; several items would cause cluster-wide outages (seed.ts:774-789,1100-1111) |
| `marketplace-feature-flag` | SystemConfig key feature.marketplace | web | no | no | stub | `admin/settings/page.tsx:58-63` | nothing reads it |

## 7. Manage clusters

**Outcome.** Know which clusters run the operator, at what version, whether it is alive, and install and configure it reproducibly.

**User actions (deduplicated).**

- See the fleet table and per-cluster detail (status, operator version, heartbeat, node/namespace counts)
- Add a cluster record; test API connectivity; edit labels; delete a cluster
- Install the operator via the wizard, the Helm chart or raw manifests
- Have the operator self-register (bootstrap) or register a pre-created cluster
- Mint, list and revoke registration tokens; mint agent/API tokens
- (API) list, revoke, rotate, validate and regenerate tokens
- See liveness via heartbeat and stale-heartbeat marking
- Configure the operator through PolicyHubConfig
- See dashboard fleet totals; SuperAdmin cross-org cluster list

**Needs a continuously running process.** The operator manager runtime (PolicyHubConfig reconcile, sync and heartbeat tickers), bootstrap/registration, the heartbeat, token refresh (intended) and the 10-minute stale sweep (6 records flagged). Cluster CRUD, tokens and install text run at request time.

**Exists only because of the central backend.** 15 records are flagged: registration and agent token minting, listing, revocation, rotation and validation; operator API auth; bootstrap and legacy registration; token refresh; the cross-org cluster view; the scope backfill script. All of them exist to connect an in-cluster agent to the central hub. Outcome that remains: a fleet inventory (labels, operator version, liveness) and a reproducible install.

**Implementation quality.** 10 working, 21 partial, 2 broken, 2 stub. No documented install path works fully. Helm bootstrap mode cannot start pods (a required cluster-id key is never rendered). Kustomize RBAC cannot write the bootstrap Secret. The wizard targets a private ECR chart and nonexistent /api/install routes. The server-generated instructions name a repo, chart and CRD kind that do not exist. The heartbeat always reports 'healthy'. Deleting a cluster removes nothing in-cluster. Several chart and wizard toggles (admissionWebhook, telemetry.enabled) do nothing.

**LLM involvement.** None.

| id | What it does | Runtime today | Long-running? | SaaS-only? | Quality | Key entrypoint | Notes |
|---|---|---|---|---|---|---|---|
| `list-clusters-fleet-view` | Fleet table with filter, search, sort and CSV | web | no | no | working | `trpc cluster.list cluster.ts:42` |  |
| `view-cluster-detail` | One cluster's operator status and inventory | web | no | no | working | `trpc cluster.getById cluster.ts:77` |  |
| `create-cluster-record-manually` | Add a cluster record; mints an operator token | web | no | no | partial | `trpc cluster.create cluster.ts:98` | returned token discarded by the UI (orphaned); errors not shown; any role |
| `test-cluster-connection` | Server-side Kubernetes API pre-flight | web | no | no | partial | `trpc cluster.testConnection cluster.ts:278` | SSRF guard blocks private IPs (on-prem); caCert ignored by fetch |
| `edit-cluster-metadata` | Rename; edit description and environment | web | no | no | working | `trpc cluster.update cluster.ts:172` |  |
| `delete-cluster` | Delete the cluster row and its cascades | web | no | no | partial | `trpc cluster.delete cluster.ts:239` | nothing removed in-cluster; token cascade stops operator cleanup; VIEWER can delete |
| `regenerate-cluster-operator-token` | Revoke and mint the cluster token (API only) | web | no | yes | partial | `trpc cluster.regenerateToken cluster.ts:295` | no UI; revokedAt only, so token.list shows ACTIVE |
| `operator-install-instructions-legacy` | helm/kubectl install text for a cluster | web | no | no | broken | `trpc cluster.getInstallInstructions cluster.ts:356` | wrong repo, chart, CRD group/kind and manifest URL; no caller |
| `registration-token-create` | Org-level cluster:create token | web | no | yes | working | `trpc cluster.createRegistrationToken cluster.ts:435` |  |
| `registration-token-list` | List registration tokens | web | no | yes | working | `trpc cluster.listRegistrationTokens cluster.ts:485` |  |
| `registration-token-revoke` | Revoke a registration token | web | no | yes | working | `trpc cluster.revokeRegistrationToken cluster.ts:508` |  |
| `bootstrap-install-instructions` | Bootstrap-mode install text | web | no | no | broken | `trpc cluster.getBootstrapInstructions cluster.ts:556` | same wrong repo/chart/CRD; no caller |
| `token-create-agent-or-api` | Mint nomo_agent_ / nomo_api_ tokens | web | no | yes | partial | `trpc token.create token.ts:39` | API tokens have no consumer; AGENT tokens lack simulation:write; API tokens can bind another org's clusterId |
| `token-inventory` | List, get and count tokens (API only) | web | no | yes | partial | `trpc token.list token.ts:148` | no UI; revokedAt-only tokens reported ACTIVE |
| `token-revoke` | Revoke a token (API only) | web | no | yes | partial | `trpc token.revoke token.ts:302` | no UI |
| `token-rotate` | Rotate a token (API only) | web | no | yes | partial | `trpc token.rotate token.ts:362` | no UI; can resurrect revoked tokens |
| `token-validate` | Validate a raw token (API only) | web | no | yes | partial | `trpc token.validate token.ts:469` | reports revokedAt-only tokens valid; ignores clusterId and scope |
| `operator-bootstrap-self-registration` | Operator registers itself using a registration token | both | yes | yes | partial | `POST /api/operator/bootstrap route.ts:46; reconciler.go:162` | Helm bootstrap mode cannot start pods (missing cluster-id key); kustomize RBAC cannot write the Secret; non-idempotent 409 |
| `operator-register-legacy` | Operator registers a pre-created cluster | both | yes | yes | partial | `POST /api/operator/register route.ts:22; reconciler.go:309` | clusterIdSecretRef not stored, so telemetry/validation never start; hard-coded version |
| `operator-heartbeat` | 60s heartbeat updates cluster liveness and inventory | both | yes | no | partial | `POST /api/operator/heartbeat route.ts:25; reconciler.go:763` | always 'healthy', so DEGRADED/ERROR unreachable; expiry warning dropped |
| `operator-token-refresh` | Operator token self-rotation endpoint | web | yes | yes | partial | `POST /api/operator/refresh-token route.ts:27` | the operator never calls it; wizard tokens expire in 90 days or less |
| `stale-cluster-detection` | Mark clusters ERROR after 2h without a heartbeat | web | no | no | working | `src/lib/cluster-health-check.ts:22` |  |
| `stale-cluster-cron` | Same sweep, scheduler side (tenancy record) | web | yes | no | working | `src/lib/scheduler.ts:19` | merged into `stale-cluster-detection` |
| `operator-api-authentication` | Bearer-token auth for /api/operator/* | web | no | yes | working | `src/lib/api-auth.ts:69` |  |
| `operator-control-loop` | Manager runtime: PolicyHubConfig reconcile, sync and heartbeat tickers | operator | yes | no | partial | `cmd/main.go:34; policyhubconfig_controller.go:60` | tickers never restart or stop; one shared config; ping-only probes; chart env vars unused |
| `policyhubconfig-configuration` | PolicyHubConfig CRD fields and status | operator | no | no | partial | `policyhubconfig_types.go:9-162` | batchSize/targetNamespaces unread; driftCheckInterval cannot disable; conditions never False |
| `agent-install-wizard` | /clusters/install token plus generated helm/kubectl/values | web | no | no | partial | `src/app/clusters/install/page.tsx:43` | private ECR chart; /api/install/* routes missing; dead toggles; wrong verify labels |
| `agent-helm-chart` | nomothetes-agent chart (operator, collector, CRDs, PolicyHubConfig) | operator | no | no | partial | `operator/charts/nomothetes-agent` | bootstrap mode cannot start pods; operator RBAC lacks Tetragon/Gateway; dead values; vercel.app default serverUrl |
| `raw-manifest-install` | make install/deploy and all-in-one manifests | operator | no | no | partial | `operator/Makefile:82-99; operator/deploy/*.yaml` | kustomize RBAC cannot write the bootstrap Secret; committed token in eks-demo manifest; :latest images |
| `fleet-dashboard-overview` | Dashboard cluster totals and cards | web | no | no | partial | `src/app/dashboard/page.tsx:14` | 'Active' counts all clusters; Add Cluster goes to /clusters/new (not found) |
| `superadmin-cross-org-cluster-view` | SuperAdmin cluster list across orgs | web | no | yes | working | `trpc admin.listClusters admin.ts:415` |  |
| `superadmin-list-clusters` | Same admin.listClusters (tenancy record) | web | no | no | partial | `admin/clusters/page.tsx:17` | merged into `superadmin-cross-org-cluster-view`; UI never pages past 100 |
| `token-scope-backfill-script` | One-off script widening one token's scopes | web | no | yes | partial | `scripts/update-token-scopes.ts:5` | hard-coded cluster id; picks an arbitrary token |
| `agent-chart-dead-feature-toggles` | Chart features.policySync/admissionWebhook/auditLogging and wizard checkboxes | both | no | no | stub | `values.yaml:184-187; helm-values-generator.ts:81` | no template reads them; no admission webhook exists |
| `helm-telemetry-enabled-dead-toggle` | telemetry.enabled value and wizard 'Enable Telemetry' checkbox | both | no | no | stub | `values.yaml:164; helm-values-generator.ts:76,152` | merged into `agent-chart-dead-feature-toggles`; no template reads it; unchecking still collects |

## 8. Identity, tenancy and audit

**Outcome.** Control who may view or change cluster policy, and keep a durable record of who changed what and when.

**User actions (deduplicated).**

- Sign in with Clerk, or run anonymous as SuperAdmin; get a 503 on auth misconfiguration
- See own identity and role; be authorized by role tier
- Create an org via onboarding; invite, list, resend, revoke and accept invitations; receive email or a copy link
- SuperAdmin: view users and orgs, create orgs, change roles (API), invite into any org, list invitations, view stats
- Browse and export the audit log (SuperAdmin); query own org's trail (API, ORG_ADMIN)
- Have user and system actions recorded in the audit log
- Manage team members (placeholder only)

**Needs a continuously running process.** Only audit-log-system-events (rows written by operator callbacks and the cron). Everything else runs at request time.

**Exists only because of the central backend.** 18 records are flagged: onboarding, org invitations and acceptance, invitation email, the admin console gate, org listing and creation, the settings hub. Multi-tenant org signup and membership have no meaning in a single-team self-hosted install. Outcome that remains: view-versus-change permissions on cluster policy (Kubernetes RBAC territory) and an audit trail.

**Implementation quality.** 14 working, 18 partial, 3 stub. Authorization is inconsistent: the template, deployment, cluster, marketplace, recommendations, simulation and validation routers alias protectedProcedure to org membership only (confirmed), so a VIEWER can deploy, roll back, sync templates, deploy packs, archive policies and delete clusters. CLUSTER_ADMIN is unreachable. invitation.accept trusts the invitation email for new Clerk users. The default auth mode is anonymous SuperAdmin. Audit coverage has gaps: many mutations are unaudited and inconsistent columns make filters miss rows. Member management is a placeholder.

**LLM involvement.** None.

| id | What it does | Runtime today | Long-running? | SaaS-only? | Quality | Key entrypoint | Notes |
|---|---|---|---|---|---|---|---|
| `authn-request-gate` | Default-deny Next.js middleware with a public allowlist | web | no | no | working | `src/middleware.ts:140` |  |
| `anonymous-admin-mode` | NOMO_AUTH_PROVIDER=none: every request is the seeded SuperAdmin | web | no | no | working | `src/lib/auth/providers/none.ts:99` |  |
| `clerk-authentication` | Clerk sign-in and sign-up | web | no | no | partial | `src/lib/auth/providers/clerk.ts:18` | no sign-out; OIDC unimplemented; stock image cannot run Clerk without a rebuild |
| `auth-config-fail-closed` | 503 on build/runtime auth provider mismatch | web | no | no | working | `src/lib/auth/provider-agreement.ts:72` |  |
| `rbac-procedure-tiers` | Role hierarchy and tRPC procedure tiers | web | no | no | partial | `src/server/trpc.ts:132-194` | template/deployment/cluster/marketplace routers alias to orgProtected, so VIEWER can mutate; CLUSTER_ADMIN unreachable |
| `current-user-identity` | user.me and admin nav gating | web | no | no | working | `src/server/routers/user.ts:13` |  |
| `onboarding-check-status` | Decide whether a user needs onboarding | web | no | yes | working | `onboarding.ts:14` |  |
| `onboarding-create-organization` | Self-service org creation; user becomes ORG_ADMIN | web | no | yes | working | `onboarding.ts:51` |  |
| `onboarding-slug-helpers` | Suggest and check an org slug | web | no | yes | working | `onboarding.ts:169,182` |  |
| `org-invitation-create` | Invite an email with a role | web | no | yes | partial | `invitation.ts:27` | cannot be accepted with auth=none; links point to localhost under Helm; case-sensitive duplicate checks |
| `org-invitation-list` | List org invitations | web | no | yes | partial | `invitation.ts:190` | UI fetches 50 and never pages |
| `org-invitation-resend` | Extend and re-email an invitation | web | no | yes | working | `invitation.ts:425` |  |
| `org-invitation-revoke` | Delete a pending invitation | web | no | yes | working | `invitation.ts:533` |  |
| `invitation-view-public` | Public invitation page | web | no | yes | working | `invitation.ts:262` |  |
| `invitation-accept` | Accept an invitation and join the org | web | no | yes | partial | `invitation.ts:314` | trusts the invitation email for new Clerk users, so any account can claim it (including ORG_ADMIN); non-transactional |
| `team-members-management` | Members tab: list, change role, remove | ui-only | no | no | stub | `settings/team/page.tsx:224-233` | 'coming soon' placeholder; no API |
| `settings-hub` | Settings landing grid | ui-only | no | yes | partial | `src/app/settings/page.tsx:53` | Notifications/Integrations not built; API Tokens links to /clusters |
| `admin-area-gate` | SuperAdmin console layout gate | web | no | yes | working | `src/app/(admin)/layout.tsx:14` |  |
| `superadmin-dashboard-stats` | Platform totals and recent activity | web | no | no | partial | `admin.ts:22` | 'active users' means updatedAt; System Health panel hard-coded |
| `superadmin-view-users` | List and view users across orgs | web | no | no | partial | `admin.ts:110,168` | UI never pages past 50; status column hard-coded |
| `superadmin-update-user` | Change role, SuperAdmin flag or org (API only) | web | no | no | partial | `admin.ts:191` | no UI; privilege changes not audited |
| `superadmin-view-organizations` | List and view orgs | web | no | yes | partial | `admin.ts:225,272` | no paging; no org edit or delete |
| `superadmin-create-organization` | Create an org (admin) | web | no | yes | working | `admin.ts:316` |  |
| `superadmin-invite-user` | Invite into any org | web | no | yes | partial | `admin.ts:503` | UI ignores inviteUrl when email is unconfigured; not audited |
| `superadmin-list-all-invitations` | All invitations platform-wide | web | no | yes | partial | `admin.ts:631` | count cards query limit 1; Load More is dead |
| `superadmin-audit-viewer` | Cross-tenant audit browser with CSV export | web | no | no | working | `admin.ts:353; admin/audit/page.tsx:30` |  |
| `org-audit-trail-api` | Org-scoped audit list and forResource (API only) | web | no | no | partial | `audit.ts:19,78` | no UI; filters miss rows lacking resourceType/clusterId |
| `audit-log-writing` | logAudit and direct audit writes for user actions | web | no | no | partial | `src/lib/permissions.ts:163` | many mutations unaudited; most writes happen after commit; inconsistent columns |
| `deployment-audit-trail` | Deploy/rollback/retry/undeploy audit rows (deployment record) | both | no | no | partial | `deployment.ts:371,478,584` | merged into `audit-log-writing`; archivePolicy and importGatewayResource unaudited; duplicate undeploy rows |
| `fleet-audit-trail` | Cluster/token lifecycle audit rows (fleet record) | web | no | no | partial | `cluster.ts:150-550` | merged into `audit-log-writing`; no clusterId or resourceType, so filters miss them |
| `audit-log-system-events` | Operator and cron audit rows (no actor) | both | yes | no | working | `status/route.ts:151,214; cluster-health-check.ts:56` |  |
| `admin-danger-zone` | Clear old audit logs / purge invitations buttons | ui-only | no | no | stub | `admin/settings/page.tsx:266-298` | buttons disabled; no API |
| `invitation-email-delivery` | Invitation email via Resend, or a manual link | web | no | yes | partial | `src/lib/email/index.ts:150` | SMTP unimplemented; unescaped HTML; localhost links |
| `email-delivery-provider` | Same provider (coverage-gap record) | web | no | yes | partial | `src/lib/email/index.ts:52` | merged into `invitation-email-delivery`; docker-compose sets an empty provider that defeats Resend auto-detection (plausible) |
| `smtp-email-provider-config` | SMTP configuration surface | web | no | yes | stub | `src/lib/email/index.ts:72-78` | throws not implemented; env var names disagree |

## 9. Run and maintain the tooling itself

**Outcome.** Install and health-check the system's own components, and stand up a cluster to try it on.

**User actions (deduplicated).**

- Install the web control plane (Helm, docker-compose) with migrations and optional ingress
- Probe liveness/readiness; check provider configuration status (/api/health, /api/status/*)
- Fail fast on bad env at startup; tune platform settings (inert)
- Check collector health and scrape collector metrics
- Browse and edit the DB with Prisma Studio
- Provision a demo EKS cluster with Cilium, Tetragon, NGF and an LLM workload
- Take a guided UI tour

**Needs a continuously running process.** The web server, its ingress and probes, and the collector health/metrics endpoints (5 records flagged). Migrations, config validation and status checks are one-shot.

**Exists only because of the central backend.** web-app-helm-chart, web-chart-ingress-exposure, web-chart-service-account, trpc-transport, web-control-plane-health-probes and email-config-status-check are flagged. Everything web-side here goes away with the web app. Outcome that remains: install and health-check the in-cluster components, report whether Cilium/Hubble/Tetragon are present, and a demo/test cluster.

**Implementation quality.** 7 working, 9 partial, 1 broken, 1 stub. The web chart regenerates the DB password and encryption key on every upgrade and runs two schema-management modes. Status endpoints report SMTP as configured though it is unimplemented. No code reads any SystemConfig key. Collector readiness misses mid-stream disconnects, and two storage gauges are wrong. The demo script installs a macOS binary on Linux and requests more than a t3.medium node can give.

**LLM involvement.** Status endpoints report LLM provider configuration only (no model call).

| id | What it does | Runtime today | Long-running? | SaaS-only? | Quality | Key entrypoint | Notes |
|---|---|---|---|---|---|---|---|
| `web-app-helm-chart` | Web control-plane Helm chart and docker-compose | web | yes | yes | partial | `charts/nomothetes` | secrets regenerate on every upgrade; no NEXTAUTH_URL/APP_URL/CRON_SECRET; anonymous admin by default |
| `web-chart-ingress-exposure` | Ingress for the UI, tRPC and operator APIs | web | yes | yes | working | `charts/nomothetes/templates/app/ingress.yaml` |  |
| `web-chart-service-account` | Web app ServiceAccount | web | no | yes | working | `charts/nomothetes/templates/serviceaccount.yaml` |  |
| `db-schema-migration` | prisma migrate deploy hook plus db push at start | web | no | no | partial | `charts/nomothetes/templates/hooks/migrate-job.yaml` | two schema modes on one DB; pre-install hook likely cannot reach the DB on first install (plausible) |
| `trpc-transport` | tRPC HTTP handler and client | web | no | yes | working | `src/app/api/trpc/[trpc]/route.ts:10` |  |
| `liveness-readiness-probes` | /api/live and /api/ready for kubelet | web | yes | no | working | `src/app/api/live/route.ts:23; ready/route.ts:25` |  |
| `health-diagnostics` | /api/health DB and provider report | web | no | no | partial | `src/app/api/health/route.ts:38` | naive config fields; public, leaks provider names and DB errors |
| `web-control-plane-health-probes` | Same live/ready/health probes (fleet record) | web | no | yes | working | `src/app/api/live, ready, health` | merged into `liveness-readiness-probes` |
| `provider-status-endpoints` | /api/status/auth, email and llm | web | no | no | partial | `src/app/api/status/*/route.ts` | documented kubectl commands now need a session; SMTP var name mismatch; temporary _debug block |
| `llm-status` | LLM enabled/provider report (authoring record) | web | no | no | working | `src/app/api/status/llm/route.ts:14` | merged into `provider-status-endpoints` |
| `email-config-status-check` | Email config status and startup check | web | no | yes | broken | `src/app/api/status/email/route.ts:12` | merged into `provider-status-endpoints`; reports SMTP as configured though it is unimplemented; wrong env var name |
| `startup-config-validation` | Fail-fast env validation in instrumentation | web | no | no | partial | `src/lib/config-validator.ts:19` | passes SMTP and OIDC configs that then fail at request time |
| `system-config-settings` | SuperAdmin key/value SystemConfig settings page | web | no | no | stub | `admin.ts:459,477` | no code reads any key |
| `collector-health-readiness` | Collector /healthz, /readyz, /sources | operator | yes | no | partial | `cmd/collector/health.go:15` | lastEventAt always 'never'; mid-stream disconnects still report Ready |
| `collector-prometheus-metrics` | Collector /metrics | operator | yes | no | partial | `cmd/collector/main.go:708` | storage_events_total counts the 10% sample; storage_bytes only after rotation |
| `raw-db-browse-edit-prisma-studio` | npm run db:studio raw DB GUI | web | no | no | working | `package.json:18` |  |
| `demo-eks-environment-provisioning` | Demo EKS cluster with Cilium, Tetragon, NGF and Ollama | web | no | no | partial | `demo/scripts/setup-eks-demo.sh:330` | darwin binary installed on Linux; Ollama requests a full t3.medium; no EBS CSI addon |
| `dashboard-guided-tour` | First-run dashboard tour | ui-only | no | no | partial | `src/components/guided-tour/tour-provider.tsx:38` | two tours defined against nonexistent targets |

## Stub, partial or broken capabilities

Do not promise parity with these: they never worked as described, or worked only in part. Reasons come from the inventory's verified quality evidence.

### Broken (21 records)

| id | Group | Why |
|---|---|---|
| `clone-policy` | 1 | route /policies/new does not exist (src/app/policies holds only page.tsx, [id], generate); cloneFrom/prefill never read |
| `rule-based-nl-policy-generation` | 1 | 3 of its 4 documented examples produce wrong or empty policies; no UI caller; output never validated |
| `local-telemetry-query-grpc-api` | 2 | no proto codec so wire calls fail to marshal (verified for SimulatePolicy); no caller; unauthenticated by default |
| `operator-telemetry-validation-startup` | 2 | starts only with literal spec.clusterId or after a restart; validation agent never fed and posts to a wrong URL (reporter.go:64) |
| `operator-gateway-route-live-validation` | 3 | results stripped by the ingest zod schema (validation/route.ts:58-61); HTTPRoute only |
| `gateway-api-route-validation` | 3 | computed, then dropped server-side; no ReferenceGrant or parent-kind checks |
| `manager-side-validation-agent` | 3 | never fed flows; wrong endpoint URL; forbidden gateway list may block the first reconcile (plausible) |
| `process-validation-reporting` | 3 | Action overwritten upstream (normalizer.go:98-103): SIGKILL exits count ALLOWED, NO_POLICY unreachable, each process counted twice |
| `process-coverage-gaps` | 3 | upstream data always empty (NO_POLICY unreachable) |
| `grpc-simulate-policy` | 4 | marshal error verified (no codec); no caller |
| `push-edit-to-deployed-policy` | 5 | no path raises deployedVersion; the only workaround (undeploy then deploy) drops enforcement in between |
| `deploy-specific-version` | 5 | operator always receives Policy.content; can stay PENDING forever; no UI caller; any org member |
| `rollback-policy-deployment` | 5 | unreachable in the UI flow; never sends target content; can leave a permanent 'Deploying...' |
| `list-all-deployments` | 5 | statusConfig lacks UNDEPLOYING/UNDEPLOYED, so any undeploy row crashes the page (deployments/page.tsx:11-22) |
| `deployment-stats` | 5 | renders inside the crashing page; succeeded is always 0 in the UI flow |
| `gateway-api-resource-sync` | 5 | no caller; web route /api/operator/gateway-api does not exist |
| `operator-report-gateway-api-status-dead` | 5 | no caller; route missing |
| `uninstall-pack` | 6 | blocked forever after any deploy (no undeploy path); never removes policies |
| `operator-install-instructions-legacy` | 7 | wrong repo, chart, CRD group/kind and manifest URL; no caller |
| `bootstrap-install-instructions` | 7 | same wrong repo/chart/CRD; no caller |
| `email-config-status-check` | 9 | reports SMTP as configured though it is unimplemented; wrong env var name |

### Stub (19 records)

| id | Group | Why |
|---|---|---|
| `dead-duplicate-aggregate-submitters` | 2 | no non-test caller |
| `dead-event-batcher` | 2 | no caller; racy if wired (buffer.go:356-363) |
| `crd-flowcollection-batchsize-unimplemented` | 2 | validated by the API server, read by nothing |
| `validation-data-retention` | 3 | no code deletes rows; tables grow unbounded |
| `generate-coverage-gap-policy` | 3 | no UI caller; the UI link goes to the nonexistent /policies/new |
| `worker-direct-run-helpers` | 4 | no caller; random id 404s on report |
| `topology-simulation-mode-toggle` | 4 | server ignores mode (topology.ts:53); only pauses refresh |
| `topology-simulation-mode` | 4 | same |
| `max-concurrent-simulations-setting` | 4 | nothing reads it |
| `policy-status-simulating` | 4 | no code ever sets it |
| `force-complete-simulation-bypassing-operator` | 4 | hard-coded ids; fabricated data; bypasses authz and audit |
| `policyhubconfig-target-namespaces-unimplemented` | 5 | declared, read by nothing |
| `marketplace-feature-flag` | 6 | nothing reads it |
| `agent-chart-dead-feature-toggles` | 7 | no template reads them; no admission webhook exists |
| `helm-telemetry-enabled-dead-toggle` | 7 | no template reads it; unchecking still collects |
| `team-members-management` | 8 | 'coming soon' placeholder; no API |
| `admin-danger-zone` | 8 | buttons disabled; no API |
| `smtp-email-provider-config` | 8 | throws not implemented; env var names disagree |
| `system-config-settings` | 9 | no code reads any key |

### Partial (137 records)

| id | Group | Why |
|---|---|---|
| `topology-flow-to-policy-prefill` | 1 | pod names are always 'unknown' so selectors are app: unknown; external-world edges produce wrong YAML (DetailPanel.tsx:16-22) |
| `validate-policy-yaml` | 1 | shallow, no CRD schema; skipped on template, template-sync, import and type-only update paths (template.ts:233, policy.ts:361,954) |
| `update-policy-new-version` | 1 | non-transactional version write; accepts raw status field (policy.ts:71); edits to a deployed policy never reach the cluster |
| `ai-generate-policy-llm` | 1 | no TLSRoute; output not validated server-side; no in-handler auth (open when auth=none); null provider cached until restart |
| `process-event-to-tetragon-policy-prompt` | 1 | 'generate for all' uses only the first namespace (ProcessEventsPanel.tsx:186-188); prompts are static templates |
| `gateway-validation-status` | 1 | static only, no controller Accepted condition; 'pending' always 0 (policy.ts:782-802) |
| `policy-targeting` | 1 | operator uses only targetNamespaces[0]; empty does not mean all; targetLabels never consumed |
| `type-tetragon` | 1 | Helm operator ClusterRole lacks tracingpolicies (rbac.yaml:22-68); TracingPolicy missing from isClusterScoped; boilerplate matchNamespaces likely invalid |
| `type-gateway-httproute` | 1 | Helm operator ClusterRole has no gateway.networking.k8s.io rules; status is static only |
| `type-gateway-grpcroute` | 1 | apiVersion inconsistent across form/template/prompt; no apiGroup check; Helm RBAC gap |
| `type-gateway-tcproute` | 1 | Helm RBAC gap; import command omits tcproutes; v1alpha2 only |
| `type-gateway-tlsroute` | 1 | absent from generate-ai; no operator kind case (deployer.go:279-315); no tlsroutes RBAC in kustomize role or Helm chart |
| `collect-hubble-flows` | 2 | every pod streams the cluster-wide Relay with no node filter (hubble.go:199-218), so data is (nodes+1)x; bytes/packets never set; first connect failure is terminal |
| `collect-tetragon-process-events` | 2 | receipt-time timestamps; any SIGKILL exit labelled enforcement; Action overwritten by normalizer |
| `normalize-enrich-events` | 2 | overwrites Action with binary category (normalizer.go:98-103), breaking process verdicts; sensitive_access never fires; substring categorizer |
| `persist-raw-events-locally` | 2 | today's file unreadable until UTC midnight or restart; 100k-row cap per file; unfinalized on crash; raw unredacted 0644 files |
| `local-hourly-stats-rollup` | 2 | no reader (GetHourlyStats test-only); bytes/packets always 0; counts multiplied across nodes |
| `local-retention-and-storage-limits` | 2 | index time retention compares microseconds to seconds so never deletes (retention.go:334-339); can unlink today's open file |
| `aggregate-and-push-telemetry-summaries` | 2 | counts about (nodes+1)x; bytes 0; reply flows become separate buckets; failed batches dropped |
| `l7-http-dns-summaries` | 2 | stored but never read by any router or page; DNS type never set |
| `manager-embedded-hubble-aggregation` | 2 | duplicates collector data (N+1x); batchSize unread; no redactor passed |
| `ingest-telemetry-aggregates` | 2 | drops summaries without topBinaries; several fields validated but not stored; no retention; skipDuplicates ineffective |
| `cluster-telemetry-freshness` | 2 | write-only: nothing reads it; per cluster only |
| `topology-graph` | 2 | pods always 'unknown'; intra-namespace traffic dropped; 'no-policy' edges effectively dead; counts inflated |
| `runtime-process-events-view` | 2 | upstream verdicts wrong (SIGKILL exits show ALLOWED); sampled; execCount hard-coded 1 |
| `flow-verdict-matching-agent` | 3 | first match instead of union; CIDR/entities-only rules match anything; protocol defaults to TCP; prefix-stripped labels never match; reply flows; Nx duplication; no tests |
| `collector-flow-validation-agent` | 3 | same defects; off without a SaaS endpoint (main.go:294) |
| `validation-policy-cache-refresh` | 3 | list-and-replace, not a watch; 'specs:' policies skipped; namespace selector key mismatch |
| `network-validation-reporting` | 3 | 'top 20' is random map order; state reset before send so failed POSTs lose data; mis-bucketed hours |
| `blocked-verdict-logging` | 3 | only with a SaaS endpoint; inherits false BLOCKED and Nx duplication; OVERRIDE not logged |
| `collector-process-validation-reporter` | 3 | verdict defeated by the normalizer overwrite |
| `ingest-network-validation` | 3 | non-transactional read-modify-write races across pods; gatewayValidation dropped; N copies of each event |
| `ingest-process-validation` | 3 | topBlocked/coverageGaps overwritten, not merged (route.ts:113-114) |
| `network-coverage-gaps` | 3 | reads at most 10 hourly rows whatever the window (validation.ts:168); input is a random 20 per flush |
| `network-top-blocked` | 3 | take:10 truncation; dst pod/port collapsed upstream; false BLOCKED entries |
| `process-validation-summary` | 3 | coverage reads about 100% and means nothing (upstream verdict bug) |
| `process-blocked-events` | 3 | only kprobe SIGKILL/OVERRIDE reach BLOCKED; reason never populated |
| `process-top-blocked-binaries` | 3 | undercounted because ingest overwrites; OVERRIDE excluded |
| `coverage-gap-recommendations` | 3 | random-20 gap input; id omits pod so collisions; Nx counts |
| `unused-policy-recommendations` | 3 | sampled events; Tetragon/Gateway policies always 'unused'; DB name vs YAML name mismatch |
| `active-attack-simulation-enforcement-probe` | 3 | exit-status verdicts; probes 1b and 4 misreport with the shipped policies; hard-coded to the demo stack; prints SA token and /etc/shadow |
| `create-network-flow-simulation` | 4 | no policy-type check (Gateway FAILs, Tetragon yields zero); content not snapshotted; any org member |
| `operator-fetch-pending-simulations` | 4 | take:10 before the node filter starves the queue; unguarded RUNNING reset race; expectedNodes = k8s node count |
| `collector-simulation-worker` | 4 | inherits storage read defects |
| `network-flow-simulation-engine` | 4 | today's flows invisible; L7 rules never match; 'ingress: - {}' becomes allow-all; CIDR ignored; protocol defaults to TCP; replies treated as new connections |
| `aggregate-node-simulation-results` | 4 | Nx over-count; lost-update race; can stay RUNNING forever; overwrites CANCELLED |
| `tetragon-process-simulation` | 4 | syscall kprobes with a non-0 arg index match every process; podSelector ignored; Tetragon off by default so no input |
| `list-simulations` | 4 | UI never pages past 50 |
| `cancel-simulation` | 4 | no signal to nodes; a late node POST overwrites CANCELLED |
| `export-simulation-results` | 4 | Tetragon CSV is header-only; at most 100 sample flows; exports current, not simulated, YAML |
| `simulation-list-summary-ui` | 4 | counts only the loaded page; 'Impacts' sums flowsDenied; static 50% progress bar |
| `collector-simulation-metrics` | 4 | errors_total always 0 |
| `simulation-navigation` | 4 | 'Start New Simulation' goes to the nonexistent /simulation/new |
| `requeue-simulation-to-pending` | 4 | hard-coded id; stale processedNodes blocks pickup; old results kept |
| `request-policy-deploy` | 5 | DEPLOYED before apply; no polling; failure reason lost; no PolicyDeployment row; API accepts PENDING/ARCHIVED |
| `deploy-policy-status-flip` | 5 | same |
| `bulk-deploy-policies` | 5 | first rejection aborts the rest; FAILED excluded |
| `retry-failed-deployment` | 5 | unreachable in the UI flow; re-applies current content, not the row's version |
| `undeploy-policy (dup record)` | 5 | marketplace policies cannot undeploy (no PolicyVersion); UI spinner never clears; failure leaves the row open |
| `archive-policy` | 5 | cluster removal is an unmodelled side effect; no deployment record |
| `remove-undesired-policies-from-cluster` | 5 | CR deleted even if resource delete fails; partial applies leak; an empty response wipes the namespace |
| `gateway-import-parse` | 5 | the suggested kubectl output is a List document the parser skips; computed valid flag never shown |
| `gateway-import-create` | 5 | any role including VIEWER; non-gateway types stored unvalidated as DEPLOYED; no audit |
| `adopt-existing-resource-as-deployed` | 5 | full replace overwrites fields owned by others; TLSRoute fails under RBAC |
| `operator-report-policy-status` | 5 | no errorDetails; no state machine (a late DEPLOYED resurrects an archived policy); audit rows miss resourceType |
| `operator-sync-policies-to-crs` | 5 | version-only update check (reconciler.go:401); interval read once |
| `operator-apply-managed-policy` | 5 | Helm RBAC blocks Tetragon/Gateway; only targetNamespaces[0]; '---' substring split; leaks removed documents; no predicates so hot loops |
| `operator-preflight-validate-policy` | 5 | no TLSRoute case; no group check for GRPC/TCP; no schema; no tests |
| `drift-detection` | 5 | report-only and never surfaced; cannot be disabled; status writes requeue about once a second |
| `kubectl-authored-managedpolicy` | 5 | requires hub registration; GC deletes it in the config namespace; cross-namespace escalation |
| `inspect-managedpolicy-cr` | 5 | FAILED CRs are garbage-collected with their lastError; Pending/Deleting/conditions never set |
| `managedpolicy-status-phase-and-conditions` | 5 | conditions never written; no Paused indicator |
| `view-policy-deployment-status` | 5 | reflects the DB, not the cluster; no polling; no failure reason; no drift |
| `policy-deployment-history` | 5 | policy.deploy records nothing, so only undeploy rows appear; errorDetails never filled |
| `active-deployment-progress` | 5 | never activates for policy.deploy or undeploy; can spin forever |
| `managedpolicy-delete-cleanup` | 5 | no finalizer or ownerReferences, so kubectl delete orphans resources (SyncOwnerReference never called) |
| `deployed-resource-label-discovery` | 5 | no caller; omits TracingPolicyNamespaced, NetworkPolicy and TLSRoute |
| `get-template-sync-status` | 6 | SYNCED means the DB row was rewritten, not applied; first match per cluster |
| `create-template` | 6 | only Gateway types validated; non-transactional; any role |
| `update-template` | 6 | no UI; non-gateway content unvalidated; any role |
| `template-sync-to-clusters` | 6 | no validation; deployed policies never get new content; deployAfterSync sticks in PENDING; VIEWER can push |
| `create-template-from-policy` | 6 | no UI; no audit; non-transactional |
| `enterprise-tier-access-gating` | 6 | nothing can set ENTERPRISE; upgrade link 404s |
| `org-subscription-tier` | 6 | no path sets ENTERPRISE or the Stripe fields |
| `deploy-pack-to-cluster` | 6 | marked DEPLOYED synchronously; non-transactional; items land in the operator namespace; no redeploy; any role |
| `list-installations-and-deployments` | 6 | status is bookkeeping, never the operator outcome |
| `import-org-policy-into-pack` | 6 | lossy type mapping: anything not CCNP becomes CILIUM_NETWORK (marketplace.ts:834) |
| `compliance-control-mapping-display` | 6 | display only; lost on deploy; no report |
| `seeded-builtin-pack-catalog` | 6 | not seeded on install; several items would cause cluster-wide outages (seed.ts:774-789,1100-1111) |
| `create-cluster-record-manually` | 7 | returned token discarded by the UI (orphaned); errors not shown; any role |
| `test-cluster-connection` | 7 | SSRF guard blocks private IPs (on-prem); caCert ignored by fetch |
| `delete-cluster` | 7 | nothing removed in-cluster; token cascade stops operator cleanup; VIEWER can delete |
| `regenerate-cluster-operator-token` | 7 | no UI; revokedAt only, so token.list shows ACTIVE |
| `token-create-agent-or-api` | 7 | API tokens have no consumer; AGENT tokens lack simulation:write; API tokens can bind another org's clusterId |
| `token-inventory` | 7 | no UI; revokedAt-only tokens reported ACTIVE |
| `token-revoke` | 7 | no UI |
| `token-rotate` | 7 | no UI; can resurrect revoked tokens |
| `token-validate` | 7 | reports revokedAt-only tokens valid; ignores clusterId and scope |
| `operator-bootstrap-self-registration` | 7 | Helm bootstrap mode cannot start pods (missing cluster-id key); kustomize RBAC cannot write the Secret; non-idempotent 409 |
| `operator-register-legacy` | 7 | clusterIdSecretRef not stored, so telemetry/validation never start; hard-coded version |
| `operator-heartbeat` | 7 | always 'healthy', so DEGRADED/ERROR unreachable; expiry warning dropped |
| `operator-token-refresh` | 7 | the operator never calls it; wizard tokens expire in 90 days or less |
| `operator-control-loop` | 7 | tickers never restart or stop; one shared config; ping-only probes; chart env vars unused |
| `policyhubconfig-configuration` | 7 | batchSize/targetNamespaces unread; driftCheckInterval cannot disable; conditions never False |
| `agent-install-wizard` | 7 | private ECR chart; /api/install/* routes missing; dead toggles; wrong verify labels |
| `agent-helm-chart` | 7 | bootstrap mode cannot start pods; operator RBAC lacks Tetragon/Gateway; dead values; vercel.app default serverUrl |
| `raw-manifest-install` | 7 | kustomize RBAC cannot write the bootstrap Secret; committed token in eks-demo manifest; :latest images |
| `fleet-dashboard-overview` | 7 | 'Active' counts all clusters; Add Cluster goes to /clusters/new (not found) |
| `superadmin-list-clusters` | 7 | UI never pages past 100 |
| `token-scope-backfill-script` | 7 | hard-coded cluster id; picks an arbitrary token |
| `clerk-authentication` | 8 | no sign-out; OIDC unimplemented; stock image cannot run Clerk without a rebuild |
| `rbac-procedure-tiers` | 8 | template/deployment/cluster/marketplace routers alias to orgProtected, so VIEWER can mutate; CLUSTER_ADMIN unreachable |
| `org-invitation-create` | 8 | cannot be accepted with auth=none; links point to localhost under Helm; case-sensitive duplicate checks |
| `org-invitation-list` | 8 | UI fetches 50 and never pages |
| `invitation-accept` | 8 | trusts the invitation email for new Clerk users, so any account can claim it (including ORG_ADMIN); non-transactional |
| `settings-hub` | 8 | Notifications/Integrations not built; API Tokens links to /clusters |
| `superadmin-dashboard-stats` | 8 | 'active users' means updatedAt; System Health panel hard-coded |
| `superadmin-view-users` | 8 | UI never pages past 50; status column hard-coded |
| `superadmin-update-user` | 8 | no UI; privilege changes not audited |
| `superadmin-view-organizations` | 8 | no paging; no org edit or delete |
| `superadmin-invite-user` | 8 | UI ignores inviteUrl when email is unconfigured; not audited |
| `superadmin-list-all-invitations` | 8 | count cards query limit 1; Load More is dead |
| `org-audit-trail-api` | 8 | no UI; filters miss rows lacking resourceType/clusterId |
| `audit-log-writing` | 8 | many mutations unaudited; most writes happen after commit; inconsistent columns |
| `deployment-audit-trail` | 8 | archivePolicy and importGatewayResource unaudited; duplicate undeploy rows |
| `fleet-audit-trail` | 8 | no clusterId or resourceType, so filters miss them |
| `invitation-email-delivery` | 8 | SMTP unimplemented; unescaped HTML; localhost links |
| `email-delivery-provider` | 8 | docker-compose sets an empty provider that defeats Resend auto-detection (plausible) |
| `web-app-helm-chart` | 9 | secrets regenerate on every upgrade; no NEXTAUTH_URL/APP_URL/CRON_SECRET; anonymous admin by default |
| `db-schema-migration` | 9 | two schema modes on one DB; pre-install hook likely cannot reach the DB on first install (plausible) |
| `health-diagnostics` | 9 | naive config fields; public, leaks provider names and DB errors |
| `provider-status-endpoints` | 9 | documented kubectl commands now need a session; SMTP var name mismatch; temporary _debug block |
| `startup-config-validation` | 9 | passes SMTP and OIDC configs that then fail at request time |
| `collector-health-readiness` | 9 | lastEventAt always 'never'; mid-stream disconnects still report Ready |
| `collector-prometheus-metrics` | 9 | storage_events_total counts the 10% sample; storage_bytes only after rotation |
| `demo-eks-environment-provisioning` | 9 | darwin binary installed on Linux; Ollama requests a full t3.medium; no EBS CSI addon |
| `dashboard-guided-tour` | 9 | two tours defined against nonexistent targets |

## Design questions this inventory forces

Questions only. Each cites the capabilities that raise it. No architecture is proposed.

1. Where does desired policy state and its version history live once Postgres is gone? Today PolicyVersion rows hold history and Policy.content is what ships; the operator re-applies only on a version increase.  
   *Raised by:* `operator-fetch-desired-policies`, `operator-sync-policies-to-crs`, `update-policy-new-version`, `get-policy-detail`, `kubectl-authored-managedpolicy`
2. How is a content change to an already-deployed policy detected and applied? Every content-change path fails today because the operator gates on version alone (reconciler.go:401).  
   *Raised by:* `push-edit-to-deployed-policy`, `deploy-specific-version`, `rollback-policy-deployment`, `template-sync-to-clusters`, `operator-sync-policies-to-crs`
3. Is rollback / deploy-a-specific-version a promised capability, given it has never worked? If so, what holds prior versions and what records which version is live?  
   *Raised by:* `rollback-policy-deployment`, `deploy-specific-version`, `retry-failed-deployment`, `policy-deployment-history`, `get-deployment-by-id`
4. What is the status and deployment-record model? ManagedPolicy phase/conditions only, or also a history? Must a FAILED result and its error survive (today GC deletes the CR and its lastError)?  
   *Raised by:* `inspect-managedpolicy-cr`, `managedpolicy-status-phase-and-conditions`, `operator-report-policy-status`, `view-policy-deployment-status`, `list-all-deployments`, `policy-deployment-history`, `active-deployment-progress`
5. What do delete, archive and undeploy mean without a DB record, and how are resources removed: orphan GC, finalizer, or ownerReferences? What should 'kubectl delete managedpolicy' do?  
   *Raised by:* `managedpolicy-delete-cleanup`, `remove-undesired-policies-from-cluster`, `archive-policy`, `undeploy-policy`, `delete-policy`, `deployed-resource-label-discovery`
6. Namespace targeting: does one policy fan out to several namespaces, does empty mean all, where do namespaced items without metadata.namespace land, and is there a cluster-wide allowlist guardrail?  
   *Raised by:* `policy-targeting`, `policyhubconfig-target-namespaces-unimplemented`, `deploy-pack-to-cluster`, `operator-apply-managed-policy`, `kubectl-authored-managedpolicy`
7. Which component validates policy before it reaches the cluster once the web validator is gone? Operator preflight is structural only and has no TLSRoute case; an admission webhook is advertised but does not exist.  
   *Raised by:* `validate-policy-yaml`, `operator-preflight-validate-policy`, `agent-chart-dead-feature-toggles`, `template-sync-to-clusters`, `gateway-import-create`, `type-gateway-tlsroute`
8. Who may change cluster policy? Today a VIEWER can deploy through several paths. Is Kubernetes RBAC on the CRDs enough, and how is escalation through a namespace set inside policy content prevented?  
   *Raised by:* `rbac-procedure-tiers`, `kubectl-authored-managedpolicy`, `operator-apply-managed-policy`, `gateway-import-create`, `deploy-pack-to-cluster`, `archive-policy-from-recommendation`, `template-sync-to-clusters`
9. What replaces the AuditLog, and which actor identity is recorded when Claude Code acts for a user?  
   *Raised by:* `audit-log-writing`, `audit-log-system-events`, `deployment-audit-trail`, `fleet-audit-trail`, `superadmin-audit-viewer`, `org-audit-trail-api`
10. Telemetry collection topology: every collector pod streams the cluster-wide Relay, inflating all counts (nodes+1)x. Is collection per node or cluster-wide, and which process owns it (collector DaemonSet, operator manager, both)?  
   *Raised by:* `collect-hubble-flows`, `manager-embedded-hubble-aggregation`, `aggregate-and-push-telemetry-summaries`, `flow-verdict-matching-agent`, `aggregate-node-simulation-results`
11. Where does traffic/process history live without Postgres, how far back must it reach, and how does the skill read it? The only in-cluster query API cannot marshal over the wire, has no auth and no Service.  
   *Raised by:* `persist-raw-events-locally`, `local-hourly-stats-rollup`, `local-telemetry-query-grpc-api`, `ingest-telemetry-aggregates`, `topology-graph`, `runtime-process-events-view`
12. Retention: what lookback do simulation, recommendations and coverage reports need (7 days node-local today, unbounded in Postgres), and where is retention enforced?  
   *Raised by:* `local-retention-and-storage-limits`, `validation-data-retention`, `ingest-telemetry-aggregates`, `admin-danger-zone`, `network-flow-simulation-engine`
13. What must be redacted before telemetry is shown to Claude Code, which sends it to the model API? Today local Parquet and gRPC responses are raw; pod labels go out unredacted; the manager sender ignores REDACTION_MODE; the attack probe prints a service-account token and /etc/shadow.  
   *Raised by:* `redact-egress-telemetry`, `persist-raw-events-locally`, `local-telemetry-query-grpc-api`, `manager-embedded-hubble-aggregation`, `flow-verdict-matching-agent`, `active-attack-simulation-enforcement-probe`
14. Where do flow verdicts come from: keep the home-grown matcher (semantics differ from Cilium), or use what Hubble already reports (verdict, drop reason, policy attribution, unread today)? Do verdicts need to run continuously or on demand?  
   *Raised by:* `flow-verdict-matching-agent`, `validation-policy-cache-refresh`, `network-validation-reporting`, `coverage-gap-recommendations`, `unused-policy-recommendations`, `network-coverage-gaps`
15. Is process coverage (binaries with no governing TracingPolicy) a kept outcome, and what defines NO_POLICY for a process? Today it is unreachable because of the normalizer overwrite.  
   *Raised by:* `process-validation-reporting`, `normalize-enrich-events`, `process-coverage-gaps`, `process-validation-summary`, `runtime-process-events-view`
16. Should the redesign promise network-simulation parity, given the engine's divergence from Cilium (L7, CIDR, entities, protocol ANY, reply flows, current day invisible)? Does it run on demand or stay a queued, per-node, aggregated job?  
   *Raised by:* `network-flow-simulation-engine`, `create-network-flow-simulation`, `operator-fetch-pending-simulations`, `aggregate-node-simulation-results`, `operator-simulation-worker-loop`, `grpc-simulate-policy`
17. What input does Tetragon simulation use without Postgres ProcessSummary (top-10 binaries per pod)? Raw node-local PROCESS_EXEC events exist but are unused, and the chart disables Tetragon by default.  
   *Raised by:* `tetragon-process-simulation`, `aggregate-and-push-telemetry-summaries`, `collect-tetragon-process-events`, `persist-raw-events-locally`
18. Are Gateway API routes first-class managed policies (including adoption by full Update of live objects), and is live route validation (Accepted conditions, parent/backend references) a required outcome?  
   *Raised by:* `gateway-validation-status`, `gateway-api-route-validation`, `gateway-import-create`, `gateway-import-parse`, `type-gateway-tlsroute`, `gateway-api-resource-sync`
19. Drift: report-only today and never surfaced. Should it be corrected, surfaced (status, Events), or left to GitOps, and at what cadence (current status writes requeue about once a second)?  
   *Raised by:* `drift-detection`, `operator-apply-managed-policy`, `managedpolicy-status-phase-and-conditions`, `pause-managed-policy`
20. Fleet: Claude Code addresses clusters through kubeconfig contexts. Does the skill need a fleet inventory (labels, operator version, liveness), and where does it live? Do fan-out operations (template sync, org stats) span contexts?  
   *Raised by:* `list-clusters-fleet-view`, `create-cluster-record-manually`, `operator-heartbeat`, `stale-cluster-detection`, `policyhubconfig-configuration`, `network-org-stats`, `process-org-stats`, `template-sync-to-clusters`
21. Operator start-up without a hub: today ManagedPolicies are not reconciled until registration succeeds, and validation, simulation and process reporting are disabled when no SaaS endpoint is set. What must the operator do standalone, and which install path (Helm or kustomize, with differing RBAC) is canonical?  
   *Raised by:* `operator-bootstrap-self-registration`, `operator-register-legacy`, `kubectl-authored-managedpolicy`, `collector-flow-validation-agent`, `operator-simulation-worker-loop`, `agent-helm-chart`, `raw-manifest-install`, `operator-control-loop`
22. Are templates and packs one concept or two? Where does pack content live, and how is a pack upgraded, redeployed or uninstalled on clusters (all impossible today)?  
   *Raised by:* `template-sync-to-clusters`, `get-template-sync-status`, `deploy-pack-to-cluster`, `uninstall-pack`, `publish-unpublish-pack`, `import-org-policy-into-pack`, `compliance-control-mapping-display`
23. What happens to the seeded pack content: ship it, rewrite it, or drop it? Several items would cause cluster-wide or management-plane outages, and the ENTERPRISE packs were behind the commercial tier.  
   *Raised by:* `seeded-builtin-pack-catalog`, `deploy-pack-to-cluster`, `enterprise-tier-access-gating`, `org-subscription-tier`
24. Which deterministic helpers survive alongside Claude Code generation: flow-to-YAML prefill (pod-name heuristic), coverage-gap skeleton, telemetry prompt templates, the broken regex generator? Which LLM guidance becomes reference material?  
   *Raised by:* `ai-generate-policy-llm`, `generate-tetragon-prompt-from-telemetry`, `create-policy-from-topology-flow`, `rule-based-nl-policy-generation`, `generate-coverage-gap-policy`, `llm-status`
25. Does recommendation review state (dismissals, today per browser) need to persist and be shared?  
   *Raised by:* `dismiss-recommendations`, `coverage-gap-recommendations`, `unused-policy-recommendations`, `consolidation-recommendations`
26. Is proving enforcement with live attack probes a supported capability, given the verdicts are unreliable and the script prints secrets?  
   *Raised by:* `active-attack-simulation-enforcement-probe`, `demo-direct-kubectl-apply-policies`, `demo-eks-environment-provisioning`
27. Which configuration knobs survive? Every SystemConfig key is inert, and the CRD fields batchSize and targetNamespaces and the chart values telemetry.enabled and features.* are read by nothing.  
   *Raised by:* `system-config-settings`, `max-concurrent-simulations-setting`, `marketplace-feature-flag`, `crd-flowcollection-batchsize-unimplemented`, `policyhubconfig-target-namespaces-unimplemented`, `agent-chart-dead-feature-toggles`
28. Which continuous loops remain in-cluster, and which become on-demand agent actions? The candidates are the 10-minute stale sweep, the 60s heartbeat, the 1-minute aggregate push, the 30s sync pull, the drift re-check and the hourly retention.  
   *Raised by:* `stale-cluster-cron`, `operator-heartbeat`, `aggregate-and-push-telemetry-summaries`, `operator-sync-policies-to-crs`, `drift-detection`, `local-retention-and-storage-limits`
