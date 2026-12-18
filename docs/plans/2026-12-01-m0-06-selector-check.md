# Nomothetes M0.06 Selector Evaluation and `nomo check` Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Implement `internal/selector` (Cilium selector evaluation, default-deny before and after a change, widening and l7-bypass) and the read-only command `nomo check FILE... --context C [--explain-selector]`, including `runCheck`, which `nomo plan` (M0.07) reuses.

**Architecture:** `internal/selector` is a pure package. It parses CNP, CCNP and Kubernetes NetworkPolicy objects the way the cilium-agent imports them, evaluates their selectors against CiliumEndpoint identity labels, and compares the cluster before and after a change. `internal/cli/cmd_check.go` reads the cluster with the caller's read-only credential (nomothetes-info, discovery, CiliumEndpoints, policies, tiered-policy kinds), renders each policy document with `render.Render`, calls `selector.Analyze`, and prints a `CheckResult` envelope with the evidence label `estimate`.

**Tech Stack:** Go toolchain go1.27.4 (go.mod `go 1.26.0`); k8s.io/apimachinery v0.37.3 (`pkg/api/validate/content` for label syntax); k8s.io/client-go v0.37.3 (discovery through `kubernetes.Interface`; fakes `dynamic/fake`, `kubernetes/fake` with its fake discovery, `testing`); sigs.k8s.io/controller-runtime v0.25.3 (`pkg/client/fake`); github.com/spf13/cobra v1.10.2; sigs.k8s.io/yaml v1.6.0; golangci-lint v2.15.0. No new modules: `go.mod` and `go.sum` do not change. The Cilium semantics follow the source of Cilium 1.18.17, 1.19.11 and 1.20.5; no Cilium package is imported (design principle 7). Kubernetes floor 1.33 (design §16.3 item 1, M0.01-T29): `check` reads only `networking.k8s.io/v1` NetworkPolicies, the nomothetes-info ConfigMap, Cilium's CRDs and the network-policy-api CRDs it finds through discovery, so nothing here depends on the Kubernetes minor and `check` makes no version check (`doctor`, M0.07, owns the floor check).

**Depends on:**
- `2026-12-01-m0-01-foundation.md`, all tasks. In particular: M0.01-T23 (the selector contract: `types.go`, `stub.go`, `stub_test.go`), T13 (finding codes CNP-*, SPEC-*, EVAL-*), T15 (envelope), T16 (manifest reader), T19 (nomothetes-info), T21 (render contract), T25 (`Kube`), T26 (`App`, `Emit`), T27 (command tree, `stub_check.go`, `root_test.go`).
  - T13 as patched for design §16.3 item 4 (2026-12-03): EVAL-001 to EVAL-004 take `findings.ConsentInconclusive`, no other code does, `findings.ApplyConsents` reads each code's consent from the catalogue, and `findings.Cleared` says whether `plan` may write a plan file. A consented inconclusive finding still exits 3. T13's `TestRunCheckCannotEvaluate` and T18 rely on this.
  - T19, as design §16.3 item 6 confirms: `nomoinfo.FromConfigMap` ignores unknown fields and still requires schema `nomothetes.io/info/v1`. T17 tests this through `runCheck`.
  - T13 and T19 as patched for the owner's decision of 2026-12-03 on version skew: a nomothetes-info with another schema is CLI/operator skew outside N and N−1, an environment error (exit 4, design §10) that no consent clears (design §16.3 item 4). EVAL-004 covers only a nomothetes-info that is not found or stale, and unknown Cilium configuration. M0.01 changed only text for this. The code is here: T13's `checkReadInfo` returns every `FromConfigMap` error as an environment error, and T17's `TestRunCheckInfoSkew` row 2 pins it.
  - T21 as amended: the `hash.go` comment says a candidate's name follows its content, which includes `spec.log.value: nmt:c:<uid8>`. So a new owner uid gives a new candidate name, and a preview without a uid is provisional. T13 relies on this: it renders with the live uid.
- `2026-12-01-m0-02-render.md`: `render.Render` implemented and `internal/render/stub.go` deleted. Tasks T1 to T12 use only render's types and can start before M0.02 lands. T13 to T18 need it.

**Design refs:** §1 principles 2, 5, 6 and 7; §3 (Cilium candidate, child names and labels); §5 (nomothetes-info); §6 (`check`, findings catalogue, JSON contract, exit codes); §10 (CLI/operator skew: N and N−1 supported, otherwise exit 4); §11 (unit tests for selectors); §14 (M0 row: "selector evaluator and `check` (1.5)"); §16.3 (owner decisions of 2026-12-03: item 1 the 1.33 floor, item 4 `--accept inconclusive`, which never clears skew outside N and N−1, item 6 version skew, item 8 `ShadowUnsafe`).

---

## Read this first

### What this plan produces

- `internal/selector/`: `labels.go`, `requirement.go`, `scope.go`, `match.go`, `endpoint.go`, `config.go`, `policy.go`, `evaluate.go`, `peers.go`, `analyze.go`, `widening.go`, `l7.go`, `fqdn.go`, each with a test file. They implement every function of the M0.01 contract (`EndpointFromCEP`, `ConfigFromInfo`, `Matches`, `Explain`, `Evaluate`, `Analyze`) with unchanged signatures.
- `internal/cli/cmd_check.go`: `runCheck` (the shared entry point for `check` and `plan`), `gatherCheck`, and the `nomo check` command. Tests: `cmd_check_test.go`, `cmd_check_cmd_test.go`, `cmd_check_explain_test.go`, `cmd_check_consent_test.go`.
- Deleted: `internal/selector/stub.go`, `internal/selector/stub_test.go`, `internal/cli/stub_check.go`.

### Before you start

```bash
git switch main
git switch -c m0-06-selector-check
go test ./internal/selector/ ./internal/cli/
```

If your clone has a remote, run `git pull --ff-only` on `main` first. Expected: two `ok` lines. Then check whether M0.02 has landed:

```bash
test ! -e internal/render/stub.go && go test ./internal/render/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/render`. If `internal/render/stub.go` still exists, you can do T1 to T12 now, but stop before T13.

### Domain primer

You need these ideas. Each task repeats the parts it uses.

- **CiliumEndpoint (CEP).** Cilium creates one `cilium.io/v2` CiliumEndpoint per pod it manages. `status.identity.labels` holds the pod's security-identity labels as sorted strings: `source:key=value`, or `source:key` when the value is empty. Examples: `k8s:app=api`, `k8s:io.kubernetes.pod.namespace=shop`, `reserved:init`. Cilium decides policy from these labels, never from the Pod object. `nomothetes-view` grants no Pod access, so `check` reads only CEPs.
- **Selectors.** A CNP's `endpointSelector` (the subject) and its peer selectors (`fromEndpoints`, `toEndpoints`) are Kubernetes label selectors with one twist: a key may carry a source, as in `k8s:app`. A key without a source matches labels of any source. Kubernetes NetworkPolicy keys get the `k8s` source.
- **Scoping.** Cilium rewrites selectors before it uses them. A CNP's `endpointSelector` always gets `k8s:io.kubernetes.pod.namespace=<policy namespace>`. A CNP peer gets the policy namespace unless it names one. A CCNP peer must carry a namespace label. T3 lists every rule.
- **Default-deny.** With no policy, an endpoint direction (ingress or egress) allows everything. Once a policy entry with DefaultDeny selects it in that direction, only allowed traffic passes. `enableDefaultDeny: {ingress: false}` makes a rule's ingress entries non-default-deny, but only while the agent option `enable-non-default-deny-policies` is true. Deny rules also turn the direction on. Kubernetes NetworkPolicy entries are always default-deny.
- **Primary and candidate.** A ManagedPolicy (MP) renders `spec.resource` as the enforced *primary* child and `spec.candidate` as a separate *candidate* child named `<name>-nmt-c<h6>`, with `enableDefaultDeny: false` and its deny rules removed (design §3). A candidate never flips an endpoint, but it has two side effects that `check` must report (design §1 principle 5):
  - **widening:** on an endpoint direction that is already default-deny, the candidate's allows apply at once (consent `widening`, CNP-011);
  - **l7-bypass:** a candidate allow that is L4-only, DNS `matchPattern: "*"`, or L3-only switches off an enforcing policy's L7 rules (HTTP, DNS names, Kafka) on the same port for the same peers (consent `l7-bypass`, CNP-009).
- **Flip.** An endpoint direction whose default-deny state differs before and after the change. A first policy flips the endpoints it selects from allow-all to default-deny (CNP-001, consent `unshadowed`). Only primaries flip. To see what a candidate will flip when it is promoted, check the policy as a resource: run `check` on the raw CNP file before `wrap --as candidate`, which is the workflow design §7 describes.
- **Consents.** `check` reports; `plan` consents. A finding's `consent` (from the M0.01-T13 catalogue) names the `plan --accept` value that clears it. `check` has no `--accept`, so every finding it returns has `consented: false`. The "cannot evaluate" findings EVAL-001 to EVAL-004 take the consent `inconclusive` (design §16.3 item 4): `plan --accept inconclusive` may write a plan although the result exits 3. `check` still exits 3 for them, and T18 makes its table and help say which findings that consent clears. A nomothetes-info with another schema is not one of them: it is CLI/operator skew outside N and N−1, an environment error (exit 4) that no consent clears (design §10 and §16.3 item 4).

### Verified Cilium behaviour this plan mirrors

Read from Cilium source at v1.20.5 and cross-checked at v1.18.17 and v1.19.11 unless the row says otherwise. Rows marked *verified* come from the M0 research record (M0.01 Appendix A.3).

| Behaviour | Source | Task |
|---|---|---|
| Identity labels are `source:key=value` or `source:key`. A label without a source has source `unspec`. | `pkg/labels/labels.go` `parseLabel`; `pkg/endpoint/endpoint_status.go` | T1, T4 |
| A selector key without a source becomes `any:`, and `any:` matches every source. An explicit `unspec:` selects like `any:`. | `pkg/policy/api/selector.go` `Sanitize`; `pkg/labels/labels.go` `HasKey`, `ParseSelectLabel` | T1 |
| A requirement looks up the first label with a matching key (`LabelArray.LookupLabel`). So `In [x]` plus `DoesNotExist` on one key never matches (*verified*). | `pkg/policy/types/requirements.go` `MatchesRequirement`; `pkg/labels/array.go` | T2 |
| Selector validation: `In`/`NotIn` need values; `Exists`/`DoesNotExist` take none; values are label values. Keys differ by minor. In 1.20 a key is an optional `[A-Za-z0-9]+` source, one `:`, and a Kubernetes label key (`IsValidCiliumLabelKey`). In 1.18 and 1.19 `Sanitize` first rewrites the key to `<source>.<key>` (`GetExtendedKeyFrom`: a leading `$` or an unprefixed `reserved.` means `reserved`, an empty source means `any`, anything from `=` on is dropped) and checks that with `IsQualifiedName`; `pkg/labels/validation.go` does not exist at v1.18.17 or v1.19.11. T2 applies the 1.20 rule on every minor (see Known limits). | 1.20: `pkg/labels/validation.go`. 1.18, 1.19: `pkg/policy/api/selector.go` `Sanitize`; `pkg/labels/labels.go` `GetExtendedKeyFrom`; `pkg/k8s/slim/k8s/apis/meta/v1/validation` | T2 |
| A CNP `endpointSelector` gets `k8s:io.kubernetes.pod.namespace=<ns>`, which overwrites a `matchLabels` entry with exactly that key. Other namespace requirements stay and are ANDed. A CCNP `endpointSelector` is used as written, so `{}` selects every endpoint, cilium-health included. | `pkg/k8s/apis/cilium.io/utils/utils.go` `ParseToCiliumRule` | T3 |
| Peer scoping: a selector with a `reserved:` key is used as written. Otherwise a CNP peer gets the policy namespace unless it has a namespace key or selects namespace labels; a CCNP peer gets `Exists` on the namespace label unless the subject selects `reserved:init`. A peer without a cluster key gets the local cluster when `policy-default-local-cluster` is true. | same file, `getEndpointSelector`, `addClusterFilterByDefault` | T3 |
| A NetworkPolicy `podSelector` key without a source gets `k8s:`, and the policy namespace is always added. | `pkg/k8s/network_policy.go` `parsePodSelector` | T3 |
| NetworkPolicy directions: an ingress entry exists when it has ingress rules, or `policyTypes` has Ingress or lacks Egress; an egress entry exists when it has egress rules or `policyTypes` has Egress. Every entry is DefaultDeny. | `pkg/k8s/network_policy.go` `ParseNetworkPolicy` | T6 |
| `Rule.Sanitize`: at least one non-empty rule list; exactly one of `endpointSelector` and `nodeSelector`; with `enable-non-default-deny-policies` false, `enableDefaultDeny` is forced to true, otherwise an unset value means true. A CNP may not have `nodeSelector`. Any failure makes the agent refuse the whole object. | `pkg/policy/api/rule_validation.go`; `pkg/k8s/apis/cilium.io/v2/cnp_types.go` `Parse` | T6 |
| `- {}` turns a direction on and allows nothing. `toPorts` without L3 peers allows every peer. An empty peer list selects nothing (*verified*). | `pkg/policy/utils/parserules.go`; `pkg/policy/rule.go` | T6 |
| Default-deny per direction is the OR over every selecting entry. `nodeSelector` rules select only the host, which has no CEP. An endpoint with any label whose key is `init` (any source, because the agent calls `lbls.Has("init")`) is always default-deny. | `pkg/policy/repository.go` `computePolicyEnforcementAndRules`; `pkg/policy/rule.go` `matchesSubject` | T7 |
| Entities: `all` is every peer; `cluster` covers every local endpoint plus the host, remote nodes and the API server; `health` and `init` are reserved identities that have CEPs. | `pkg/policy/api/entity.go` | T8 |
| Since 1.18.0 the agent adds an L7 allow-all on endpoint directions that are not default-deny, so L7 rules filter only on default-deny ones (*verified*). | `pkg/policy/l4.go` at v1.18.0 and later | T11 |
| An L4-only rule for the same selector appends an L7 wildcard; across selectors, overlapping identities are unfiltered in 1.20 (*verified*). Whether an L3-only allow also bypasses L7 is not verified; this plan counts it. | `pkg/policy/rule.go`; `pkg/envoy/model.go` | T11 |
| `toFQDNs` learns addresses only through the DNS proxy, which needs an L7 DNS rule on the endpoint (*verified*). | `pkg/policy/api/fqdn.go`, `rule_validation.go` | T12 |
| Cilium 1.20 removed Kafka, `l7proto` and `l7` rules; 1.18 and 1.19 still parse them (*verified*). | `pkg/policy/api/l4.go` at the three tags | T13 |
| Helm always writes `enable-policy`, `enable-non-default-deny-policies`, `cluster-name` and `policy-default-local-cluster`; it writes `enable-k8s-networkpolicy` when the value has the key (default true), and `enable-k8s-cluster-network-policy` and `disable-endpoint-crd` only when true. | `install/kubernetes/cilium/templates/cilium-configmap.yaml` at v1.18.17 and v1.20.5 | T5 |

### Design deviations

Each is also marked "DESIGN DEVIATION:" in the task that implements it.

1. **Default-deny depends on cilium-config, not only on policies** (design §6: "counting every CNP, CCNP and NetworkPolicy"). `enable-policy` always or never gives EVAL-003; an unknown `enable-policy` or `enable-non-default-deny-policies` gives EVAL-004; `enable-non-default-deny-policies: false` forces every rule to default-deny; `enable-k8s-networkpolicy: false` drops NetworkPolicies; init endpoints are always default-deny. (T5, T7)
2. **l7-bypass is computed per endpoint, direction, port and peer overlap** (design §1 principle 5 and §6: "l7-bypass endpoint-port pairs" when the candidate has an L4-only or DNS-`*` rule). It also counts candidate L3-only allows, it applies only on endpoint directions that are default-deny after the change, and each entry carries the direction and protocol (the M0.01 `L7Bypass` type). (T11)
3. **More tiered kinds, and unreadable counts as present** (design §6: "If any ClusterNetworkPolicy or AdminNetworkPolicy exists"). `check` also refuses on BaselineAdminNetworkPolicy, and on any of the three kinds that is served but cannot be listed (EVAL-001). (T13)
4. **`check` accepts raw `cilium.io/v2` CNP and CCNP documents** (an addition; design §6 does not say what FILE may hold). Each renders as the `resource` of an MP or CMP with the same name, so `check` can run before `wrap`, as design §7's Write workflow needs. (T13)

### Contracts added

No M0.01 signature changes. These are new and other work packages may rely on them:

- `selector.ErrNoIdentity` (`internal/selector/endpoint.go`): returned, wrapped, by `EndpointFromCEP` for a CEP without `status.identity`. Match it with `errors.Is`.
- `runCheck` behaviour (its doc comment in `internal/cli/cmd_check.go` is the reference):
  - Findings name the policy document: `Observed.File`, `Line`, `Kind` (ManagedPolicy, ClusterManagedPolicy, or the raw Cilium kind), `Namespace` and `Name` of the MP, CMP or raw object, never the child name. `Detail` holds the counts.
  - Besides `selector.Analyze`'s codes it emits SPEC-001 (document does not parse), SPEC-003 (renderer refuses), CNP-013 and CNP-014 (removed or deprecated L7 types), EVAL-001, EVAL-002 and EVAL-004.
  - When any finding is inconclusive, it evaluates no endpoint: `Flips`, `Widening` and `L7Bypass` are empty.
  - It applies no consent: every finding has `Consented: false`. Every inconclusive finding it returns is EVAL-001 to EVAL-004, which `findings.ConsentInconclusive` clears (design §16.3 item 4). So `findings.Cleared(findings.ApplyConsents(fs, []findings.Consent{findings.ConsentInconclusive}), failOn)` is true for every cannot-evaluate result, and `findings.ExitCode` of that result is still 3 (T13's `TestRunCheckCannotEvaluate`).
  - It reads a nomothetes-info whose JSON has fields this `nomo` does not know, as a newer operator writes it (design §10 and §16.3 item 6), and evaluates as if those fields were absent. Another schema is CLI/operator skew outside N and N−1: `runCheck` returns an environment error (exit 4), not a finding, so no consent clears it (design §10 and §16.3 item 4). Any other nomothetes-info that `nomoinfo.FromConfigMap` cannot read (bad JSON, no `info.json` key, a known field of the wrong type) is an environment error too (T13, T17). EVAL-004 means only nomothetes-info not found or stale, or unknown Cilium configuration.
  - An MP or CMP that is not yet in the cluster renders with no uid, so its candidate name in `Widening` and `L7Bypass` is provisional.
  - An MP or raw CNP without `metadata.namespace`, a document without `metadata.name`, or a CMP with `metadata.namespace` is an `exitcode.Usagef` error (exit 2). CiliumEndpoints that are not served or forbidden are EVAL-002; a tiered kind that is served but forbidden is EVAL-001. Other read errors are environment errors (exit 4).
- `CheckResult` envelope items (`kind: "CheckResult"`, `evidence: "estimate"`, `dataPath: "apiserver"`): `{"type": "flip"|"widening"|"l7-bypass"|"selector", "direction", "before", "after", "port", "protocol", "identity", "matched", "rule", "observed": {"namespace", "endpoint", "candidate", "policy", "requirements": [{"requirement", "met"}]}}`. Every endpoint, policy and candidate name and every requirement string sits under `observed`.
- `CheckResult` findings are the M0.01 `findings.Finding` JSON. EVAL-001 to EVAL-004 read `"consent":"inconclusive","consented":false`, and `complete` is false whenever one is present. The table adds `Cannot evaluate, plan --accept inconclusive clears: <codes>` after the item counts, and `Cannot evaluate, no consent clears: <codes>` for any other inconclusive code (T18). The exit code is `findings.ExitCode` of the unconsented findings: 3 for a cannot-evaluate result.

### Notes for other work packages

- **M0.01 (foundation):** landed, nothing left to do. T19's `FromConfigMap` ignores unknown fields and still requires schema `nomothetes.io/info/v1` (design §16.3 item 6). Without this, `check` and `plan` would fail with exit 4 against any operator one release ahead, and T17 would fail. M0.01's EVAL-004 explain text (T13) and `FromConfigMap` comment (T19) say that another schema is an environment error (exit 4), not EVAL-004; T13 here implements that, so M0.01 needs no code change for it. T21's `hash.go` comment no longer says a candidate name is independent of the owner uid: the candidate's `spec.log.value` is `nmt:c:<uid8>` and is part of the hashed content, so a new uid gives a new name. T13 renders with the live uid for that reason. T13's catalogue gives EVAL-001 to EVAL-004 `ConsentInconclusive` (design §16.3 item 4); this plan needs no code change for that, and its T13 test and T18 pin what `check` and `plan` rely on.
- **M0.02 (render):** the T13 tests rely on the render contract: embedded finalizers are `InvalidSpec`; the candidate is named `CandidateName(base, RenderedHash)`; children keep the embedded `endpointSelector` unchanged. If `Render` refuses Kafka on Cilium 1.20, `check` reports SPEC-003 instead of CNP-013, and the T13 test accepts either.
- **M0.04 (chart and publisher):** `nomothetes-view` must grant `list` on `ciliumendpoints`, `ciliumnetworkpolicies`, `ciliumclusterwidenetworkpolicies` (cilium.io), `networkpolicies` (networking.k8s.io), `get` on ManagedPolicy and ClusterManagedPolicy, and `list` on `adminnetworkpolicies`, `baselineadminnetworkpolicies` and `clusternetworkpolicies` (policy.networking.k8s.io, every version). Without `list` on CiliumEndpoints `check` returns EVAL-002; without the last three it returns EVAL-001 on clusters that serve them. Discovery needs no grant: the built-in `system:discovery` role covers every authenticated user. The publisher must copy `enable-policy` and `enable-non-default-deny-policies` into nomothetes-info; if either is empty, `check` returns EVAL-004. The `FromConfigMap` change is in M0.01-T19, so T17 does not wait for M0.04-T9.
- **M0.07 (plan):** `plan` calls `runCheck`. Lint and `runCheck` can both report SPEC-001, SPEC-003, CNP-008, CNP-013 and CNP-014; drop duplicates by code, file, line and observed object. `runCheck` can return a usage error (exit 2). `runCheck` applies no consent: `plan` applies `--accept` (and `apply` the plan's consents) with `findings.ApplyConsents`, and writes a plan file when `findings.Cleared` holds (design §16.3 item 4). Every inconclusive finding `runCheck` returns takes `ConsentInconclusive`, so `--accept inconclusive` covers a cluster `check` cannot evaluate; VER-001 and WAVE-002 come from M0.05 and M0.07 and no consent clears them. `check`'s own exit code stays 3 (T18). A nomothetes-info with another schema (CLI/operator skew outside N and N−1) makes `runCheck` return an environment error, not a finding, so `plan` exits 4 and writes no plan whatever `--accept` says (design §10 and §16.3 item 4).
- **M0.08 (plugin):** document the `CheckResult` items in `cli-json.md`. Their `observed` strings come from workloads (endpoint names) or policy authors (names, label keys and values). Document also that a finding's `consent` names the `plan --accept` value that clears it, that EVAL-001 to EVAL-004 read `consent: inconclusive` while `check` still exits 3, and the table line `Cannot evaluate, plan --accept inconclusive clears: <codes>` (T18). The skill should not suggest `--accept inconclusive` without telling the human that nothing was evaluated.
- **M0.09 (kind e2e):** add a test that an L3-only candidate allow does or does not bypass an enforcing HTTP rule on Cilium 1.18 and 1.20, so T11's conservative choice can be confirmed or narrowed. The Cilium 1.18 run is the floor profile (Kubernetes 1.33, Cilium 1.18.17, design §16.3 item 1). M0.09 also owns the floor run on the k3s floor host (single-node k3s v1.33.13+k3s2, Cilium 1.18.17, arm64; by default a local Lima VM, which replaced the DGX Spark on 2026-12-11; it never gates CI). That run also measures the L3-only bypass on Cilium 1.18 on arm64. `nomo check` only reads, so it is safe to include in that run.

### Known limits

- Peers in other clusters (ClusterMesh) are not modelled; only local CEPs are peers.
- A live policy that the agent would refuse is skipped, as a restarted agent skips it. A running agent may still enforce an older valid version of it.
- Selector keys are judged by Cilium 1.20's rule on every minor (T2's `validKey`). Cilium 1.18 and 1.19 (1.18.17 is the floor profile) check the extended key `<source>.<key>` with `IsQualifiedName` instead, and the two rules disagree both ways. Those minors accept, and `check` treats as refused: a source that is not alphanumeric but still forms a valid name (`k-8s:app`, `ab_c:app`), `$host`, a key containing `=` (`app=x`) and an empty source (`:app`). Those minors refuse, and `check` accepts: a key without `/` whose source, `.` and name exceed 63 characters (a key of 60 to 63 characters with no source becomes `any.<key>`; `k8s:` plus 60 to 63 characters becomes `k8s.<name>`), a key with `/` whose source, `.` and prefix exceed 253 characters, and a key with `/` whose source is not lowercase (`K8s:app.kubernetes.io/name`, `Reserved:x/y`): the source becomes part of the `/` prefix, which `IsQualifiedName` requires to be a lowercase DNS-1123 subdomain. They also read an unprefixed `reserved.x` key as `reserved:x`, where `check` reads `any:reserved.x` as 1.20 does. On those minors, for a live policy the first group hides default-deny the agent enforces and the second counts a policy the agent refused; for a policy under check, the first group gives a false SPEC-002 and the second misses one. An exact check needs the Cilium minor where selectors are parsed (for minors below 20: build the key as `GetExtendedKeyFrom` does and check it with `content.IsLabelKey`); `Config` does not carry the minor (only `ConfigFromInfo` receives it, T5), so this is left for a later decision.
- Named ports cannot be resolved without Pod specs. For l7-bypass a named port overlaps every port; for the DNS check it counts only when its name contains `dns`.
- `toServices` peers count as every peer. CIDR, FQDN, node, group and `reserved:` peers share one "external" flag and always overlap each other.
- Host-firewall rules (`nodeSelector`) select no CEP. Lint reports them as CNP-006.
- `parsePolicy` repeats only the `Sanitize` checks that change selection or default-deny (rule lists, selectors, `nodeSelector`, protocols). It does not repeat the others (port ranges, CIDR syntax, L7 rule shapes, `toFQDNs` combinations). A child that fails only those gets no SPEC-002 from `check`; lint's schema check (M0.05), plan's Strict dry-run (M0.07) and the operator's probe catch it.
- CiliumEndpoints without an identity (pods still starting) are skipped, so their flips are not listed.
- An MP or CMP that is not yet in the cluster has no uid. `check` renders its candidate with `spec.log.value: nmt:c:` and no uid. The candidate name in `widening` and `l7-bypass` items is then provisional: the operator's name hashes content that includes `nmt:c:<uid8>` (M0.01-T21, `ContentHash`). Only the name is provisional. The evaluation never uses it.
- Gateway and Tetragon checks (design §6) belong to M3 and M4.

### Conventions

- Run every command from the repository root.
- Never run `gofmt -w` on a directory (M0.01 rule 8). Each commit step runs `gofmt -l` on the package as a check. If it prints a file, run `gofmt -w` on that one file.
- Each commit step runs `make lint`. It must end with `0 issues.`
- Every commit message ends with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Every task in this plan was replayed on a copy of the M0.01 tree with M0.02's real renderer: each test failed as the plan says, then passed, `go vet` was clean, `gofmt -l` printed nothing and golangci-lint v2.15.0 reported `0 issues.` T17 was replayed on the tree after T15, with M0.01-T19's amended `FromConfigMap` (`json.Unmarshal`, schema still required); every `TestRunCheck*` test passed. Against the old strict decoder, T17's test fails with the message T17 quotes.
- On 2026-12-03 the whole plan, T18 included, was replayed again on the M0.01 tree patched for design §16.3 (bound consents, `ConsentInconclusive`, `Cleared`, the 1.33 floor) plus M0.02's renderer. `go build ./...`, `go vet` (with and without `-tags envtest`), `gofmt -l`, `make lint` (`0 issues.`) and `go test ./...` passed. T18's Step 2 failure, T17's strict-decoder failure and the mutations named in T18 were rerun, and their quoted output is from that run.
- Later on 2026-12-03, after the owner decided that another nomothetes-info schema is exit 4, T13's `checkReadInfo` and `TestRunCheckEnvironmentErrors` and T17's `TestRunCheckInfoSkew` were changed together and replayed on that tree with M0.01's text-only patch of the same day. `go build ./...`, `go vet` (with and without `-tags envtest`), `gofmt -l`, `make lint` (`0 issues.`) and `go test ./...` passed. T17's strict-decoder failure was rerun and its quoted output is from that run, as are the two failures T17 names for an old `checkReadInfo` and for a `FromConfigMap` without its schema check.

## Tasks

Run the tasks in document order: T1 to T15, then T17, then T18, then T16. T17 and T18 were added after the plan was numbered, so they sit before the final verification.

### M0.06-T1: Identity labels and selector keys

A Cilium label has three parts: source, key and value. CiliumEndpoint identity labels are written `source:key=value` or `source:key`. Selector keys are written `key` or `source:key`. This task parses the first, normalises the second to `source:key`, and looks a key up the way Cilium's `LabelArray.LookupLabel` does: a key with source `any` matches labels of every source; any other source must be equal. Everything in this task is unexported.

**Files:**
- Create: `internal/selector/labels.go`
- Test: `internal/selector/labels_test.go`

**Step 1: Write the failing test.**

`internal/selector/labels_test.go`:

```go
package selector

import "testing"

func TestParseLabel(t *testing.T) {
	cases := []struct {
		in   string
		want label
	}{
		{"k8s:app=api", label{"k8s", "app", "api"}},
		{"reserved:init", label{"reserved", "init", ""}},
		{"k8s:io.cilium.k8s.namespace.labels.kubernetes.io/metadata.name=shop", label{"k8s", "io.cilium.k8s.namespace.labels.kubernetes.io/metadata.name", "shop"}},
		{"app=api", label{"unspec", "app", "api"}},
		{"k8s:empty=", label{"k8s", "empty", ""}},
	}
	for _, c := range cases {
		if got := parseLabel(c.in); got != c.want {
			t.Errorf("parseLabel(%q) = %+v, want %+v", c.in, got, c.want)
		}
	}
}

func TestNormaliseKeyAndKeyLabel(t *testing.T) {
	cases := []struct {
		key, defaultSource, normalised string
		lookupAs                       label
	}{
		{"app", "any", "any:app", label{"any", "app", ""}},
		{"app", "k8s", "k8s:app", label{"k8s", "app", ""}},
		{"k8s:app", "any", "k8s:app", label{"k8s", "app", ""}},
		{"reserved:host", "any", "reserved:host", label{"reserved", "host", ""}},
		{"unspec:app", "k8s", "unspec:app", label{"any", "app", ""}},
		{"app.kubernetes.io/name", "any", "any:app.kubernetes.io/name", label{"any", "app.kubernetes.io/name", ""}},
	}
	for _, c := range cases {
		n := normaliseKey(c.key, c.defaultSource)
		if n != c.normalised {
			t.Errorf("normaliseKey(%q, %q) = %q, want %q", c.key, c.defaultSource, n, c.normalised)
		}
		if got := keyLabel(n); got != c.lookupAs {
			t.Errorf("keyLabel(%q) = %+v, want %+v", n, got, c.lookupAs)
		}
	}
}

func TestLookup(t *testing.T) {
	ls := parseLabels([]string{"k8s:app=api", "k8s:io.kubernetes.pod.namespace=shop", "reserved:init"})
	cases := []struct {
		key       label
		wantValue string
		wantFound bool
	}{
		{label{source: "any", key: "app"}, "api", true},
		{label{source: "k8s", key: "app"}, "api", true},
		{label{source: "reserved", key: "app"}, "", false},
		{label{source: "any", key: "init"}, "", true},
		{label{source: "k8s", key: "init"}, "", false},
		{label{source: "any", key: "missing"}, "", false},
	}
	for _, c := range cases {
		v, ok := lookup(ls, c.key)
		if v != c.wantValue || ok != c.wantFound {
			t.Errorf("lookup(%+v) = %q, %v; want %q, %v", c.key, v, ok, c.wantValue, c.wantFound)
		}
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/selector/
```

Expected: a build failure, `undefined: label`.

**Step 3: Write the implementation.**

`internal/selector/labels.go`:

```go
package selector

import "strings"

// Cilium label sources that selector evaluation needs (Cilium pkg/labels).
const (
	sourceAny      = "any"
	sourceK8s      = "k8s"
	sourceReserved = "reserved"
	sourceUnspec   = "unspec"
)

// label is one Cilium label.
type label struct {
	source string
	key    string
	value  string
}

// splitSource splits s at its first ':'. Without a ':' the source is "".
func splitSource(s string) (source, rest string) {
	if i := strings.IndexByte(s, ':'); i >= 0 {
		return s[:i], s[i+1:]
	}
	return "", s
}

// parseLabel parses one CiliumEndpoint identity label, "source:key=value" or
// "source:key". A label without a source gets "unspec", as in Cilium's
// labels.ParseLabel.
func parseLabel(s string) label {
	src, rest := splitSource(s)
	if src == "" {
		src = sourceUnspec
	}
	key, value, _ := strings.Cut(rest, "=")
	return label{source: src, key: key, value: value}
}

// parseLabels parses identity labels, keeping their order.
func parseLabels(ss []string) []label {
	out := make([]label, len(ss))
	for i, s := range ss {
		out[i] = parseLabel(s)
	}
	return out
}

// normaliseKey returns a selector key as "source:key". A key without a source
// gets defaultSource: "any" for Cilium policies (EndpointSelector.Sanitize)
// and "k8s" for Kubernetes NetworkPolicy.
func normaliseKey(key, defaultSource string) string {
	if src, rest := splitSource(key); src != "" {
		return src + ":" + rest
	}
	return defaultSource + ":" + key
}

// keyLabel returns the label a normalised selector key looks up. An explicit
// "unspec" source selects like "any", as in Cilium's labels.ParseSelectLabel.
func keyLabel(normalised string) label {
	src, key := splitSource(normalised)
	if src == sourceUnspec {
		src = sourceAny
	}
	return label{source: src, key: key}
}

// lookup returns the value of the first label in ls whose key matches k. A
// key with source "any" matches every source; otherwise the sources must be
// equal. This is Cilium's LabelArray.LookupLabel without CIDR matching, which
// CiliumEndpoint labels never need.
func lookup(ls []label, k label) (string, bool) {
	for _, l := range ls {
		if l.key == k.key && (k.source == sourceAny || l.source == k.source) {
			return l.value, true
		}
	}
	return "", false
}
```

**Step 4: Run it and watch it pass.**

```bash
go test ./internal/selector/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/selector`.

**Step 5: Commit.**

```bash
gofmt -l internal/selector
make lint
git add internal/selector/labels.go internal/selector/labels_test.go
git commit -F - <<'EOF'
feat(selector): parse identity labels and selector keys

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

Expected: `gofmt -l` prints nothing, and `make lint` ends with `0 issues.`

### M0.06-T2: Selector requirements

A selector is a list of requirements that must all hold. `parseSelector` reads `matchLabels` and `matchExpressions` from unstructured data (`map[string]any`, the form `unstructured.Unstructured` holds), normalises every key, and applies Cilium's validation (`labels.ValidateLabelSelector`):

- `In` and `NotIn` need values; `Exists` and `DoesNotExist` take none; any other operator is an error;
- a key is an optional alphanumeric source, at most one `:`, then a Kubernetes label key;
- every value is a Kubernetes label value.

A selector that fails validation makes the cilium-agent refuse the whole policy, so later tasks treat the error as "the agent would refuse this". A `matchLabels` entry becomes an `In` requirement with one value. `requirement.String` prints the Cilium form that `--explain-selector` shows, for example `k8s:app In [api]`.

Test design: the table in `TestRequirementMatches` checks every operator against labels of different sources, including the `any` versus `k8s` versus `reserved` cases. `TestInPlusDoesNotExistNeverMatches` pins the property the probe of design §3 relies on: no label set meets `In [x]` and `DoesNotExist` on the same key.

**Files:**
- Create: `internal/selector/requirement.go`
- Test: `internal/selector/requirement_test.go`

**Step 1: Write the failing test.**

`internal/selector/requirement_test.go`:

```go
package selector

import (
	"slices"
	"strings"
	"testing"
)

func reqStrings(es endpointSelector) []string {
	var out []string
	for _, r := range es.requirements() {
		out = append(out, r.String())
	}
	return out
}

func TestParseSelectorNormalisesAndSorts(t *testing.T) {
	raw := map[string]any{
		"matchLabels": map[string]any{"app": "api", "k8s:tier": "web"},
		"matchExpressions": []any{
			map[string]any{"key": "env", "operator": "In", "values": []any{"prod", "dev", "prod"}},
			map[string]any{"key": "reserved:init", "operator": "DoesNotExist"},
		},
	}
	es, err := parseSelector(raw, sourceAny)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"any:app In [api]", "any:env In [dev,prod]", "k8s:tier In [web]", "reserved:init DoesNotExist"}
	if got := reqStrings(es); !slices.Equal(got, want) {
		t.Fatalf("requirements = %q, want %q", got, want)
	}
	np, err := parseSelector(map[string]any{"matchLabels": map[string]any{"app": "api"}}, sourceK8s)
	if err != nil || !slices.Equal(reqStrings(np), []string{"k8s:app In [api]"}) {
		t.Fatalf("NetworkPolicy source: %q, %v", reqStrings(np), err)
	}
}

func TestParseSelectorEmptySelectsEverything(t *testing.T) {
	for _, raw := range []map[string]any{nil, {}, {"matchLabels": nil}} {
		es, err := parseSelector(raw, sourceAny)
		if err != nil || len(es.requirements()) != 0 {
			t.Fatalf("parseSelector(%v) = %q, %v", raw, reqStrings(es), err)
		}
	}
}

func TestParseSelectorRejects(t *testing.T) {
	cases := map[string]map[string]any{
		"unknown field":    {"matchLabel": map[string]any{}},
		"non-string value": {"matchLabels": map[string]any{"app": int64(1)}},
		"bad key":          {"matchLabels": map[string]any{"app name": "x"}},
		"two sources":      {"matchLabels": map[string]any{"k8s:any:app": "x"}},
		"bad source":       {"matchLabels": map[string]any{"k-8s:app": "x"}},
		"bad value":        {"matchLabels": map[string]any{"app": "has space"}},
		"in without values": {"matchExpressions": []any{
			map[string]any{"key": "app", "operator": "In"}}},
		"exists with values": {"matchExpressions": []any{
			map[string]any{"key": "app", "operator": "Exists", "values": []any{"x"}}}},
		"unknown operator": {"matchExpressions": []any{
			map[string]any{"key": "app", "operator": "Gt", "values": []any{"1"}}}},
		"expression not a map": {"matchExpressions": []any{"app"}},
	}
	for name, raw := range cases {
		if _, err := parseSelector(raw, sourceAny); err == nil {
			t.Errorf("%s: parseSelector should fail", name)
		}
	}
}

func TestRequirementMatches(t *testing.T) {
	ls := parseLabels([]string{"k8s:app=api", "k8s:env=prod", "reserved:init"})
	cases := []struct {
		r    requirement
		want bool
	}{
		{requirement{key: "any:app", op: opIn, values: []string{"api"}}, true},
		{requirement{key: "k8s:app", op: opIn, values: []string{"api", "web"}}, true},
		{requirement{key: "reserved:app", op: opIn, values: []string{"api"}}, false},
		{requirement{key: "any:app", op: opNotIn, values: []string{"web"}}, true},
		{requirement{key: "any:app", op: opNotIn, values: []string{"api"}}, false},
		{requirement{key: "any:missing", op: opNotIn, values: []string{"x"}}, true},
		{requirement{key: "reserved:init", op: opExists}, true},
		{requirement{key: "k8s:init", op: opExists}, false},
		{requirement{key: "any:missing", op: opDoesNotExist}, true},
		{requirement{key: "any:env", op: opDoesNotExist}, false},
	}
	for _, c := range cases {
		if got := c.r.matches(ls); got != c.want {
			t.Errorf("%s matches = %v, want %v", c.r, got, c.want)
		}
	}
}

func TestInPlusDoesNotExistNeverMatches(t *testing.T) {
	// The probe's unsatisfiable selector (design §3): no label set meets both.
	reqs := []requirement{
		{key: "any:nmt-probe", op: opIn, values: []string{"x"}},
		{key: "any:nmt-probe", op: opDoesNotExist},
	}
	for _, labels := range [][]string{nil, {"k8s:nmt-probe=x"}, {"k8s:nmt-probe=y"}, {"reserved:nmt-probe"}} {
		if matchAll(reqs, parseLabels(labels)) {
			t.Fatalf("matched %v", labels)
		}
	}
}

func TestRequirementString(t *testing.T) {
	r := requirement{key: "k8s:io.kubernetes.pod.namespace", op: opExists}
	if r.String() != "k8s:io.kubernetes.pod.namespace Exists" {
		t.Fatal(r.String())
	}
	if !strings.HasSuffix(requirement{key: "any:a", op: opNotIn, values: []string{"x", "y"}}.String(), "NotIn [x,y]") {
		t.Fatal("NotIn form is wrong")
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/selector/
```

Expected: a build failure, `undefined: endpointSelector` and `undefined: parseSelector`.

**Step 3: Write the implementation.**

`internal/selector/requirement.go`:

```go
package selector

import (
	"cmp"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/api/validate/content"
)

// Operators of a Kubernetes label selector requirement.
const (
	opIn           = "In"
	opNotIn        = "NotIn"
	opExists       = "Exists"
	opDoesNotExist = "DoesNotExist"
)

// requirement is one selector requirement with a normalised key. A
// matchLabels entry becomes In with one value.
type requirement struct {
	key    string // "source:key"
	op     string
	values []string // sorted and unique
}

// String returns the Cilium form, for example "k8s:app In [api]".
func (r requirement) String() string {
	if r.op == opExists || r.op == opDoesNotExist {
		return r.key + " " + r.op
	}
	return r.key + " " + r.op + " [" + strings.Join(r.values, ",") + "]"
}

// matches reports whether ls meets r, as Cilium's types.MatchesRequirement does.
func (r requirement) matches(ls []label) bool {
	v, ok := lookup(ls, keyLabel(r.key))
	switch r.op {
	case opIn:
		return ok && slices.Contains(r.values, v)
	case opNotIn:
		return !ok || !slices.Contains(r.values, v)
	case opExists:
		return ok
	case opDoesNotExist:
		return !ok
	}
	return false
}

// matchAll reports whether ls meets every requirement. No requirements match everything.
func matchAll(reqs []requirement, ls []label) bool {
	for _, r := range reqs {
		if !r.matches(ls) {
			return false
		}
	}
	return true
}

// endpointSelector is a label selector whose keys all carry a source, as
// Cilium's api.EndpointSelector holds it after Sanitize.
type endpointSelector struct {
	matchLabels map[string]string // normalised key -> value
	exprs       []requirement
}

// requirements returns every requirement, sorted by key, then operator, then
// values, so String output is stable.
func (s endpointSelector) requirements() []requirement {
	out := make([]requirement, 0, len(s.matchLabels)+len(s.exprs))
	for _, k := range slices.Sorted(maps.Keys(s.matchLabels)) {
		out = append(out, requirement{key: k, op: opIn, values: []string{s.matchLabels[k]}})
	}
	out = append(out, s.exprs...)
	slices.SortStableFunc(out, func(a, b requirement) int {
		return cmp.Or(cmp.Compare(a.key, b.key), cmp.Compare(a.op, b.op), slices.Compare(a.values, b.values))
	})
	return out
}

var labelSourceRE = regexp.MustCompile(`^[A-Za-z0-9]+$`)

// validKey applies Cilium's IsValidCiliumLabelKey: an optional alphanumeric
// source, one ':' at most, then a Kubernetes label key.
func validKey(key string) error {
	parts := strings.Split(key, ":")
	labelKey := parts[0]
	switch len(parts) {
	case 1:
	case 2:
		if !labelSourceRE.MatchString(parts[0]) {
			return fmt.Errorf("label key %q: the source must be alphanumeric", key)
		}
		labelKey = parts[1]
	default:
		return fmt.Errorf("label key %q: only one ':' source separator is allowed", key)
	}
	if errs := content.IsLabelKey(labelKey); len(errs) > 0 {
		return fmt.Errorf("label key %q: %s", key, strings.Join(errs, "; "))
	}
	return nil
}

func validValue(key, value string) error {
	if errs := content.IsLabelValue(value); len(errs) > 0 {
		return fmt.Errorf("label value %q for key %q: %s", value, key, strings.Join(errs, "; "))
	}
	return nil
}

// parseSelector reads a Kubernetes LabelSelector from unstructured data and
// applies Cilium's validation (labels.ValidateLabelSelector). Keys without a
// source get defaultSource. A nil or empty selector selects everything.
func parseSelector(raw map[string]any, defaultSource string) (endpointSelector, error) {
	es := endpointSelector{matchLabels: map[string]string{}}
	for field := range raw {
		if field != "matchLabels" && field != "matchExpressions" {
			return es, fmt.Errorf("unknown selector field %q", field)
		}
	}
	if ml, ok := raw["matchLabels"]; ok && ml != nil {
		m, ok := ml.(map[string]any)
		if !ok {
			return es, fmt.Errorf("matchLabels must be a map")
		}
		for _, k := range slices.Sorted(maps.Keys(m)) {
			v, ok := m[k].(string)
			if !ok {
				return es, fmt.Errorf("matchLabels value for %q must be a string", k)
			}
			if err := validKey(k); err != nil {
				return es, err
			}
			if err := validValue(k, v); err != nil {
				return es, err
			}
			es.matchLabels[normaliseKey(k, defaultSource)] = v
		}
	}
	if me, ok := raw["matchExpressions"]; ok && me != nil {
		list, ok := me.([]any)
		if !ok {
			return es, fmt.Errorf("matchExpressions must be a list")
		}
		for i, item := range list {
			r, err := parseExpression(item, defaultSource)
			if err != nil {
				return es, fmt.Errorf("matchExpressions[%d]: %w", i, err)
			}
			es.exprs = append(es.exprs, r)
		}
	}
	return es, nil
}

func parseExpression(item any, defaultSource string) (requirement, error) {
	m, ok := item.(map[string]any)
	if !ok {
		return requirement{}, fmt.Errorf("must be a map")
	}
	key, _ := m["key"].(string)
	op, _ := m["operator"].(string)
	if err := validKey(key); err != nil {
		return requirement{}, err
	}
	var values []string
	if raw, ok := m["values"]; ok && raw != nil {
		list, ok := raw.([]any)
		if !ok {
			return requirement{}, fmt.Errorf("values must be a list")
		}
		for _, v := range list {
			s, ok := v.(string)
			if !ok {
				return requirement{}, fmt.Errorf("values must be strings")
			}
			if err := validValue(key, s); err != nil {
				return requirement{}, err
			}
			values = append(values, s)
		}
	}
	switch op {
	case opIn, opNotIn:
		if len(values) == 0 {
			return requirement{}, fmt.Errorf("operator %s needs values", op)
		}
	case opExists, opDoesNotExist:
		if len(values) > 0 {
			return requirement{}, fmt.Errorf("operator %s takes no values", op)
		}
	default:
		return requirement{}, fmt.Errorf("unknown operator %q", op)
	}
	slices.Sort(values)
	return requirement{key: normaliseKey(key, defaultSource), op: op, values: slices.Compact(values)}, nil
}
```

**Step 4: Run it and watch it pass.**

```bash
go test ./internal/selector/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/selector`.

**Step 5: Commit.**

```bash
gofmt -l internal/selector
make lint
git add internal/selector/requirement.go internal/selector/requirement_test.go
git commit -F - <<'EOF'
feat(selector): parse and match label selector requirements

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

Expected: `gofmt -l` prints nothing, and `make lint` ends with `0 issues.`

### M0.06-T3: Cilium scoping, `Matches` and `Explain`

Cilium rewrites every selector before it evaluates it. This task copies those rules from Cilium's `pkg/k8s/apis/cilium.io/utils/utils.go` (`ParseToCiliumRule`, `getEndpointSelector`) and `pkg/k8s/network_policy.go` (`parsePodSelector`):

- **CNP subject** (`endpointSelector`): add `k8s:io.kubernetes.pod.namespace=<policy namespace>`. It overwrites a `matchLabels` entry with exactly that key, so a CNP can never select another namespace. A namespace requirement written another way (for example the unprefixed key, which becomes `any:`) stays and is ANDed.
- **CCNP subject:** used as written. `endpointSelector: {}` selects every endpoint, including the cilium-health endpoints.
- **Peers** (`fromEndpoints`, `toEndpoints`): a selector with any `reserved:` key is used as written. Without a namespace key, a CNP peer gets the policy namespace, unless it selects on namespace labels (`io.cilium.k8s.namespace.labels.*`); a CCNP peer gets `Exists` on the namespace label, unless the rule's subject selects `reserved:init`. Without a cluster key, a peer gets `k8s:io.cilium.k8s.policy.cluster=<cluster-name>` when `policy-default-local-cluster` is true.
- **NetworkPolicy `podSelector`:** keys without a source get `k8s`, and the policy namespace is always added.

`Matches` and `Explain` are contract functions from M0.01-T23. They replace their stubs, so `stub.go` shrinks.

**Files:**
- Create: `internal/selector/scope.go`, `internal/selector/match.go`
- Modify: `internal/selector/stub.go`
- Test: `internal/selector/match_test.go`

**Step 1: Write the failing test.** `TestMatches` is the main table: one row per scoping rule. `TestPeerSelectorScoping` checks the exact requirement list Cilium would build.

`internal/selector/match_test.go`:

```go
package selector

import (
	"slices"
	"testing"
)

func ep(ns, name string, labels ...string) Endpoint {
	return Endpoint{Namespace: ns, Name: name, Identity: 1000, Labels: labels}
}

func sel(matchLabels map[string]any, exprs ...map[string]any) map[string]any {
	m := map[string]any{}
	if matchLabels != nil {
		m["matchLabels"] = matchLabels
	}
	if len(exprs) > 0 {
		list := make([]any, len(exprs))
		for i, e := range exprs {
			list[i] = e
		}
		m["matchExpressions"] = list
	}
	return m
}

func TestMatches(t *testing.T) {
	api := ep("shop", "api-1", "k8s:app=api", "k8s:io.kubernetes.pod.namespace=shop", "k8s:io.cilium.k8s.policy.cluster=default")
	other := ep("blog", "api-1", "k8s:app=api", "k8s:io.kubernetes.pod.namespace=blog")
	health := ep("kube-system", "cilium-health-node1", "reserved:health")

	cases := []struct {
		name     string
		selector map[string]any
		ns       string
		ep       Endpoint
		want     bool
	}{
		{"CNP matches in its namespace", sel(map[string]any{"app": "api"}), "shop", api, true},
		{"CNP never matches another namespace", sel(map[string]any{"app": "api"}), "shop", other, false},
		{"CNP empty selector matches its namespace", sel(nil), "shop", api, true},
		{"CNP empty selector skips health", sel(nil), "kube-system", health, false},
		{"CCNP empty selector matches everything", sel(nil), "", health, true},
		{"CCNP matches every namespace", sel(map[string]any{"app": "api"}), "", other, true},
		{"k8s source matches k8s label", sel(map[string]any{"k8s:app": "api"}), "shop", api, true},
		{"reserved source does not match k8s label", sel(map[string]any{"reserved:app": "api"}), "shop", api, false},
		{"CNP replaces an exact k8s namespace match", sel(map[string]any{"k8s:io.kubernetes.pod.namespace": "blog"}), "shop", api, true},
		{"CNP keeps an any: namespace match and ANDs it", sel(map[string]any{"io.kubernetes.pod.namespace": "blog"}), "shop", api, false},
		{"NotIn", sel(nil, map[string]any{"key": "app", "operator": "NotIn", "values": []any{"web"}}), "shop", api, true},
		{"DoesNotExist", sel(nil, map[string]any{"key": "app", "operator": "DoesNotExist"}), "shop", api, false},
		{"In plus DoesNotExist never matches", sel(nil,
			map[string]any{"key": "app", "operator": "In", "values": []any{"api"}},
			map[string]any{"key": "app", "operator": "DoesNotExist"}), "", api, false},
	}
	for _, c := range cases {
		got, err := Matches(c.selector, c.ns, Config{}, c.ep)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got != c.want {
			t.Errorf("%s: Matches = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestMatchesRejectsInvalidSelector(t *testing.T) {
	bad := sel(nil, map[string]any{"key": "app", "operator": "In"})
	if _, err := Matches(bad, "shop", Config{}, ep("shop", "a")); err == nil {
		t.Fatal("an In requirement without values must be an error")
	}
}

func TestExplain(t *testing.T) {
	e := ep("shop", "web-1", "k8s:app=web", "k8s:io.kubernetes.pod.namespace=shop")
	ex, err := Explain(sel(map[string]any{"app": "api"}), "shop", Config{}, e)
	if err != nil {
		t.Fatal(err)
	}
	want := []RequirementResult{
		{Requirement: "any:app In [api]", Met: false},
		{Requirement: "k8s:io.kubernetes.pod.namespace In [shop]", Met: true},
	}
	if ex.Matched || !slices.Equal(ex.Requirements, want) {
		t.Fatalf("Explain = %+v, want Matched=false and %+v", ex, want)
	}
	ex, err = Explain(sel(nil), "", Config{}, e)
	if err != nil || !ex.Matched || len(ex.Requirements) != 0 || ex.Requirements == nil {
		t.Fatalf("CCNP {} = %+v, %v; want matched with an empty, non-nil list", ex, err)
	}
}

func TestPeerSelectorScoping(t *testing.T) {
	local := Config{ClusterName: "c1", PolicyDefaultLocalCluster: true}
	cases := []struct {
		name        string
		raw         map[string]any
		ns          string
		cfg         Config
		matchesInit bool
		want        []string
	}{
		{"CNP peer gets the policy namespace", sel(map[string]any{"app": "web"}), "shop", Config{}, false,
			[]string{"any:app In [web]", "k8s:io.kubernetes.pod.namespace In [shop]"}},
		{"CNP peer with an explicit namespace keeps it", sel(map[string]any{"io.kubernetes.pod.namespace": "kube-system"}), "shop", Config{}, false,
			[]string{"any:io.kubernetes.pod.namespace In [kube-system]"}},
		{"CNP peer on namespace labels gets no namespace", sel(map[string]any{"io.cilium.k8s.namespace.labels.team": "a"}), "shop", Config{}, false,
			[]string{"any:io.cilium.k8s.namespace.labels.team In [a]"}},
		{"CCNP peer must have a namespace", sel(map[string]any{"app": "web"}), "", Config{}, false,
			[]string{"any:app In [web]", "k8s:io.kubernetes.pod.namespace Exists"}},
		{"CCNP peer of an init subject gets no namespace", sel(map[string]any{"app": "web"}), "", Config{}, true,
			[]string{"any:app In [web]"}},
		{"reserved peer is used as written", sel(map[string]any{"reserved:host": ""}), "shop", local, false,
			[]string{"reserved:host In []"}},
		{"local cluster is added", sel(map[string]any{"app": "web"}), "shop", local, false,
			[]string{"any:app In [web]", "k8s:io.cilium.k8s.policy.cluster In [c1]", "k8s:io.kubernetes.pod.namespace In [shop]"}},
	}
	for _, c := range cases {
		es, err := peerSelector(c.raw, c.ns, c.cfg, c.matchesInit)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got := reqStrings(es); !slices.Equal(got, c.want) {
			t.Errorf("%s:\n got  %q\n want %q", c.name, got, c.want)
		}
	}
}

func TestNetworkPolicySubject(t *testing.T) {
	es, err := networkPolicySubject(sel(map[string]any{"app": "api", "io.kubernetes.pod.namespace": "other"}), "shop")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"k8s:app In [api]", "k8s:io.kubernetes.pod.namespace In [shop]"}
	if got := reqStrings(es); !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/selector/
```

Expected: a build failure, `undefined: peerSelector` and `undefined: networkPolicySubject`. (`Matches` and `Explain` still exist as stubs.)

**Step 3: Write the implementation.**

`internal/selector/scope.go`:

```go
package selector

import (
	"slices"
	"strings"
)

// Normalised label keys and prefixes that Cilium's selector scoping uses
// (pkg/k8s/apis/cilium.io/utils/utils.go).
const (
	keyPodNamespace    = "k8s:io.kubernetes.pod.namespace"
	keyPodNamespaceAny = "any:io.kubernetes.pod.namespace"
	prefixNSLabels     = "k8s:io.cilium.k8s.namespace.labels."
	prefixNSLabelsAny  = "any:io.cilium.k8s.namespace.labels."
	keyCluster         = "k8s:io.cilium.k8s.policy.cluster"
	keyClusterAny      = "any:io.cilium.k8s.policy.cluster"
	prefixReserved     = "reserved:"
	keyInit            = "reserved:init"
)

// subjectSelector returns a CNP or CCNP endpointSelector as Cilium enforces it
// (ParseToCiliumRule). A CNP selector always gets
// k8s:io.kubernetes.pod.namespace=<policyNamespace>; that replaces a
// matchLabels entry with the same key, and any other namespace requirement
// stays and is ANDed. A CCNP selector (policyNamespace "") is used as written.
func subjectSelector(raw map[string]any, policyNamespace string) (endpointSelector, error) {
	es, err := parseSelector(raw, sourceAny)
	if err != nil {
		return es, err
	}
	if policyNamespace != "" {
		es.addMatch(keyPodNamespace, policyNamespace)
	}
	return es, nil
}

// peerSelector returns a fromEndpoints or toEndpoints selector as Cilium
// enforces it (getEndpointSelector):
//   - a selector with any reserved: key is used as written;
//   - without a namespace key, a CNP peer gets the policy's namespace, unless
//     it selects on namespace labels; a CCNP peer must have a namespace label,
//     unless the rule's subject selects reserved:init endpoints;
//   - without a cluster key, the peer gets the policy cluster (Config.policyCluster).
func peerSelector(raw map[string]any, policyNamespace string, cfg Config, subjectMatchesInit bool) (endpointSelector, error) {
	es, err := parseSelector(raw, sourceAny)
	if err != nil {
		return es, err
	}
	if es.hasKeyPrefix(prefixReserved) {
		return es, nil
	}
	if !es.hasKey(keyPodNamespace) && !es.hasKey(keyPodNamespaceAny) {
		switch {
		case policyNamespace == "":
			if !subjectMatchesInit {
				es.addExists(keyPodNamespace)
			}
		case !es.hasKeyPrefix(prefixNSLabels) && !es.hasKeyPrefix(prefixNSLabelsAny):
			es.addMatch(keyPodNamespace, policyNamespace)
		}
	}
	if c := cfg.policyCluster(); c != "" && !es.hasKey(keyCluster) && !es.hasKey(keyClusterAny) {
		es.addMatch(keyCluster, c)
	}
	return es, nil
}

// networkPolicySubject returns a Kubernetes NetworkPolicy podSelector as
// Cilium enforces it (parsePodSelector): keys without a source get "k8s", and
// the policy's namespace is always added.
func networkPolicySubject(raw map[string]any, namespace string) (endpointSelector, error) {
	es, err := parseSelector(raw, sourceK8s)
	if err != nil {
		return es, err
	}
	es.addMatch(keyPodNamespace, namespace)
	return es, nil
}

// policyCluster is the cluster Cilium adds to peer selectors: the cluster name
// when policy-default-local-cluster is true, otherwise "" (any cluster).
func (c Config) policyCluster() string {
	if !c.PolicyDefaultLocalCluster {
		return ""
	}
	return c.ClusterName
}

// hasKey reports whether s has a requirement on key (Cilium's EndpointSelector.HasKey).
func (s endpointSelector) hasKey(key string) bool {
	if _, ok := s.matchLabels[key]; ok {
		return true
	}
	return slices.ContainsFunc(s.exprs, func(r requirement) bool { return r.key == key })
}

// hasKeyPrefix reports whether any requirement key of s starts with prefix.
func (s endpointSelector) hasKeyPrefix(prefix string) bool {
	for k := range s.matchLabels {
		if strings.HasPrefix(k, prefix) {
			return true
		}
	}
	return slices.ContainsFunc(s.exprs, func(r requirement) bool { return strings.HasPrefix(r.key, prefix) })
}

// addMatch sets matchLabels[key] = value, replacing an entry with the same key.
func (s *endpointSelector) addMatch(key, value string) {
	if s.matchLabels == nil {
		s.matchLabels = map[string]string{}
	}
	s.matchLabels[key] = value
}

// addExists adds an Exists requirement on key.
func (s *endpointSelector) addExists(key string) {
	s.exprs = append(s.exprs, requirement{key: key, op: opExists})
}
```

`internal/selector/match.go`:

```go
package selector

// Matches reports whether a CNP or CCNP subject endpointSelector selects ep.
// policyNamespace is "" for a CCNP. Cilium's scoping is applied: a CNP adds
// k8s:io.kubernetes.pod.namespace=<policyNamespace>. An invalid selector is
// an error.
func Matches(endpointSelector map[string]any, policyNamespace string, cfg Config, ep Endpoint) (bool, error) {
	e, err := Explain(endpointSelector, policyNamespace, cfg, ep)
	return e.Matched, err
}

// Explain is Matches with a per-requirement breakdown, in requirement order
// (sorted by key). Subject selectors do not depend on cfg; it is kept so
// callers pass the same arguments to Matches and Explain.
func Explain(endpointSelector map[string]any, policyNamespace string, cfg Config, ep Endpoint) (Explanation, error) {
	es, err := subjectSelector(endpointSelector, policyNamespace)
	if err != nil {
		return Explanation{}, err
	}
	labels := parseLabels(ep.Labels)
	ex := Explanation{Matched: true, Requirements: []RequirementResult{}}
	for _, r := range es.requirements() {
		met := r.matches(labels)
		ex.Requirements = append(ex.Requirements, RequirementResult{Requirement: r.String(), Met: met})
		ex.Matched = ex.Matched && met
	}
	return ex, nil
}
```

Replace `internal/selector/stub.go` with this content, which drops the `Matches` and `Explain` stubs:

`internal/selector/stub.go`:

```go
package selector

import (
	"errors"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/nomoinfo"
)

// ErrNotImplemented is returned by the stubs until M0.06 lands.
var ErrNotImplemented = errors.New("selector: not implemented (work package M0.06)")

// EndpointFromCEP reads a cilium.io/v2 CiliumEndpoint object.
func EndpointFromCEP(cep *unstructured.Unstructured) (Endpoint, error) {
	return Endpoint{}, ErrNotImplemented
}

// ConfigFromInfo builds Config from nomothetes-info, applying Cilium's
// per-minor defaults for absent keys (policy-default-local-cluster defaults to
// false on 1.18 and true from 1.19). It returns EVAL-003 or EVAL-004 findings
// when evaluation is impossible.
func ConfigFromInfo(c nomoinfo.CiliumConfig, ciliumMinor int) (Config, []findings.Finding) {
	return Config{}, []findings.Finding{findings.New(findings.EVAL004, findings.Observed{Detail: ErrNotImplemented.Error()})}
}

// Evaluate computes default-deny per endpoint and direction for a policy set.
func Evaluate(p Policies, cfg Config, eps []Endpoint) ([]EndpointState, error) {
	return nil, ErrNotImplemented
}

// Analyze computes before and after states, flips, widening, L7 bypass and findings.
func Analyze(in AnalyzeInput) (*Analysis, error) {
	return nil, ErrNotImplemented
}
```

**Step 4: Run it and watch it pass.**

```bash
go test ./internal/selector/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/selector`.

**Step 5: Commit.**

```bash
gofmt -l internal/selector
make lint
git add internal/selector/scope.go internal/selector/match.go internal/selector/match_test.go internal/selector/stub.go
git commit -F - <<'EOF'
feat(selector): scope selectors like Cilium; add Matches and Explain

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

Expected: `gofmt -l` prints nothing, and `make lint` ends with `0 issues.`

### M0.06-T4: Read CiliumEndpoints

`EndpointFromCEP` turns one `cilium.io/v2` CiliumEndpoint into an `Endpoint`. A CEP without `status.identity` belongs to a pod that is still starting: its labels, and so its policies, are not known yet. `EndpointFromCEP` then returns an error wrapping the new `ErrNoIdentity`, and `runCheck` (T13) skips that endpoint. `ErrNoIdentity` is a new exported identifier (see "Contracts added").

**Files:**
- Create: `internal/selector/endpoint.go`
- Modify: `internal/selector/stub.go`
- Test: `internal/selector/endpoint_test.go`

**Step 1: Write the failing test.**

`internal/selector/endpoint_test.go`:

```go
package selector

import (
	"errors"
	"slices"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func cep(ns, name string, id int64, labels ...string) *unstructured.Unstructured {
	ls := make([]any, len(labels))
	for i, l := range labels {
		ls[i] = l
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v2",
		"kind":       "CiliumEndpoint",
		"metadata":   map[string]any{"namespace": ns, "name": name},
		"status":     map[string]any{"identity": map[string]any{"id": id, "labels": ls}},
	}}
}

func TestEndpointFromCEP(t *testing.T) {
	got, err := EndpointFromCEP(cep("shop", "api-1", 4242, "k8s:io.kubernetes.pod.namespace=shop", "k8s:app=api"))
	if err != nil {
		t.Fatal(err)
	}
	if got.Namespace != "shop" || got.Name != "api-1" || got.Identity != 4242 {
		t.Fatalf("EndpointFromCEP = %+v", got)
	}
	if !slices.Equal(got.Labels, []string{"k8s:app=api", "k8s:io.kubernetes.pod.namespace=shop"}) {
		t.Fatalf("labels must be sorted: %q", got.Labels)
	}
}

func TestEndpointFromCEPWithoutIdentity(t *testing.T) {
	c := cep("shop", "new-1", 1)
	unstructured.RemoveNestedField(c.Object, "status")
	if _, err := EndpointFromCEP(c); !errors.Is(err, ErrNoIdentity) {
		t.Fatalf("err = %v, want ErrNoIdentity", err)
	}
}

func TestEndpointFromCEPRejects(t *testing.T) {
	wrongKind := cep("shop", "a", 1)
	wrongKind.SetKind("Pod")
	badID := cep("shop", "a", 1)
	_ = unstructured.SetNestedField(badID.Object, "12", "status", "identity", "id")
	for name, c := range map[string]*unstructured.Unstructured{"wrong kind": wrongKind, "string id": badID} {
		if _, err := EndpointFromCEP(c); err == nil || errors.Is(err, ErrNoIdentity) {
			t.Errorf("%s: err = %v, want a decode error", name, err)
		}
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/selector/
```

Expected: a build failure, `undefined: ErrNoIdentity`.

**Step 3: Write the implementation.**

`internal/selector/endpoint.go`:

```go
package selector

import (
	"errors"
	"fmt"
	"slices"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// ErrNoIdentity is returned by EndpointFromCEP for an endpoint that has no
// security identity yet. Its labels, and so its policies, are not known.
var ErrNoIdentity = errors.New("CiliumEndpoint has no identity yet")

// EndpointFromCEP reads a cilium.io/v2 CiliumEndpoint object.
func EndpointFromCEP(cep *unstructured.Unstructured) (Endpoint, error) {
	if cep.GetAPIVersion() != "cilium.io/v2" || cep.GetKind() != "CiliumEndpoint" {
		return Endpoint{}, fmt.Errorf("%s %s is not a cilium.io/v2 CiliumEndpoint", cep.GetAPIVersion(), cep.GetKind())
	}
	id, found, err := unstructured.NestedInt64(cep.Object, "status", "identity", "id")
	if err != nil {
		return Endpoint{}, fmt.Errorf("CiliumEndpoint %s/%s: status.identity.id: %w", cep.GetNamespace(), cep.GetName(), err)
	}
	if !found {
		return Endpoint{}, fmt.Errorf("CiliumEndpoint %s/%s: %w", cep.GetNamespace(), cep.GetName(), ErrNoIdentity)
	}
	labels, _, err := unstructured.NestedStringSlice(cep.Object, "status", "identity", "labels")
	if err != nil {
		return Endpoint{}, fmt.Errorf("CiliumEndpoint %s/%s: status.identity.labels: %w", cep.GetNamespace(), cep.GetName(), err)
	}
	slices.Sort(labels)
	return Endpoint{Namespace: cep.GetNamespace(), Name: cep.GetName(), Identity: id, Labels: labels}, nil
}
```

Replace `internal/selector/stub.go` with:

`internal/selector/stub.go`:

```go
package selector

import (
	"errors"

	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/nomoinfo"
)

// ErrNotImplemented is returned by the stubs until M0.06 lands.
var ErrNotImplemented = errors.New("selector: not implemented (work package M0.06)")

// ConfigFromInfo builds Config from nomothetes-info, applying Cilium's
// per-minor defaults for absent keys (policy-default-local-cluster defaults to
// false on 1.18 and true from 1.19). It returns EVAL-003 or EVAL-004 findings
// when evaluation is impossible.
func ConfigFromInfo(c nomoinfo.CiliumConfig, ciliumMinor int) (Config, []findings.Finding) {
	return Config{}, []findings.Finding{findings.New(findings.EVAL004, findings.Observed{Detail: ErrNotImplemented.Error()})}
}

// Evaluate computes default-deny per endpoint and direction for a policy set.
func Evaluate(p Policies, cfg Config, eps []Endpoint) ([]EndpointState, error) {
	return nil, ErrNotImplemented
}

// Analyze computes before and after states, flips, widening, L7 bypass and findings.
func Analyze(in AnalyzeInput) (*Analysis, error) {
	return nil, ErrNotImplemented
}
```

**Step 4: Run it and watch it pass.**

```bash
go test ./internal/selector/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/selector`.

**Step 5: Commit.**

```bash
gofmt -l internal/selector
make lint
git add internal/selector/endpoint.go internal/selector/endpoint_test.go internal/selector/stub.go
git commit -F - <<'EOF'
feat(selector): read CiliumEndpoints

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

Expected: `gofmt -l` prints nothing, and `make lint` ends with `0 issues.`

### M0.06-T5: Evaluation config from nomothetes-info

nomothetes-info (M0.01-T19) carries raw cilium-config values; `""` means the key is absent. `ConfigFromInfo` turns them into `Config` and reports when evaluation is impossible.

DESIGN DEVIATION: design §6 says `check` computes default-deny "counting every CNP, CCNP and NetworkPolicy". Default-deny also depends on agent settings (verified in Cilium's `repository.go` and `rule_validation.go`), so `check` reads them and refuses when they are unknown:

| cilium-config key | Absent | Effect |
|---|---|---|
| `enable-policy` | EVAL-004 (Helm always writes it) | `default`: evaluate. `always` or `never`: EVAL-003, because default-deny then ignores policies. Anything else: EVAL-004. |
| `enable-non-default-deny-policies` | EVAL-004 (Helm always writes it) | `false`: every rule is default-deny whatever `enableDefaultDeny` says (T6), and a candidate would enforce (CNP-012, T9), so the operator writes no candidate and deletes an existing one (`ShadowUnsafe`, design §16.3 item 8). |
| `policy-default-local-cluster` | false on 1.18; true on 1.19, 1.20 and an unknown minor | Adds the local cluster to peer selectors (T3). |
| `cluster-name` | `default` | The cluster value above. |
| `enable-k8s-networkpolicy` | true (agent and Helm default) | `false`: NetworkPolicies are ignored (T7). |
| `enable-k8s-cluster-network-policy` | false (Helm writes it only when true) | Kept for completeness; tiered objects give EVAL-001 regardless (T13). |

The red run in Step 2 is a runtime failure, not a build failure, because the `ConfigFromInfo` stub already exists.

**Files:**
- Create: `internal/selector/config.go`
- Modify: `internal/selector/stub.go`
- Test: `internal/selector/config_test.go`

**Step 1: Write the failing test.**

`internal/selector/config_test.go`:

```go
package selector

import (
	"testing"

	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/nomoinfo"
)

func helmConfig() nomoinfo.CiliumConfig {
	return nomoinfo.CiliumConfig{
		EnableNonDefaultDenyPolicies: "true",
		EnablePolicy:                 "default",
		PolicyDefaultLocalCluster:    "true",
		ClusterName:                  "c1",
	}
}

func codes(fs []findings.Finding) []findings.Code {
	var out []findings.Code
	for _, f := range fs {
		out = append(out, f.Code)
	}
	return out
}

func TestConfigFromInfoHelmDefaults(t *testing.T) {
	cfg, fs := ConfigFromInfo(helmConfig(), 20)
	if len(fs) != 0 {
		t.Fatalf("findings = %v", codes(fs))
	}
	want := Config{ClusterName: "c1", PolicyDefaultLocalCluster: true, NonDefaultDenyPolicies: true,
		EnablePolicy: "default", K8sNetworkPolicy: true, K8sClusterNetworkPolicy: false}
	if cfg != want {
		t.Fatalf("cfg = %+v, want %+v", cfg, want)
	}
}

func TestConfigFromInfoAbsentKeys(t *testing.T) {
	c := helmConfig()
	c.ClusterName, c.PolicyDefaultLocalCluster = "", ""
	for minor, wantLocal := range map[int]bool{18: false, 19: true, 20: true, 0: true} {
		cfg, fs := ConfigFromInfo(c, minor)
		if len(fs) != 0 || cfg.ClusterName != "default" || cfg.PolicyDefaultLocalCluster != wantLocal {
			t.Errorf("minor %d: cfg = %+v, findings %v", minor, cfg, codes(fs))
		}
	}
	c.EnableK8sNetworkPolicy, c.EnableK8sClusterNetworkPolicy = "false", "true"
	cfg, _ := ConfigFromInfo(c, 20)
	if cfg.K8sNetworkPolicy || !cfg.K8sClusterNetworkPolicy {
		t.Fatalf("explicit values must win: %+v", cfg)
	}
}

func TestConfigFromInfoCannotEvaluate(t *testing.T) {
	cases := []struct {
		name string
		edit func(*nomoinfo.CiliumConfig)
		want findings.Code
	}{
		{"enforcement always", func(c *nomoinfo.CiliumConfig) { c.EnablePolicy = "always" }, findings.EVAL003},
		{"enforcement never", func(c *nomoinfo.CiliumConfig) { c.EnablePolicy = "never" }, findings.EVAL003},
		{"enforcement absent", func(c *nomoinfo.CiliumConfig) { c.EnablePolicy = "" }, findings.EVAL004},
		{"enforcement garbage", func(c *nomoinfo.CiliumConfig) { c.EnablePolicy = "sometimes" }, findings.EVAL004},
		{"non-default-deny absent", func(c *nomoinfo.CiliumConfig) { c.EnableNonDefaultDenyPolicies = "" }, findings.EVAL004},
	}
	for _, c := range cases {
		info := helmConfig()
		c.edit(&info)
		_, fs := ConfigFromInfo(info, 20)
		if len(fs) != 1 || fs[0].Code != c.want || fs[0].Severity != findings.Inconclusive {
			t.Errorf("%s: findings = %v, want [%s]", c.name, codes(fs), c.want)
		}
	}
}

func TestConfigFromInfoNonDefaultDenyFalseIsEvaluable(t *testing.T) {
	c := helmConfig()
	c.EnableNonDefaultDenyPolicies = "false"
	cfg, fs := ConfigFromInfo(c, 20)
	if len(fs) != 0 || cfg.NonDefaultDenyPolicies {
		t.Fatalf("cfg = %+v, findings %v; want evaluable with NonDefaultDenyPolicies false", cfg, codes(fs))
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/selector/
```

Expected: `FAIL`, starting with `--- FAIL: TestConfigFromInfoHelmDefaults` and `findings = [EVAL-004]` (the stub's answer).

**Step 3: Write the implementation.**

`internal/selector/config.go`:

```go
package selector

import (
	"fmt"

	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/nomoinfo"
)

// defaultClusterName is cilium-agent's default cluster-name.
const defaultClusterName = "default"

// ConfigFromInfo builds Config from nomothetes-info, applying Cilium's
// defaults for absent keys:
//   - cluster-name: "default";
//   - policy-default-local-cluster: false on 1.18, true from 1.19 (and for an
//     unknown minor, 0);
//   - enable-k8s-networkpolicy: true (the agent and Helm default);
//   - enable-k8s-cluster-network-policy: false (Helm writes it only when true).
//
// Helm always writes enable-policy and enable-non-default-deny-policies, so an
// absent or unparseable value means the configuration is unknown: EVAL-004.
// enable-policy "always" or "never" gives EVAL-003, because default-deny then
// does not follow the policies.
func ConfigFromInfo(c nomoinfo.CiliumConfig, ciliumMinor int) (Config, []findings.Finding) {
	var fs []findings.Finding
	unknown := func(key, raw string) {
		fs = append(fs, findings.New(findings.EVAL004, findings.Observed{Detail: fmt.Sprintf("cilium-config %s is %q", key, raw)}))
	}
	cfg := Config{
		ClusterName:               c.ClusterName,
		PolicyDefaultLocalCluster: ciliumMinor == 0 || ciliumMinor >= 19,
		EnablePolicy:              c.EnablePolicy,
		K8sNetworkPolicy:          true,
	}
	if cfg.ClusterName == "" {
		cfg.ClusterName = defaultClusterName
	}
	switch c.EnablePolicy {
	case "default":
	case "always", "never":
		fs = append(fs, findings.New(findings.EVAL003, findings.Observed{Detail: "cilium-config enable-policy is " + c.EnablePolicy}))
	default:
		unknown("enable-policy", c.EnablePolicy)
	}
	if v, ok := nomoinfo.ParseBool(c.EnableNonDefaultDenyPolicies); ok {
		cfg.NonDefaultDenyPolicies = v
	} else {
		unknown("enable-non-default-deny-policies", c.EnableNonDefaultDenyPolicies)
	}
	if v, ok := nomoinfo.ParseBool(c.PolicyDefaultLocalCluster); ok {
		cfg.PolicyDefaultLocalCluster = v
	}
	if v, ok := nomoinfo.ParseBool(c.EnableK8sNetworkPolicy); ok {
		cfg.K8sNetworkPolicy = v
	}
	if v, ok := nomoinfo.ParseBool(c.EnableK8sClusterNetworkPolicy); ok {
		cfg.K8sClusterNetworkPolicy = v
	}
	return cfg, fs
}
```

Replace `internal/selector/stub.go` with:

`internal/selector/stub.go`:

```go
package selector

import "errors"

// ErrNotImplemented is returned by the stubs until M0.06 lands.
var ErrNotImplemented = errors.New("selector: not implemented (work package M0.06)")

// Evaluate computes default-deny per endpoint and direction for a policy set.
func Evaluate(p Policies, cfg Config, eps []Endpoint) ([]EndpointState, error) {
	return nil, ErrNotImplemented
}

// Analyze computes before and after states, flips, widening, L7 bypass and findings.
func Analyze(in AnalyzeInput) (*Analysis, error) {
	return nil, ErrNotImplemented
}
```

**Step 4: Run it and watch it pass.**

```bash
go test ./internal/selector/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/selector`.

**Step 5: Commit.**

```bash
gofmt -l internal/selector
make lint
git add internal/selector/config.go internal/selector/config_test.go internal/selector/stub.go
git commit -F - <<'EOF'
feat(selector): build the evaluation config from nomothetes-info

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

Expected: `gofmt -l` prints nothing, and `make lint` ends with `0 issues.`

### M0.06-T6: Parse CNP, CCNP and NetworkPolicy rules

This task turns policy objects into a small model the later tasks evaluate. It copies the cilium-agent's import path (`CiliumNetworkPolicy.Parse` and `Rule.Sanitize`), so a policy the agent would refuse is an error here too.

The model:

- A `policy` has `rules`: `spec`, then each `specs` entry.
- A `rule` has a scoped `subject` (T3), a `node` flag for `nodeSelector` rules, and two `dirRules`, ingress and egress.
- A `dirRules` records whether the direction is `present` (it has allow or deny entries), whether those entries are `defaultDeny`, whether it is `denyOnly`, and its `allows`.
- An `allowRule` records its `peers` (scoped selectors, entities, an `external` flag for CIDR, FQDN, node and group peers, an `all` flag), whether it is `l3Only` (no `toPorts` and no `icmps`, so every port), its `ports` (one `portRule` per `toPorts` entry), and whether it uses `toFQDNs`.
- A `portRule` records its ports and its L7 kind: `l7None` (L4 only), `l7DNSAll` (DNS rules that include `matchPattern: "*"`, so every name passes) or `l7Filter` (HTTP, Kafka, `l7proto`, or DNS without `*`).

Rules that matter:

- A rule needs at least one non-empty list among `ingress`, `ingressDeny`, `egress` and `egressDeny`, and exactly one of `endpointSelector` and `nodeSelector`. A CNP may not use `nodeSelector`.
- Default-deny for a present direction: always true when `enable-non-default-deny-policies` is off; otherwise `enableDefaultDeny.<direction>` when set, else true.
- An allow entry that allows nothing is dropped from `allows` but still makes the direction present: `- {}`, empty peer lists, or only the entity `none`. An entry with `toPorts` or `icmps` and no L3 field allows every peer.
- `toServices` counts as every peer, because its backends may or may not be CiliumEndpoints and `check` cannot resolve them.
- A `toPorts` protocol must be a string Cilium knows (TCP, UDP, SCTP, ICMP, ICMPV6, VRRP, IGMP, GRE, IPIP, IPV6, ESP, AH or ANY, in any case); the agent refuses anything else (`api.ParseL4Proto`). This also keeps the protocol that `check` prints outside `observed` a fixed token (design §6, JSON contract).
- A rendered candidate is recognised by the managed-by label plus a name ending `-nmt-c` and six hex characters, so a live candidate of another policy is never treated as enforcing (T11).
- NetworkPolicy: an ingress entry exists when it has ingress rules, or `policyTypes` has Ingress or lacks Egress; an egress entry exists when it has egress rules or `policyTypes` has Egress (Cilium's `ParseNetworkPolicy`; note that Cilium honours ingress rules even when `policyTypes` lists only Egress).

The tests decode YAML into `unstructured.Unstructured` with `sigs.k8s.io/yaml`, which keeps the fixtures readable.

**Files:**
- Create: `internal/selector/policy.go`
- Test: `internal/selector/policy_test.go`

**Step 1: Write the failing test.**

`internal/selector/policy_test.go`:

```go
package selector

import (
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"
)

// obj decodes a YAML object for tests. YAML keeps the tests readable.
func obj(t *testing.T, doc string) *unstructured.Unstructured {
	t.Helper()
	j, err := yaml.YAMLToJSON([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	u := &unstructured.Unstructured{}
	if err := u.UnmarshalJSON(j); err != nil {
		t.Fatal(err)
	}
	return u
}

func mustPolicy(t *testing.T, cfg Config, doc string) *policy {
	t.Helper()
	p, err := parsePolicy(obj(t, doc), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

var nddOn = Config{NonDefaultDenyPolicies: true}

func TestParsePolicyDefaultDeny(t *testing.T) {
	cases := []struct {
		name             string
		cfg              Config
		spec             string
		ingress, egress  bool // defaultDeny
		ingPres, egrPres bool // present
		ingDenyOnly      bool
	}{
		{"ingress rule", nddOn, `{endpointSelector: {}, ingress: [{fromEntities: [world]}]}`, true, false, true, false, false},
		{"empty ingress rule is deny-all", nddOn, `{endpointSelector: {}, ingress: [{}]}`, true, false, true, false, false},
		{"deny-only direction", nddOn, `{endpointSelector: {}, ingressDeny: [{fromEntities: [world]}]}`, true, false, true, false, true},
		{"enableDefaultDeny false is honoured", nddOn, `{endpointSelector: {}, ingress: [{}], egress: [{}], enableDefaultDeny: {ingress: false, egress: false}}`, false, false, true, true, false},
		{"enableDefaultDeny false is forced on when the agent option is off", Config{}, `{endpointSelector: {}, ingress: [{}], enableDefaultDeny: {ingress: false}}`, true, false, true, false, false},
		{"enableDefaultDeny true without rules does nothing", nddOn, `{endpointSelector: {}, egress: [{}], enableDefaultDeny: {ingress: true}}`, false, true, false, true, false},
	}
	for _, c := range cases {
		p := mustPolicy(t, c.cfg, "{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: p, namespace: shop}, spec: "+c.spec+"}")
		r := p.rules[0]
		if r.dirs[0].defaultDeny != c.ingress || r.dirs[1].defaultDeny != c.egress ||
			r.dirs[0].present != c.ingPres || r.dirs[1].present != c.egrPres || r.dirs[0].denyOnly != c.ingDenyOnly {
			t.Errorf("%s: ingress %+v egress %+v", c.name, r.dirs[0], r.dirs[1])
		}
	}
}

func TestParsePolicyRejectsWhatTheAgentRejects(t *testing.T) {
	cases := map[string]string{
		"no spec":            `{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: p, namespace: shop}}`,
		"empty rule lists":   `{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: p, namespace: shop}, spec: {endpointSelector: {}, ingress: []}}`,
		"no selector":        `{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: p, namespace: shop}, spec: {ingress: [{}]}}`,
		"both selectors":     `{apiVersion: cilium.io/v2, kind: CiliumClusterwideNetworkPolicy, metadata: {name: p}, spec: {endpointSelector: {}, nodeSelector: {}, ingress: [{}]}}`,
		"CNP nodeSelector":   `{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: p, namespace: shop}, spec: {nodeSelector: {}, ingress: [{}]}}`,
		"bad selector":       `{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: p, namespace: shop}, spec: {endpointSelector: {matchExpressions: [{key: a, operator: In}]}, ingress: [{}]}}`,
		"bad peer selector":  `{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: p, namespace: shop}, spec: {endpointSelector: {}, ingress: [{fromEndpoints: [{matchLabels: {"a b": c}}]}]}}`,
		"CNP without ns":     `{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: p}, spec: {endpointSelector: {}, ingress: [{}]}}`,
		"not a Cilium kind":  `{apiVersion: v1, kind: ConfigMap, metadata: {name: p}}`,
		"ingress not a list": `{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: p, namespace: shop}, spec: {endpointSelector: {}, ingress: {}}}`,
		"unknown protocol":   `{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: p, namespace: shop}, spec: {endpointSelector: {}, egress: [{toPorts: [{ports: [{port: "80", protocol: HTTP}]}]}]}}`,
		"protocol a number":  `{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: p, namespace: shop}, spec: {endpointSelector: {}, egress: [{toPorts: [{ports: [{port: "80", protocol: 6}]}]}]}}`,
	}
	for name, doc := range cases {
		if _, err := parsePolicy(obj(t, doc), nddOn); err == nil {
			t.Errorf("%s: parsePolicy should fail", name)
		}
	}
}

func TestParsePolicySpecsAndNodeRules(t *testing.T) {
	p := mustPolicy(t, nddOn, `
apiVersion: cilium.io/v2
kind: CiliumClusterwideNetworkPolicy
metadata: {name: p}
specs:
- {endpointSelector: {matchLabels: {app: a}}, ingress: [{}]}
- {nodeSelector: {}, ingress: [{}]}
`)
	if len(p.rules) != 2 || p.rules[0].node || !p.rules[1].node || p.namespace != "" {
		t.Fatalf("rules = %+v", p.rules)
	}
}

func TestParsePolicyCandidate(t *testing.T) {
	doc := `{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: NAME, namespace: shop, labels: LABELS}, spec: {endpointSelector: {}, ingress: [{}]}}`
	managed := `{app.kubernetes.io/managed-by: nomothetes}`
	cases := []struct {
		name, labels string
		want         bool
	}{
		{"api-nmt-c0a1b2c", managed, true},
		{"api-nmt-c0a1b2c", `{}`, false},
		{"api", managed, false},
		{"api-nmt-probe", managed, false},
	}
	for _, c := range cases {
		d := strings.NewReplacer("NAME", c.name, "LABELS", c.labels).Replace(doc)
		if got := mustPolicy(t, nddOn, d).candidate; got != c.want {
			t.Errorf("%s %s: candidate = %v", c.name, c.labels, got)
		}
	}
}

func TestParseAllow(t *testing.T) {
	base := `{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: p, namespace: shop}, spec: {endpointSelector: {}, egress: [RULE]}}`
	cases := []struct {
		name     string
		rule     string
		nAllows  int
		all      bool
		external bool
		l3Only   bool
		fqdn     bool
	}{
		{"empty rule allows nothing", `{}`, 0, false, false, false, false},
		{"empty peer list allows nothing", `{toEndpoints: [], toPorts: [{ports: [{port: "80"}]}]}`, 0, false, false, false, false},
		{"entity none allows nothing", `{toEntities: [none]}`, 0, false, false, false, false},
		{"ports without peers allow every peer", `{toPorts: [{ports: [{port: "80"}]}]}`, 1, true, false, false, false},
		{"L3 only", `{toEndpoints: [{}]}`, 1, false, false, true, false},
		{"FQDN peers are external", `{toFQDNs: [{matchName: example.com}], toPorts: [{ports: [{port: "443"}]}]}`, 1, false, true, false, true},
		{"CIDR peers are external", `{toCIDR: [10.0.0.0/8]}`, 1, false, true, true, false},
		{"services count as every peer", `{toServices: [{k8sService: {serviceName: s, namespace: shop}}]}`, 1, true, false, true, false},
	}
	for _, c := range cases {
		p := mustPolicy(t, nddOn, strings.Replace(base, "RULE", c.rule, 1))
		allows := p.rules[0].dirs[1].allows
		if len(allows) != c.nAllows {
			t.Errorf("%s: %d allows, want %d", c.name, len(allows), c.nAllows)
			continue
		}
		if c.nAllows == 0 {
			continue
		}
		a := allows[0]
		if a.peers.all != c.all || a.peers.external != c.external || a.l3Only != c.l3Only || a.fqdn != c.fqdn {
			t.Errorf("%s: allow = %+v", c.name, a)
		}
	}
}

func TestParsePortRule(t *testing.T) {
	base := `{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: p, namespace: shop}, spec: {endpointSelector: {}, egress: [{toPorts: [PORTS]}]}}`
	cases := []struct {
		name  string
		ports string
		l7    l7Kind
		dns   bool
		first portProto
	}{
		{"L4 only, number port", `{ports: [{port: 80, protocol: tcp}]}`, l7None, false, portProto{port: "80", protocol: "TCP"}},
		{"range", `{ports: [{port: "8000", endPort: 8080}]}`, l7None, false, portProto{port: "8000", endPort: 8080, protocol: "ANY"}},
		{"HTTP filters", `{ports: [{port: "80", protocol: TCP}], rules: {http: [{method: GET}]}}`, l7Filter, false, portProto{port: "80", protocol: "TCP"}},
		{"DNS names filter", `{ports: [{port: "53", protocol: ANY}], rules: {dns: [{matchName: example.com}]}}`, l7Filter, true, portProto{port: "53", protocol: "ANY"}},
		{"DNS star lets every name pass", `{ports: [{port: "53", protocol: UDP}], rules: {dns: [{matchPattern: "*"}, {matchName: a.b}]}}`, l7DNSAll, true, portProto{port: "53", protocol: "UDP"}},
		{"Kafka filters", `{ports: [{port: "9092", protocol: TCP}], rules: {kafka: [{topic: t}]}}`, l7Filter, false, portProto{port: "9092", protocol: "TCP"}},
	}
	for _, c := range cases {
		p := mustPolicy(t, nddOn, strings.Replace(base, "PORTS", c.ports, 1))
		pr := p.rules[0].dirs[1].allows[0].ports[0]
		if pr.l7 != c.l7 || pr.dns != c.dns || len(pr.ports) != 1 || pr.ports[0] != c.first {
			t.Errorf("%s: portRule = %+v", c.name, pr)
		}
	}
}

func TestParseNetworkPolicy(t *testing.T) {
	cases := []struct {
		name            string
		spec            string
		ingress, egress bool
	}{
		{"no policyTypes means ingress", `{podSelector: {}}`, true, false},
		{"egress rules add egress", `{podSelector: {}, egress: [{}]}`, true, true},
		{"policyTypes Egress only", `{podSelector: {}, policyTypes: [Egress]}`, false, true},
		{"policyTypes both", `{podSelector: {}, policyTypes: [Ingress, Egress]}`, true, true},
		{"ingress rules count even with policyTypes Egress", `{podSelector: {}, policyTypes: [Egress], ingress: [{}]}`, true, true},
	}
	for _, c := range cases {
		np, err := parseNetworkPolicy(obj(t, "{apiVersion: networking.k8s.io/v1, kind: NetworkPolicy, metadata: {name: n, namespace: shop}, spec: "+c.spec+"}"))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if np.ingress != c.ingress || np.egress != c.egress {
			t.Errorf("%s: ingress=%v egress=%v", c.name, np.ingress, np.egress)
		}
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/selector/
```

Expected: a build failure, `undefined: policy`, `undefined: parsePolicy` and `undefined: l7Kind`.

**Step 3: Write the implementation.**

`internal/selector/policy.go`:

```go
package selector

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

// Policy kinds Evaluate and Analyze read.
const (
	kindCNP           = "CiliumNetworkPolicy"
	kindCCNP          = "CiliumClusterwideNetworkPolicy"
	kindNetworkPolicy = "NetworkPolicy"
)

// directions orders the two directions in per-rule arrays.
var directions = [2]Direction{Ingress, Egress}

// candidateNameRE matches the name of a rendered candidate child (design §3).
var candidateNameRE = regexp.MustCompile(`-nmt-c[0-9a-f]{6}$`)

// ciliumProtocols are the toPorts protocols Cilium 1.18 to 1.20 accept
// (api.L4Proto, the union of the three minors). The agent refuses any other
// value, and check prints the protocol outside "observed", so it must stay a
// fixed token.
var ciliumProtocols = []string{"TCP", "UDP", "SCTP", "ICMP", "ICMPV6", "VRRP", "IGMP", "GRE", "IPIP", "IPV6", "ESP", "AH", "ANY"}

// portProto is one toPorts[].ports[] entry.
type portProto struct {
	port     string // a number or a port name; "" or "0" means every port
	endPort  int32
	protocol string // TCP, UDP, SCTP, ANY, ...
}

// l7Kind says how a toPorts entry treats L7.
type l7Kind int

const (
	l7None   l7Kind = iota // L4 only
	l7DNSAll               // DNS rules that include matchPattern "*": every name passes
	l7Filter               // other L7 rules: HTTP, Kafka, DNS without "*", l7proto
)

// portRule is one toPorts entry.
type portRule struct {
	ports []portProto // empty means every port
	l7    l7Kind
	dns   bool // has DNS rules, so the DNS proxy runs (CNP-008)
}

// peers is the L3 part of an allow rule.
type peers struct {
	all       bool               // every peer
	selectors []endpointSelector // fromEndpoints or toEndpoints, scoped
	entities  []string
	external  bool // CIDR, CIDR set, FQDN, node or group peers: outside the CiliumEndpoint set
}

// allowRule is one ingress or egress entry that allows something.
type allowRule struct {
	peers  peers
	l3Only bool       // no toPorts and no icmps: every port
	ports  []portRule // the toPorts entries
	fqdn   bool       // toFQDNs is set
}

// dirRules is one direction of a rule.
type dirRules struct {
	present     bool // the direction has allow or deny entries
	defaultDeny bool // its entries turn the direction default-deny
	denyOnly    bool // deny entries and no allow entries
	allows      []*allowRule
}

// rule is one Cilium rule (spec, or one entry of specs).
type rule struct {
	node    bool          // nodeSelector rule: selects the host, never a CiliumEndpoint
	subject []requirement // the scoped endpointSelector
	dirs    [2]dirRules   // indexed like directions
}

// policy is one parsed CNP or CCNP.
type policy struct {
	kind, namespace, name string
	candidate             bool // a rendered Nomothetes candidate child
	rules                 []*rule
}

// netpol is one parsed Kubernetes NetworkPolicy. Cilium gives its entries
// DefaultDeny=true in every direction it has.
type netpol struct {
	subject         []requirement
	ingress, egress bool
}

// parsePolicy parses a CNP or CCNP the way the cilium-agent imports it
// (CiliumNetworkPolicy.Parse, Rule.Sanitize). An error means the agent would
// refuse the whole object.
func parsePolicy(obj *unstructured.Unstructured, cfg Config) (*policy, error) {
	p := &policy{kind: obj.GetKind(), name: obj.GetName()}
	switch p.kind {
	case kindCNP:
		p.namespace = obj.GetNamespace()
		if p.namespace == "" {
			return nil, errors.New("a CiliumNetworkPolicy needs a namespace")
		}
	case kindCCNP:
	default:
		return nil, fmt.Errorf("kind %q is not a Cilium network policy", p.kind)
	}
	p.candidate = obj.GetLabels()[v1alpha1.LabelManagedBy] == v1alpha1.LabelManagedByValue && candidateNameRE.MatchString(p.name)

	var raws []any
	if s, ok := obj.Object["spec"]; ok && s != nil {
		raws = append(raws, s)
	}
	if ss, ok := obj.Object["specs"]; ok && ss != nil {
		list, ok := ss.([]any)
		if !ok {
			return nil, errors.New("specs must be a list")
		}
		raws = append(raws, list...)
	}
	if len(raws) == 0 {
		return nil, errors.New("spec or specs is required")
	}
	for i, raw := range raws {
		m, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("rule %d must be a map", i)
		}
		r, err := parseRule(m, p.namespace, cfg)
		if err != nil {
			return nil, fmt.Errorf("rule %d: %w", i, err)
		}
		if r.node && p.kind == kindCNP {
			return nil, fmt.Errorf("rule %d: a CiliumNetworkPolicy cannot have nodeSelector", i)
		}
		p.rules = append(p.rules, r)
	}
	return p, nil
}

func mapField(m map[string]any, key string) (map[string]any, bool, error) {
	v, ok := m[key]
	if !ok || v == nil {
		return nil, false, nil
	}
	mm, ok := v.(map[string]any)
	if !ok {
		return nil, false, fmt.Errorf("%s must be a map", key)
	}
	return mm, true, nil
}

func listField(m map[string]any, key string) ([]any, bool, error) {
	v, ok := m[key]
	if !ok || v == nil {
		return nil, false, nil
	}
	l, ok := v.([]any)
	if !ok {
		return nil, false, fmt.Errorf("%s must be a list", key)
	}
	return l, true, nil
}

// parseRule parses one rule map. namespace is "" for a CCNP.
func parseRule(m map[string]any, namespace string, cfg Config) (*rule, error) {
	es, hasES, err := mapField(m, "endpointSelector")
	if err != nil {
		return nil, err
	}
	_, hasNS, err := mapField(m, "nodeSelector")
	if err != nil {
		return nil, err
	}
	switch {
	case hasES && hasNS:
		return nil, errors.New("a rule cannot have both endpointSelector and nodeSelector")
	case !hasES && !hasNS:
		return nil, errors.New("a rule needs endpointSelector or nodeSelector")
	}
	r := &rule{node: hasNS}
	matchesInit := false
	if hasES {
		plain, err := parseSelector(es, sourceAny)
		if err != nil {
			return nil, fmt.Errorf("endpointSelector: %w", err)
		}
		matchesInit = plain.hasKey(keyInit)
		scoped, err := subjectSelector(es, namespace)
		if err != nil {
			return nil, fmt.Errorf("endpointSelector: %w", err)
		}
		r.subject = scoped.requirements()
	}
	edd, _, err := mapField(m, "enableDefaultDeny")
	if err != nil {
		return nil, err
	}
	total := 0
	for i, d := range directions {
		allows, _, err := listField(m, string(d))
		if err != nil {
			return nil, err
		}
		denies, _, err := listField(m, string(d)+"Deny")
		if err != nil {
			return nil, err
		}
		total += len(allows) + len(denies)
		dr := &r.dirs[i]
		dr.present = len(allows)+len(denies) > 0
		dr.denyOnly = len(allows) == 0 && len(denies) > 0
		// Rule.Sanitize: with enable-non-default-deny-policies off, both
		// directions are forced to default-deny; otherwise an unset value
		// defaults to true whenever the direction has entries.
		dr.defaultDeny = dr.present
		if cfg.NonDefaultDenyPolicies {
			if v, ok := edd[string(d)].(bool); ok {
				dr.defaultDeny = dr.present && v
			}
		}
		for j, item := range allows {
			am, ok := item.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("%s[%d] must be a map", d, j)
			}
			a, err := parseAllow(am, d, namespace, cfg, matchesInit)
			if err != nil {
				return nil, fmt.Errorf("%s[%d]: %w", d, j, err)
			}
			if a != nil {
				dr.allows = append(dr.allows, a)
			}
		}
	}
	if total == 0 {
		return nil, errors.New("a rule must have at least one of ingress, ingressDeny, egress or egressDeny")
	}
	return r, nil
}

// parseAllow parses one allow entry. It returns nil when the entry allows
// nothing: an empty entry ("- {}"), or L3 fields that are all empty.
func parseAllow(m map[string]any, d Direction, namespace string, cfg Config, matchesInit bool) (*allowRule, error) {
	prefix := "from"
	if d == Egress {
		prefix = "to"
	}
	a := &allowRule{}
	l3 := false

	eps, has, err := listField(m, prefix+"Endpoints")
	if err != nil {
		return nil, err
	}
	l3 = l3 || has
	for i, item := range eps {
		sm, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%sEndpoints[%d] must be a map", prefix, i)
		}
		es, err := peerSelector(sm, namespace, cfg, matchesInit)
		if err != nil {
			return nil, fmt.Errorf("%sEndpoints[%d]: %w", prefix, i, err)
		}
		a.peers.selectors = append(a.peers.selectors, es)
	}

	ents, has, err := listField(m, prefix+"Entities")
	if err != nil {
		return nil, err
	}
	l3 = l3 || has
	for _, e := range ents {
		s, ok := e.(string)
		if !ok {
			return nil, fmt.Errorf("%sEntities must hold strings", prefix)
		}
		a.peers.entities = append(a.peers.entities, s)
	}

	externalFields := []string{prefix + "CIDR", prefix + "CIDRSet", prefix + "Nodes", prefix + "Groups"}
	if d == Egress {
		externalFields = append(externalFields, "toFQDNs")
	}
	for _, f := range externalFields {
		list, has, err := listField(m, f)
		if err != nil {
			return nil, err
		}
		l3 = l3 || has
		a.peers.external = a.peers.external || len(list) > 0
		a.fqdn = a.fqdn || (f == "toFQDNs" && len(list) > 0)
	}
	if d == Egress {
		// toServices can select backends that are CiliumEndpoints or not;
		// check cannot resolve them, so they count as every peer.
		list, has, err := listField(m, "toServices")
		if err != nil {
			return nil, err
		}
		l3 = l3 || has
		a.peers.all = a.peers.all || len(list) > 0
	}

	toPorts, _, err := listField(m, "toPorts")
	if err != nil {
		return nil, err
	}
	for i, item := range toPorts {
		pm, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("toPorts[%d] must be a map", i)
		}
		pr, err := parsePortRule(pm)
		if err != nil {
			return nil, fmt.Errorf("toPorts[%d]: %w", i, err)
		}
		a.ports = append(a.ports, pr)
	}
	icmps, _, err := listField(m, "icmps")
	if err != nil {
		return nil, err
	}
	a.l3Only = len(toPorts) == 0 && len(icmps) == 0

	switch {
	case !l3 && a.l3Only:
		return nil, nil // "- {}": the direction is on and nothing is allowed
	case !l3:
		a.peers.all = true // toPorts or icmps without L3 peers allow every peer
	case !a.peers.all && !a.peers.external && len(a.peers.selectors) == 0 && !slices.ContainsFunc(a.peers.entities, func(e string) bool { return e != "none" }):
		return nil, nil // only empty L3 lists or entity none: nothing is selected
	}
	return a, nil
}

func parsePortRule(m map[string]any) (portRule, error) {
	var pr portRule
	ports, _, err := listField(m, "ports")
	if err != nil {
		return pr, err
	}
	for i, item := range ports {
		pm, ok := item.(map[string]any)
		if !ok {
			return pr, fmt.Errorf("ports[%d] must be a map", i)
		}
		pp := portProto{protocol: "ANY"}
		switch v := pm["port"].(type) {
		case nil:
		case string:
			pp.port = v
		case int64:
			pp.port = strconv.FormatInt(v, 10)
		case float64:
			pp.port = strconv.FormatInt(int64(v), 10)
		default:
			return pr, fmt.Errorf("ports[%d].port must be a string or number", i)
		}
		switch v := pm["endPort"].(type) {
		case nil:
		case int64:
			pp.endPort = int32(v)
		case float64:
			pp.endPort = int32(v)
		default:
			return pr, fmt.Errorf("ports[%d].endPort must be a number", i)
		}
		switch v := pm["protocol"].(type) {
		case nil:
		case string:
			if v != "" {
				pp.protocol = strings.ToUpper(v)
			}
			if !slices.Contains(ciliumProtocols, pp.protocol) {
				return pr, fmt.Errorf("ports[%d].protocol %q is not a protocol Cilium knows", i, v)
			}
		default:
			return pr, fmt.Errorf("ports[%d].protocol must be a string", i)
		}
		pr.ports = append(pr.ports, pp)
	}
	rules, _, err := mapField(m, "rules")
	if err != nil {
		return pr, err
	}
	filter := false
	for _, k := range []string{"http", "kafka", "l7"} {
		if list, _, _ := listField(rules, k); len(list) > 0 {
			filter = true
		}
	}
	if s, _ := rules["l7proto"].(string); s != "" {
		filter = true
	}
	dns, _, err := listField(rules, "dns")
	if err != nil {
		return pr, err
	}
	pr.dns = len(dns) > 0
	dnsAll := false
	for _, item := range dns {
		if dm, ok := item.(map[string]any); ok && dm["matchPattern"] == "*" {
			dnsAll = true
		}
	}
	switch {
	case filter || (pr.dns && !dnsAll):
		pr.l7 = l7Filter
	case dnsAll:
		pr.l7 = l7DNSAll
	}
	return pr, nil
}

// parseNetworkPolicy parses a networking.k8s.io/v1 NetworkPolicy the way
// Cilium does (pkg/k8s/network_policy.go): an ingress entry exists when the
// policy has ingress rules, or policyTypes holds Ingress, or policyTypes does
// not hold Egress; an egress entry exists when it has egress rules or
// policyTypes holds Egress.
func parseNetworkPolicy(obj *unstructured.Unstructured) (*netpol, error) {
	if obj.GetKind() != kindNetworkPolicy {
		return nil, fmt.Errorf("kind %q is not a NetworkPolicy", obj.GetKind())
	}
	ns := obj.GetNamespace()
	if ns == "" {
		ns = "default"
	}
	spec, _, err := mapField(obj.Object, "spec")
	if err != nil {
		return nil, err
	}
	podSelector, _, err := mapField(spec, "podSelector")
	if err != nil {
		return nil, err
	}
	es, err := networkPolicySubject(podSelector, ns)
	if err != nil {
		return nil, fmt.Errorf("podSelector: %w", err)
	}
	types, _, err := listField(spec, "policyTypes")
	if err != nil {
		return nil, err
	}
	ingress, _, err := listField(spec, "ingress")
	if err != nil {
		return nil, err
	}
	egress, _, err := listField(spec, "egress")
	if err != nil {
		return nil, err
	}
	has := func(t string) bool { return slices.Contains(types, any(t)) }
	return &netpol{
		subject: es.requirements(),
		ingress: len(ingress) > 0 || has("Ingress") || !has("Egress"),
		egress:  len(egress) > 0 || has("Egress"),
	}, nil
}
```

**Step 4: Run it and watch it pass.**

```bash
go test ./internal/selector/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/selector`.

**Step 5: Commit.**

```bash
gofmt -l internal/selector
make lint
git add internal/selector/policy.go internal/selector/policy_test.go
git commit -F - <<'EOF'
feat(selector): parse CNP, CCNP and NetworkPolicy rules

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

Expected: `gofmt -l` prints nothing, and `make lint` ends with `0 issues.`

### M0.06-T7: Default-deny per endpoint and direction (`Evaluate`)

An endpoint direction is default-deny when any rule that selects the endpoint has a present, default-deny entry in that direction (an OR over all policies). Two more cases come from Cilium's `computePolicyEnforcementAndRules`:

- An endpoint with any label whose key is `init` is always default-deny in both directions. The agent calls `lbls.Has("init")`, which matches the key with source `any`, so a pod label `init=...` triggers it too. `TestEvaluateInitLabelQuirk` pins this.
- `nodeSelector` rules select only the host, which has no CiliumEndpoint.

DESIGN DEVIATION (continued from T5): `Evaluate` skips NetworkPolicies when `enable-k8s-networkpolicy` is off and forces every Cilium rule to default-deny when `enable-non-default-deny-policies` is off.

A live policy the agent would refuse (T6 returns an error) is skipped, because a restarted agent imports nothing from it. That is a known limit: a running agent may still enforce an older, valid version of the same object. An object of any other kind in `Policies` is a programming error and `Evaluate` returns it.

`Evaluate` replaces its stub. The M0.01 `stub_test.go` asserts that `Evaluate` is a stub, so this task also trims it.

**Files:**
- Create: `internal/selector/evaluate.go`
- Modify: `internal/selector/stub.go`, `internal/selector/stub_test.go`
- Test: `internal/selector/evaluate_test.go`

**Step 1: Write the failing test.** Each row lists the expected state of five endpoints, in order: `api-1` and `web-1` in shop, `api-1` in blog, an init endpoint and a health endpoint. `ie` means ingress and egress default-deny, `i-` ingress only, `-e` egress only, `--` neither.

`internal/selector/evaluate_test.go`:

```go
package selector

import (
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

var (
	epAPI    = ep("shop", "api-1", "k8s:app=api", "k8s:io.kubernetes.pod.namespace=shop")
	epWeb    = ep("shop", "web-1", "k8s:app=web", "k8s:io.kubernetes.pod.namespace=shop")
	epBlog   = ep("blog", "api-1", "k8s:app=api", "k8s:io.kubernetes.pod.namespace=blog")
	epInit   = ep("shop", "new-1", "reserved:init")
	epHealth = ep("kube-system", "cilium-health-n1", "reserved:health")
)

func cnp(t *testing.T, ns, name, spec string) *unstructured.Unstructured {
	t.Helper()
	return obj(t, "{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: "+name+", namespace: "+ns+"}, spec: "+spec+"}")
}

func ccnp(t *testing.T, name, spec string) *unstructured.Unstructured {
	t.Helper()
	return obj(t, "{apiVersion: cilium.io/v2, kind: CiliumClusterwideNetworkPolicy, metadata: {name: "+name+"}, spec: "+spec+"}")
}

func knp(t *testing.T, ns, name, spec string) *unstructured.Unstructured {
	t.Helper()
	return obj(t, "{apiVersion: networking.k8s.io/v1, kind: NetworkPolicy, metadata: {name: "+name+", namespace: "+ns+"}, spec: "+spec+"}")
}

// dd is a compact state: "ie" both, "i-" ingress only, "-e" egress only, "--" none.
func dd(s EndpointState) string {
	out := []byte("--")
	if s.IngressDefaultDeny {
		out[0] = 'i'
	}
	if s.EgressDefaultDeny {
		out[1] = 'e'
	}
	return string(out)
}

func TestEvaluate(t *testing.T) {
	eps := []Endpoint{epAPI, epWeb, epBlog, epInit, epHealth}
	cases := []struct {
		name string
		cfg  Config
		p    func(t *testing.T) Policies
		want []string // per endpoint, in eps order
	}{
		{"no policies: only init is default-deny", nddOn, func(t *testing.T) Policies { return Policies{} },
			[]string{"--", "--", "--", "ie", "--"}},
		{"CNP ingress on app=api in shop", nddOn, func(t *testing.T) Policies {
			return Policies{Cilium: []*unstructured.Unstructured{cnp(t, "shop", "a", `{endpointSelector: {matchLabels: {app: api}}, ingress: [{}]}`)}}
		}, []string{"i-", "--", "--", "ie", "--"}},
		{"CNP egress deny-only", nddOn, func(t *testing.T) Policies {
			return Policies{Cilium: []*unstructured.Unstructured{cnp(t, "shop", "a", `{endpointSelector: {}, egressDeny: [{toEntities: [world]}]}`)}}
		}, []string{"-e", "-e", "--", "ie", "--"}},
		{"shadow candidate flips nothing", nddOn, func(t *testing.T) Policies {
			return Policies{Cilium: []*unstructured.Unstructured{cnp(t, "shop", "a", `{endpointSelector: {}, ingress: [{}], egress: [{}], enableDefaultDeny: {ingress: false, egress: false}}`)}}
		}, []string{"--", "--", "--", "ie", "--"}},
		{"shadow candidate enforces when the agent option is off", Config{K8sNetworkPolicy: true}, func(t *testing.T) Policies {
			return Policies{Cilium: []*unstructured.Unstructured{cnp(t, "shop", "a", `{endpointSelector: {}, ingress: [{}], egress: [{}], enableDefaultDeny: {ingress: false, egress: false}}`)}}
		}, []string{"ie", "ie", "--", "ie", "--"}},
		{"CCNP empty selector selects every endpoint, health included", nddOn, func(t *testing.T) Policies {
			return Policies{Cilium: []*unstructured.Unstructured{ccnp(t, "a", `{endpointSelector: {}, egress: [{}]}`)}}
		}, []string{"-e", "-e", "-e", "ie", "-e"}},
		{"CCNP nodeSelector selects no endpoint", nddOn, func(t *testing.T) Policies {
			return Policies{Cilium: []*unstructured.Unstructured{ccnp(t, "a", `{nodeSelector: {}, ingress: [{}]}`)}}
		}, []string{"--", "--", "--", "ie", "--"}},
		{"invalid live CNP is skipped", nddOn, func(t *testing.T) Policies {
			return Policies{Cilium: []*unstructured.Unstructured{cnp(t, "shop", "a", `{endpointSelector: {}, ingress: []}`)}}
		}, []string{"--", "--", "--", "ie", "--"}},
		{"NetworkPolicy default types", Config{NonDefaultDenyPolicies: true, K8sNetworkPolicy: true}, func(t *testing.T) Policies {
			return Policies{NetworkPolicies: []*unstructured.Unstructured{knp(t, "shop", "n", `{podSelector: {matchLabels: {app: web}}}`)}}
		}, []string{"--", "i-", "--", "ie", "--"}},
		{"NetworkPolicy egress", Config{NonDefaultDenyPolicies: true, K8sNetworkPolicy: true}, func(t *testing.T) Policies {
			return Policies{NetworkPolicies: []*unstructured.Unstructured{knp(t, "blog", "n", `{podSelector: {}, policyTypes: [Egress]}`)}}
		}, []string{"--", "--", "-e", "ie", "--"}},
		{"NetworkPolicy ignored when enable-k8s-networkpolicy is off", nddOn, func(t *testing.T) Policies {
			return Policies{NetworkPolicies: []*unstructured.Unstructured{knp(t, "shop", "n", `{podSelector: {}}`)}}
		}, []string{"--", "--", "--", "ie", "--"}},
		{"specs: OR of rules", nddOn, func(t *testing.T) Policies {
			return Policies{Cilium: []*unstructured.Unstructured{obj(t, `
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: a, namespace: shop}
specs:
- {endpointSelector: {matchLabels: {app: api}}, ingress: [{}]}
- {endpointSelector: {matchLabels: {app: web}}, egress: [{}]}
`)}}
		}, []string{"i-", "-e", "--", "ie", "--"}},
	}
	for _, c := range cases {
		states, err := Evaluate(c.p(t), c.cfg, eps)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		for i, s := range states {
			if s.Endpoint.Name != eps[i].Name || dd(s) != c.want[i] {
				t.Errorf("%s: %s/%s = %s, want %s", c.name, s.Endpoint.Namespace, s.Endpoint.Name, dd(s), c.want[i])
			}
		}
	}
}

func TestEvaluateInitLabelQuirk(t *testing.T) {
	// Cilium treats any label with the key "init" as an init endpoint.
	states, err := Evaluate(Policies{}, nddOn, []Endpoint{ep("shop", "x", "k8s:init=yes")})
	if err != nil || dd(states[0]) != "ie" {
		t.Fatalf("states = %+v, %v", states, err)
	}
}

func TestEvaluateRejectsOtherKinds(t *testing.T) {
	cm := obj(t, `{apiVersion: v1, kind: ConfigMap, metadata: {name: x, namespace: shop}}`)
	if _, err := Evaluate(Policies{Cilium: []*unstructured.Unstructured{cm}}, nddOn, nil); err == nil {
		t.Fatal("a ConfigMap in Policies.Cilium must be an error")
	}
	if _, err := Evaluate(Policies{NetworkPolicies: []*unstructured.Unstructured{cm}}, nddOn, nil); err == nil {
		t.Fatal("a ConfigMap in Policies.NetworkPolicies must be an error")
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/selector/
```

Expected: `FAIL`, with `--- FAIL: TestEvaluate` and one line per row ending `selector: not implemented (work package M0.06)`.

**Step 3: Write the implementation.**

`internal/selector/evaluate.go`:

```go
package selector

import "fmt"

// endpoint is an Endpoint with parsed labels.
type endpoint struct {
	Endpoint
	labels []label
	// init is true when any label has the key "init". Cilium's
	// computePolicyEnforcementAndRules checks lbls.Has("init"), which looks up
	// the key with source "any", so such endpoints are always default-deny.
	init bool
}

func parseEndpoints(eps []Endpoint) []endpoint {
	out := make([]endpoint, len(eps))
	for i, e := range eps {
		ls := parseLabels(e.Labels)
		_, init := lookup(ls, label{source: sourceAny, key: "init"})
		out[i] = endpoint{Endpoint: e, labels: ls, init: init}
	}
	return out
}

// selects reports whether r applies to e. Node rules apply only to the host,
// which has no CiliumEndpoint.
func (r *rule) selects(e endpoint) bool {
	return !r.node && matchAll(r.subject, e.labels)
}

// parseLive parses policies the cluster holds. Objects the cilium-agent would
// refuse are skipped: a restarted agent imports nothing from them. Objects
// that are not Cilium policies or NetworkPolicies are an error.
func parseLive(p Policies, cfg Config) ([]*policy, []*netpol, error) {
	var ps []*policy
	for _, o := range p.Cilium {
		if k := o.GetKind(); k != kindCNP && k != kindCCNP {
			return nil, nil, fmt.Errorf("%s %s/%s is not a Cilium network policy", k, o.GetNamespace(), o.GetName())
		}
		if pp, err := parsePolicy(o, cfg); err == nil {
			ps = append(ps, pp)
		}
	}
	var nps []*netpol
	for _, o := range p.NetworkPolicies {
		if o.GetKind() != kindNetworkPolicy {
			return nil, nil, fmt.Errorf("%s %s/%s is not a NetworkPolicy", o.GetKind(), o.GetNamespace(), o.GetName())
		}
		if !cfg.K8sNetworkPolicy {
			continue
		}
		if np, err := parseNetworkPolicy(o); err == nil {
			nps = append(nps, np)
		}
	}
	return ps, nps, nil
}

// evaluate computes default-deny per endpoint and direction. A direction is
// default-deny when any selecting entry has DefaultDeny, or the endpoint is an
// init endpoint (Cilium's computePolicyEnforcementAndRules).
func evaluate(ps []*policy, nps []*netpol, eps []endpoint) []EndpointState {
	out := make([]EndpointState, len(eps))
	for i, e := range eps {
		st := EndpointState{Endpoint: e.Endpoint, IngressDefaultDeny: e.init, EgressDefaultDeny: e.init}
		for _, p := range ps {
			for _, r := range p.rules {
				if !r.selects(e) {
					continue
				}
				st.IngressDefaultDeny = st.IngressDefaultDeny || r.dirs[0].defaultDeny
				st.EgressDefaultDeny = st.EgressDefaultDeny || r.dirs[1].defaultDeny
			}
		}
		for _, np := range nps {
			if matchAll(np.subject, e.labels) {
				st.IngressDefaultDeny = st.IngressDefaultDeny || np.ingress
				st.EgressDefaultDeny = st.EgressDefaultDeny || np.egress
			}
		}
		out[i] = st
	}
	return out
}

// Evaluate computes default-deny per endpoint and direction for a policy set,
// in the order of eps. It counts every CNP, CCNP and, when
// enable-k8s-networkpolicy is on, every NetworkPolicy. A policy the
// cilium-agent would refuse is skipped. Evaluate does not model enable-policy
// always or never; ConfigFromInfo reports those as EVAL-003.
func Evaluate(p Policies, cfg Config, eps []Endpoint) ([]EndpointState, error) {
	ps, nps, err := parseLive(p, cfg)
	if err != nil {
		return nil, err
	}
	return evaluate(ps, nps, parseEndpoints(eps)), nil
}
```

Replace `internal/selector/stub.go` with:

`internal/selector/stub.go`:

```go
package selector

import "errors"

// ErrNotImplemented is returned by the stubs until M0.06 lands.
var ErrNotImplemented = errors.New("selector: not implemented (work package M0.06)")

// Analyze computes before and after states, flips, widening, L7 bypass and findings.
func Analyze(in AnalyzeInput) (*Analysis, error) {
	return nil, ErrNotImplemented
}
```

Replace `internal/selector/stub_test.go` with:

`internal/selector/stub_test.go`:

```go
package selector

import (
	"errors"
	"testing"
)

// M0.06 deletes this file together with stub.go.
func TestStubsReturnNotImplemented(t *testing.T) {
	if _, err := Analyze(AnalyzeInput{}); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("Analyze stub = %v", err)
	}
}
```

**Step 4: Run it and watch it pass.**

```bash
go test ./internal/selector/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/selector`.

**Step 5: Commit.**

```bash
gofmt -l internal/selector
make lint
git add internal/selector/evaluate.go internal/selector/evaluate_test.go internal/selector/stub.go internal/selector/stub_test.go
git commit -F - <<'EOF'
feat(selector): compute default-deny per endpoint and direction

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

Expected: `gofmt -l` prints nothing, and `make lint` ends with `0 issues.`

### M0.06-T8: Resolve peers and compare ports

The DNS check (T9) and l7-bypass (T11) must know whom an allow rule talks to and on which ports. `peers.resolve` turns a rule's peers into a `peerSet`: one flag per CiliumEndpoint, an `all` flag, and an `external` flag for peers that are not CiliumEndpoints (world, CIDRs, FQDNs, nodes, the host, the API server and `reserved:` selectors). External peers cannot be told apart, so two external sets always overlap. That keeps l7-bypass conservative: when in doubt it reports.

Entities follow Cilium's `EntitySelectorMapping`: `all` is every peer; `cluster` and `cluster-mesh` are every local endpoint plus external; `health` and `init` select the CEPs with those reserved labels; `none` selects nothing; the rest are external.

Ports: `""` or `"0"` means every port. A named port (for example `http`) cannot be resolved without the pods' specs, so it overlaps every port. Protocol `ANY` overlaps every protocol.

**Files:**
- Create: `internal/selector/peers.go`
- Test: `internal/selector/peers_test.go`

**Step 1: Write the failing test.**

`internal/selector/peers_test.go`:

```go
package selector

import "testing"

func TestPeersResolve(t *testing.T) {
	eps := parseEndpoints([]Endpoint{epAPI, epWeb, epBlog, epInit, epHealth})
	web, err := peerSelector(sel(map[string]any{"app": "web"}), "shop", Config{}, false)
	if err != nil {
		t.Fatal(err)
	}
	host, err := peerSelector(sel(map[string]any{"reserved:host": ""}), "shop", Config{}, false)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name     string
		p        peers
		all      bool
		external bool
		eps      string // one character per endpoint: x = peer
	}{
		{"selector", peers{selectors: []endpointSelector{web}}, false, false, ".x..."},
		{"reserved selector is external", peers{selectors: []endpointSelector{host}}, false, true, "....."},
		{"entity all", peers{entities: []string{"all"}}, true, false, "....."},
		{"entity cluster", peers{entities: []string{"cluster"}}, false, true, "xxxxx"},
		{"entity health", peers{entities: []string{"health"}}, false, false, "....x"},
		{"entity init", peers{entities: []string{"init"}}, false, false, "...x."},
		{"entity world", peers{entities: []string{"world"}}, false, true, "....."},
		{"entity none", peers{entities: []string{"none"}}, false, false, "....."},
	}
	for _, c := range cases {
		s := c.p.resolve(eps)
		got := ""
		for _, b := range s.eps {
			if b {
				got += "x"
			} else {
				got += "."
			}
		}
		if s.all != c.all || s.external != c.external || got != c.eps {
			t.Errorf("%s: all=%v external=%v eps=%s", c.name, s.all, s.external, got)
		}
	}
}

func TestPeerSetOverlaps(t *testing.T) {
	a := peerSet{eps: []bool{true, false}}
	b := peerSet{eps: []bool{false, true}}
	ext := peerSet{external: true, eps: []bool{false, false}}
	all := peerSet{all: true, eps: []bool{false, false}}
	none := peerSet{eps: []bool{false, false}}
	cases := []struct {
		name string
		x, y peerSet
		want bool
	}{
		{"disjoint endpoints", a, b, false},
		{"same endpoint", a, a, true},
		{"all overlaps anything non-empty", all, b, true},
		{"external overlaps external", ext, ext, true},
		{"external does not overlap endpoints", ext, a, false},
		{"empty overlaps nothing", none, all, false},
	}
	for _, c := range cases {
		if got := c.x.overlaps(c.y); got != c.want {
			t.Errorf("%s: overlaps = %v", c.name, got)
		}
	}
}

func TestPortOverlaps(t *testing.T) {
	cases := []struct {
		name string
		a, b portProto
		want bool
	}{
		{"same port", portProto{port: "80", protocol: "TCP"}, portProto{port: "80", protocol: "TCP"}, true},
		{"other port", portProto{port: "80", protocol: "TCP"}, portProto{port: "81", protocol: "TCP"}, false},
		{"other protocol", portProto{port: "53", protocol: "UDP"}, portProto{port: "53", protocol: "TCP"}, false},
		{"ANY protocol", portProto{port: "53", protocol: "ANY"}, portProto{port: "53", protocol: "TCP"}, true},
		{"range covers", portProto{port: "8000", endPort: 8100, protocol: "TCP"}, portProto{port: "8080", protocol: "TCP"}, true},
		{"every port", everyPort, portProto{port: "443", protocol: "TCP"}, true},
		{"named port is unknown, so it overlaps", portProto{port: "http", protocol: "TCP"}, portProto{port: "9999", protocol: "TCP"}, true},
	}
	for _, c := range cases {
		if got := c.a.overlaps(c.b); got != c.want {
			t.Errorf("%s: overlaps = %v", c.name, got)
		}
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/selector/
```

Expected: a build failure, `c.p.resolve undefined` and `undefined: peerSet`.

**Step 3: Write the implementation.**

`internal/selector/peers.go`:

```go
package selector

import "strconv"

// peerSet is the set of peers an allow rule selects, resolved against the
// CiliumEndpoints. Peers outside that set (world, nodes, CIDRs, FQDNs,
// reserved identities) cannot be told apart, so they share one flag and
// always overlap each other. That keeps l7-bypass conservative.
type peerSet struct {
	all      bool   // every peer
	external bool   // some peers outside the CiliumEndpoint set
	eps      []bool // eps[i]: endpoint i is a peer
}

// resolve resolves p against eps. Entity semantics follow Cilium's
// EntitySelectorMapping: cluster covers every local endpoint plus the host,
// remote nodes and the API server; health and init are reserved identities
// that have CiliumEndpoints.
func (p peers) resolve(eps []endpoint) peerSet {
	s := peerSet{all: p.all, external: p.external, eps: make([]bool, len(eps))}
	for _, sel := range p.selectors {
		reqs := sel.requirements()
		if sel.hasKeyPrefix(prefixReserved) {
			s.external = true // reserved identities such as host or world have no CiliumEndpoint
		}
		for i, e := range eps {
			if matchAll(reqs, e.labels) {
				s.eps[i] = true
			}
		}
	}
	for _, ent := range p.entities {
		switch ent {
		case "all":
			s.all = true
		case "cluster", "cluster-mesh":
			s.external = true
			for i := range s.eps {
				s.eps[i] = true
			}
		case "health", "init":
			key := label{source: sourceReserved, key: ent}
			for i, e := range eps {
				if _, ok := lookup(e.labels, key); ok {
					s.eps[i] = true
				}
			}
		case "none":
		default: // world, world-ipv4, world-ipv6, host, remote-node, kube-apiserver, ingress, unmanaged
			s.external = true
		}
	}
	return s
}

func (s peerSet) empty() bool {
	if s.all || s.external {
		return false
	}
	for _, b := range s.eps {
		if b {
			return false
		}
	}
	return true
}

// overlaps reports whether s and o may share a peer identity.
func (s peerSet) overlaps(o peerSet) bool {
	switch {
	case s.empty() || o.empty():
		return false
	case s.all || o.all, s.external && o.external:
		return true
	}
	for i := range s.eps {
		if s.eps[i] && o.eps[i] {
			return true
		}
	}
	return false
}

// everyPort stands for every port and protocol: an L3-only allow, or a
// toPorts entry without ports.
var everyPort = portProto{protocol: "ANY"}

// portRange returns the numeric range of p. ok is false for a named port,
// which check cannot resolve without the pods' specs.
func (p portProto) portRange() (lo, hi int, ok bool) {
	if p.port == "" || p.port == "0" {
		return 0, 65535, true
	}
	n, err := strconv.Atoi(p.port)
	if err != nil {
		return 0, 0, false
	}
	hi = n
	if int(p.endPort) > n {
		hi = int(p.endPort)
	}
	return n, hi, true
}

func protocolsOverlap(a, b string) bool { return a == "ANY" || b == "ANY" || a == b }

// overlaps reports whether p and q may cover the same port. A named port
// overlaps every port.
func (p portProto) overlaps(q portProto) bool {
	if !protocolsOverlap(p.protocol, q.protocol) {
		return false
	}
	plo, phi, pok := p.portRange()
	qlo, qhi, qok := q.portRange()
	if !pok || !qok {
		return true
	}
	return plo <= qhi && qlo <= phi
}
```

**Step 4: Run it and watch it pass.**

```bash
go test ./internal/selector/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/selector`.

**Step 5: Commit.**

```bash
gofmt -l internal/selector
make lint
git add internal/selector/peers.go internal/selector/peers_test.go
git commit -F - <<'EOF'
feat(selector): resolve peers and compare ports

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

Expected: `gofmt -l` prints nothing, and `make lint` ends with `0 issues.`

### M0.06-T9: `Analyze`: flips and static findings

`Analyze` compares the cluster before and after one change. This task implements its core; T10 to T12 add widening, l7-bypass and the FQDN check by inserting one or two lines each at the end of `Analyze`. The doc comment already describes the full contract.

How it works:

1. Parse each child in `in.Add`. A child the agent would refuse gives SPEC-002 ("Cilium would refuse this policy: ...") and is skipped.
2. Static findings, computed without endpoints: CNP-003 for a CNP in a protected namespace, or a CCNP whose selector does not exclude every protected namespace (a requirement on `io.kubernetes.pod.namespace`, or on the `kubernetes.io/metadata.name` namespace label, must rule it out); CNP-012 for every candidate while `enable-non-default-deny-policies` is off.
3. With `TieredPoliciesPresent`, add EVAL-001 and stop (design §6).
4. **Before** evaluates `in.Live`. **After** evaluates `in.Live` minus `in.Replace` (matched by kind, namespace and name) plus the primaries in `in.Add`. Candidates never count toward default-deny (M0.01-T23 contract): Nomothetes renders them non-enforcing, and CNP-012 covers the case where Cilium would enforce them anyway. In that case the operator writes no candidate and deletes an existing one (`ShadowUnsafe`, design §16.3 item 8), so the candidate's allows never apply either.
5. **Flips** are the endpoint directions whose state differs. Each primary that turns endpoint directions default-deny gets one CNP-001 with the counts; CNP-007 when it does so only through deny rules; and CNP-002 when an egress flip leaves the endpoint with no DNS allow. Flips back to allow-all (a removal) get no finding: the classifier labels them (M0.05).

**DNS allow (CNP-002).** An enforcing policy (after the change, live candidates excluded) must give the endpoint an egress allow that reaches kube-dns on UDP 53 (or `ANY`, or every port), or an L3-only allow that reaches kube-dns. kube-dns endpoints are the CEPs labelled `k8s:k8s-app=kube-dns`. Peers that `check` cannot rule out (every peer, external peers) count as reaching DNS, and so does any peer when the cluster has no kube-dns endpoint. A named port counts only when its name contains `dns`.

Findings name the child object (kind, namespace and child name). `runCheck` (T13) maps them to the policy file. This task deletes the selector stubs: every contract function is now real.

**Files:**
- Create: `internal/selector/analyze.go`
- Delete: `internal/selector/stub.go`, `internal/selector/stub_test.go`
- Test: `internal/selector/analyze_test.go`

**Step 1: Write the failing test.** The helpers `primary` and `candidate` build children the way the renderer does; `candidate` adds the managed-by label and `enableDefaultDeny: false`.

`internal/selector/analyze_test.go`:

```go
package selector

import (
	"slices"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/render"
)

var (
	epDB  = ep("shop", "db-1", "k8s:app=db", "k8s:io.kubernetes.pod.namespace=shop")
	epDNS = ep("kube-system", "coredns-1", "k8s:k8s-app=kube-dns", "k8s:io.kubernetes.pod.namespace=kube-system")

	analyzeEPs = []Endpoint{epAPI, epWeb, epDB, epDNS}
	analyzeCfg = Config{ClusterName: "default", NonDefaultDenyPolicies: true, EnablePolicy: "default", K8sNetworkPolicy: true}
)

func primary(t *testing.T, ns, name, spec string) *render.Child {
	t.Helper()
	return &render.Child{Role: v1alpha1.RolePrimary, Object: cnp(t, ns, name, spec)}
}

// candidate builds a candidate child the way the renderer does: a
// -nmt-c<h6> name, the managed-by label and enableDefaultDeny false.
func candidate(t *testing.T, ns, name, spec string) *render.Child {
	t.Helper()
	o := cnp(t, ns, name, spec)
	o.SetLabels(map[string]string{v1alpha1.LabelManagedBy: v1alpha1.LabelManagedByValue})
	_ = unstructured.SetNestedMap(o.Object, map[string]any{"ingress": false, "egress": false}, "spec", "enableDefaultDeny")
	return &render.Child{Role: v1alpha1.RoleCandidate, Object: o}
}

func liveOf(objs ...*unstructured.Unstructured) Policies { return Policies{Cilium: objs} }

func mustAnalyze(t *testing.T, in AnalyzeInput) *Analysis {
	t.Helper()
	if in.Endpoints == nil {
		in.Endpoints = analyzeEPs
	}
	if in.Config == (Config{}) {
		in.Config = analyzeCfg
	}
	a, err := Analyze(in)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func findingCodes(a *Analysis) []findings.Code {
	var out []findings.Code
	for _, f := range a.Findings {
		out = append(out, f.Code)
	}
	slices.Sort(out)
	return out
}

func flipStrings(fs []Flip) []string {
	var out []string
	for _, f := range fs {
		s := f.Endpoint.Namespace + "/" + f.Endpoint.Name + " " + string(f.Direction)
		if f.After {
			s += " on"
		} else {
			s += " off"
		}
		out = append(out, s)
	}
	return out
}

const (
	apiIngressFromWeb = `{endpointSelector: {matchLabels: {app: api}}, ingress: [{fromEndpoints: [{matchLabels: {app: web}}], toPorts: [{ports: [{port: "8080", protocol: TCP}]}]}]}`
	apiHTTPFromWeb    = `{endpointSelector: {matchLabels: {app: api}}, ingress: [{fromEndpoints: [{matchLabels: {app: web}}], toPorts: [{ports: [{port: "80", protocol: TCP}], rules: {http: [{method: GET}]}}]}]}`
)

func TestAnalyzeFirstPolicy(t *testing.T) {
	a := mustAnalyze(t, AnalyzeInput{Add: []*render.Child{primary(t, "shop", "api",
		`{endpointSelector: {matchLabels: {app: api}}, ingress: [{fromEndpoints: [{matchLabels: {app: web}}]}], egress: [{toEndpoints: [{matchLabels: {app: db}}], toPorts: [{ports: [{port: "5432", protocol: TCP}]}]}]}`)}})
	if got, want := flipStrings(a.Flips), []string{"shop/api-1 ingress on", "shop/api-1 egress on"}; !slices.Equal(got, want) {
		t.Fatalf("flips = %q, want %q", got, want)
	}
	if got, want := findingCodes(a), []findings.Code{findings.CNP001, findings.CNP002}; !slices.Equal(got, want) {
		t.Fatalf("findings = %v, want %v", got, want)
	}
	f := a.Findings[0]
	if f.Observed.Kind != "CiliumNetworkPolicy" || f.Observed.Namespace != "shop" || f.Observed.Name != "api" ||
		f.Observed.Detail != "2 endpoint-directions turn default-deny (ingress 1, egress 1)" {
		t.Fatalf("CNP-001 = %+v", f)
	}
	if len(a.Before) != 4 || len(a.After) != 4 || a.Before[0].IngressDefaultDeny || !a.After[0].IngressDefaultDeny {
		t.Fatalf("states: before %+v after %+v", a.Before, a.After)
	}
}

func TestAnalyzeEgressWithDNSAllowHasNoCNP002(t *testing.T) {
	for name, egress := range map[string]string{
		"UDP 53 to kube-dns":   `[{toEndpoints: [{matchLabels: {k8s-app: kube-dns, io.kubernetes.pod.namespace: kube-system}}], toPorts: [{ports: [{port: "53", protocol: UDP}]}]}]`,
		"ANY 53 to every peer": `[{toPorts: [{ports: [{port: "53", protocol: ANY}]}]}]`,
		"L3 only to cluster":   `[{toEntities: [cluster]}]`,
	} {
		a := mustAnalyze(t, AnalyzeInput{Add: []*render.Child{primary(t, "shop", "api", `{endpointSelector: {matchLabels: {app: api}}, egress: `+egress+`}`)}})
		if got := findingCodes(a); !slices.Equal(got, []findings.Code{findings.CNP001}) {
			t.Errorf("%s: findings = %v, want only CNP-001", name, got)
		}
	}
	a := mustAnalyze(t, AnalyzeInput{Add: []*render.Child{primary(t, "shop", "api",
		`{endpointSelector: {matchLabels: {app: api}}, egress: [{toEndpoints: [{matchLabels: {app: db}}], toPorts: [{ports: [{port: "53", protocol: UDP}]}]}]}`)}})
	if !slices.Contains(findingCodes(a), findings.CNP002) {
		t.Fatal("port 53 to a peer that is not kube-dns is not a DNS allow")
	}
}

func TestAnalyzeDenyOnlyFlip(t *testing.T) {
	a := mustAnalyze(t, AnalyzeInput{Add: []*render.Child{primary(t, "shop", "api",
		`{endpointSelector: {matchLabels: {app: api}}, ingressDeny: [{fromEntities: [world]}]}`)}})
	if got := findingCodes(a); !slices.Equal(got, []findings.Code{findings.CNP001, findings.CNP007}) {
		t.Fatalf("findings = %v", got)
	}
}

func TestAnalyzeUpdateWithTheSameSelectorHasNoFlips(t *testing.T) {
	live := cnp(t, "shop", "api", apiIngressFromWeb)
	a := mustAnalyze(t, AnalyzeInput{
		Live:    liveOf(live),
		Replace: []*unstructured.Unstructured{live},
		Add: []*render.Child{primary(t, "shop", "api",
			`{endpointSelector: {matchLabels: {app: api}}, ingress: [{fromEndpoints: [{matchLabels: {app: web}}, {matchLabels: {app: db}}]}]}`)},
	})
	if len(a.Flips) != 0 || len(a.Findings) != 0 {
		t.Fatalf("flips %q findings %v", flipStrings(a.Flips), findingCodes(a))
	}
}

func TestAnalyzeSelectorAddsFlipNewEndpoints(t *testing.T) {
	live := cnp(t, "shop", "api", apiIngressFromWeb)
	a := mustAnalyze(t, AnalyzeInput{
		Live:    liveOf(live),
		Replace: []*unstructured.Unstructured{live},
		Add: []*render.Child{primary(t, "shop", "api",
			`{endpointSelector: {matchExpressions: [{key: app, operator: In, values: [api, db]}]}, ingress: [{fromEndpoints: [{matchLabels: {app: web}}]}]}`)},
	})
	if got := flipStrings(a.Flips); !slices.Equal(got, []string{"shop/db-1 ingress on"}) {
		t.Fatalf("flips = %q", got)
	}
	if !slices.Contains(findingCodes(a), findings.CNP001) {
		t.Fatal("a selector that picks up endpoints needs CNP-001")
	}
}

func TestAnalyzeRemovalFlipsBack(t *testing.T) {
	live := cnp(t, "shop", "api", apiIngressFromWeb)
	a := mustAnalyze(t, AnalyzeInput{Live: liveOf(live), Replace: []*unstructured.Unstructured{live}})
	if got := flipStrings(a.Flips); !slices.Equal(got, []string{"shop/api-1 ingress off"}) {
		t.Fatalf("flips = %q", got)
	}
	if len(a.Findings) != 0 {
		t.Fatalf("a removal needs no consent from check: %v", findingCodes(a))
	}
}

func TestAnalyzeReplaceMatchesKindNamespaceAndName(t *testing.T) {
	live := cnp(t, "shop", "api", apiIngressFromWeb)
	other := cnp(t, "blog", "api", apiIngressFromWeb)
	a := mustAnalyze(t, AnalyzeInput{Live: liveOf(live), Replace: []*unstructured.Unstructured{other}})
	if len(a.Flips) != 0 {
		t.Fatalf("replacing blog/api must not remove shop/api: %q", flipStrings(a.Flips))
	}
}

func TestAnalyzeTieredPoliciesCannotEvaluate(t *testing.T) {
	a := mustAnalyze(t, AnalyzeInput{
		TieredPoliciesPresent: true,
		Add:                   []*render.Child{primary(t, "shop", "api", apiIngressFromWeb)},
	})
	if got := findingCodes(a); !slices.Equal(got, []findings.Code{findings.EVAL001}) || len(a.Flips) != 0 {
		t.Fatalf("findings %v flips %q", got, flipStrings(a.Flips))
	}
	if findings.ExitCode(a.Findings, findings.FailOnBlocking) != 3 {
		t.Fatal("EVAL-001 must exit 3")
	}
}

func TestAnalyzeShadowUnsafe(t *testing.T) {
	cfg := analyzeCfg
	cfg.NonDefaultDenyPolicies = false
	a := mustAnalyze(t, AnalyzeInput{Config: cfg, Add: []*render.Child{candidate(t, "shop", "api-nmt-c0a1b2c", apiIngressFromWeb)}})
	if !slices.Contains(findingCodes(a), findings.CNP012) {
		t.Fatalf("findings = %v, want CNP-012", findingCodes(a))
	}
}

func TestAnalyzeProtected(t *testing.T) {
	protected := []string{"kube-system", "nomothetes-system"}
	cases := []struct {
		name  string
		child *render.Child
		want  bool
	}{
		{"CNP in a protected namespace", primary(t, "kube-system", "x", `{endpointSelector: {}, ingress: [{}]}`), true},
		{"CNP elsewhere", primary(t, "shop", "x", `{endpointSelector: {}, ingress: [{}]}`), false},
		{"CCNP selecting every namespace", &render.Child{Role: v1alpha1.RolePrimary, Object: ccnp(t, "x", `{endpointSelector: {}, ingress: [{}]}`)}, true},
		{"CCNP excluding protected namespaces", &render.Child{Role: v1alpha1.RolePrimary, Object: ccnp(t, "x",
			`{endpointSelector: {matchExpressions: [{key: k8s:io.kubernetes.pod.namespace, operator: NotIn, values: [kube-system, nomothetes-system]}]}, ingress: [{}]}`)}, false},
		{"CCNP limited to one namespace", &render.Child{Role: v1alpha1.RolePrimary, Object: ccnp(t, "x",
			`{endpointSelector: {matchLabels: {io.kubernetes.pod.namespace: shop}}, ingress: [{}]}`)}, false},
		{"CCNP excluding only one protected namespace", &render.Child{Role: v1alpha1.RolePrimary, Object: ccnp(t, "x",
			`{endpointSelector: {matchExpressions: [{key: io.kubernetes.pod.namespace, operator: NotIn, values: [kube-system]}]}, ingress: [{}]}`)}, true},
	}
	for _, c := range cases {
		a := mustAnalyze(t, AnalyzeInput{ProtectedNamespaces: protected, Add: []*render.Child{c.child}})
		if got := slices.Contains(findingCodes(a), findings.CNP003); got != c.want {
			t.Errorf("%s: CNP-003 = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestAnalyzeChildTheAgentRefuses(t *testing.T) {
	a := mustAnalyze(t, AnalyzeInput{Add: []*render.Child{primary(t, "shop", "api", `{endpointSelector: {}, ingress: []}`)}})
	if got := findingCodes(a); !slices.Equal(got, []findings.Code{findings.SPEC002}) {
		t.Fatalf("findings = %v", got)
	}
	if !strings.Contains(a.Findings[0].Observed.Detail, "at least one of") {
		t.Fatalf("detail = %q", a.Findings[0].Observed.Detail)
	}
}

func TestAnalyzeRejectsMalformedInput(t *testing.T) {
	if _, err := Analyze(AnalyzeInput{Add: []*render.Child{nil}}); err == nil {
		t.Fatal("a nil child must be an error")
	}
	cm := obj(t, `{apiVersion: v1, kind: ConfigMap, metadata: {name: x, namespace: shop}}`)
	if _, err := Analyze(AnalyzeInput{Live: liveOf(cm)}); err == nil {
		t.Fatal("a ConfigMap in Live must be an error")
	}
}

func TestCoversDNS(t *testing.T) {
	cases := []struct {
		p    portProto
		want bool
	}{
		{portProto{port: "53", protocol: "UDP"}, true},
		{portProto{port: "53", protocol: "ANY"}, true},
		{portProto{port: "53", protocol: "TCP"}, false},
		{portProto{port: "1", endPort: 1024, protocol: "UDP"}, true},
		{everyPort, true},
		{portProto{port: "dns-udp", protocol: "UDP"}, true},
		{portProto{port: "http", protocol: "ANY"}, false},
	}
	for _, c := range cases {
		if got := coversDNS(c.p); got != c.want {
			t.Errorf("coversDNS(%+v) = %v", c.p, got)
		}
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/selector/
```

Expected: a build failure, `undefined: coversDNS`.

**Step 3: Write the implementation and delete the stubs.**

`internal/selector/analyze.go`:

```go
package selector

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/render"
)

// change is one rendered child of the change under check, parsed.
type change struct {
	child  *render.Child
	policy *policy
}

// analysis holds the state one Analyze call shares between its steps.
type analysis struct {
	eps       []endpoint
	after     []EndpointState
	all       []*policy // after the change: live minus replaced, plus primaries
	enforcing []*policy // all, minus live candidates
	cands     []change
	kubeDNS   []int // indexes of kube-dns endpoints
	peerCache map[*allowRule]peerSet
}

func (z *analysis) peers(a *allowRule) peerSet {
	if s, ok := z.peerCache[a]; ok {
		return s
	}
	s := a.peers.resolve(z.eps)
	z.peerCache[a] = s
	return s
}

func defaultDeny(s EndpointState, d int) bool {
	if d == 0 {
		return s.IngressDefaultDeny
	}
	return s.EgressDefaultDeny
}

func policyKey(p *policy) string { return p.kind + "/" + p.namespace + "/" + p.name }

func objectKey(o *unstructured.Unstructured) string {
	return o.GetKind() + "/" + o.GetNamespace() + "/" + o.GetName()
}

func finding(code findings.Code, o *unstructured.Unstructured, detail string) findings.Finding {
	return findings.New(code, findings.Observed{Kind: o.GetKind(), Namespace: o.GetNamespace(), Name: o.GetName(), Detail: detail})
}

// Analyze computes before and after states, flips, widening, L7 bypass and
// findings for one change (design §1 principle 5, §6 `check`).
//
//   - Before counts in.Live. After counts in.Live minus in.Replace (matched by
//     kind, namespace and name) plus the primaries in in.Add. Candidates never
//     count toward default-deny: Nomothetes renders them non-enforcing.
//   - Flips compare Before and After. Each primary that turns endpoints
//     default-deny gets CNP-001; CNP-007 when it does so through deny rules
//     only; CNP-002 when an egress flip leaves no DNS allow.
//   - Widening lists endpoint-directions that are default-deny after the
//     change where a candidate allows something (CNP-011).
//   - L7Bypass lists endpoint-direction-ports where a candidate's L4-only,
//     DNS "*" or L3-only allow overlaps the peers of an enforcing policy's L7
//     rules on a default-deny endpoint (CNP-009). Peer overlap is computed
//     from CiliumEndpoint identities; peers outside them always overlap.
//   - Static findings: CNP-003 (protected target), CNP-012 (a candidate while
//     enable-non-default-deny-policies is off), CNP-008 (toFQDNs with no L7
//     DNS rule on the endpoint), SPEC-002 (a child the agent would refuse).
//   - TieredPoliciesPresent gives EVAL-001 and no evaluation.
//
// Findings name the child object (kind, namespace, name); the CLI maps them to
// the policy file. Analyze returns an error only for malformed input, such as
// a nil child or an object of another kind in in.Live.
func Analyze(in AnalyzeInput) (*Analysis, error) {
	out := &Analysis{Before: []EndpointState{}, After: []EndpointState{}}
	var prims, cands []change
	for _, c := range in.Add {
		if c == nil || c.Object == nil {
			return nil, errors.New("selector: AnalyzeInput.Add holds a nil child")
		}
		p, err := parsePolicy(c.Object, in.Config)
		if err != nil {
			out.Findings = append(out.Findings, finding(findings.SPEC002, c.Object, "Cilium would refuse this policy: "+err.Error()))
			continue
		}
		switch c.Role {
		case v1alpha1.RolePrimary:
			prims = append(prims, change{child: c, policy: p})
		case v1alpha1.RoleCandidate:
			cands = append(cands, change{child: c, policy: p})
		}
	}
	changes := append(slices.Clone(prims), cands...)
	out.Findings = append(out.Findings, protectedFindings(changes, in.ProtectedNamespaces)...)
	if !in.Config.NonDefaultDenyPolicies {
		for _, c := range cands {
			out.Findings = append(out.Findings, finding(findings.CNP012, c.child.Object, "enable-non-default-deny-policies is not true, so this candidate would enforce; the operator does not write it and deletes an existing one (ShadowUnsafe)"))
		}
	}
	if in.TieredPoliciesPresent {
		out.Findings = append(out.Findings, findings.New(findings.EVAL001, findings.Observed{}))
		return out, nil
	}

	live, nps, err := parseLive(in.Live, in.Config)
	if err != nil {
		return nil, err
	}
	replaced := map[string]bool{}
	for _, o := range in.Replace {
		replaced[objectKey(o)] = true
	}
	z := &analysis{eps: parseEndpoints(in.Endpoints), cands: cands, peerCache: map[*allowRule]peerSet{}}
	for _, p := range live {
		if !replaced[policyKey(p)] {
			z.all = append(z.all, p)
		}
	}
	for _, c := range prims {
		z.all = append(z.all, c.policy)
	}
	for _, p := range z.all {
		if !p.candidate {
			z.enforcing = append(z.enforcing, p)
		}
	}
	for i, e := range z.eps {
		if v, ok := lookup(e.labels, label{source: sourceK8s, key: "k8s-app"}); ok && v == "kube-dns" {
			z.kubeDNS = append(z.kubeDNS, i)
		}
	}
	out.Before = evaluate(live, nps, z.eps)
	out.After = evaluate(z.all, nps, z.eps)
	z.after = out.After

	out.Flips = flips(out.Before, out.After)
	out.Findings = append(out.Findings, z.flipFindings(prims, out.Before)...)
	return out, nil
}

// flips lists every endpoint-direction whose default-deny differs.
func flips(before, after []EndpointState) []Flip {
	var out []Flip
	for i := range before {
		for d, dir := range directions {
			if b, a := defaultDeny(before[i], d), defaultDeny(after[i], d); b != a {
				out = append(out, Flip{Endpoint: after[i].Endpoint, Direction: dir, Before: b, After: a})
			}
		}
	}
	slices.SortStableFunc(out, func(x, y Flip) int {
		return cmp.Or(cmp.Compare(x.Endpoint.Namespace, y.Endpoint.Namespace), cmp.Compare(x.Endpoint.Name, y.Endpoint.Name),
			cmp.Compare(dirOrder(x.Direction), dirOrder(y.Direction)))
	})
	return out
}

func dirOrder(d Direction) int {
	if d == Ingress {
		return 0
	}
	return 1
}

// flipFindings returns CNP-001, CNP-007 and CNP-002 for each primary that
// turns endpoint-directions default-deny.
func (z *analysis) flipFindings(prims []change, before []EndpointState) []findings.Finding {
	var out []findings.Finding
	for _, c := range prims {
		var n [2]int
		denyOnly, noDNS := 0, 0
		for i, e := range z.eps {
			for d := range directions {
				if defaultDeny(before[i], d) || !defaultDeny(z.after[i], d) {
					continue
				}
				caused, allDenyOnly := false, true
				for _, r := range c.policy.rules {
					if r.selects(e) && r.dirs[d].defaultDeny {
						caused = true
						allDenyOnly = allDenyOnly && r.dirs[d].denyOnly
					}
				}
				if !caused {
					continue
				}
				n[d]++
				if allDenyOnly {
					denyOnly++
				}
				if d == 1 && !z.dnsAllowed(i) {
					noDNS++
				}
			}
		}
		o := c.child.Object
		if n[0]+n[1] > 0 {
			out = append(out, finding(findings.CNP001, o, fmt.Sprintf("%d endpoint-directions turn default-deny (ingress %d, egress %d)", n[0]+n[1], n[0], n[1])))
		}
		if denyOnly > 0 {
			out = append(out, finding(findings.CNP007, o, fmt.Sprintf("%d endpoint-directions turn default-deny through deny rules only", denyOnly)))
		}
		if noDNS > 0 {
			out = append(out, finding(findings.CNP002, o, fmt.Sprintf("%d endpoints turn egress default-deny with no DNS allow", noDNS)))
		}
	}
	return out
}

// portsOf returns pr's ports, or every port when the entry lists none.
func portsOf(pr portRule) []portProto {
	if len(pr.ports) == 0 {
		return []portProto{everyPort}
	}
	return pr.ports
}

// coversDNS reports whether p allows DNS over UDP. A named port counts only
// when its name contains "dns".
func coversDNS(p portProto) bool {
	if p.protocol != "UDP" && p.protocol != "ANY" {
		return false
	}
	lo, hi, ok := p.portRange()
	if !ok {
		return strings.Contains(strings.ToLower(p.port), "dns")
	}
	return lo <= 53 && 53 <= hi
}

// dnsAllowed reports whether an enforcing policy lets endpoint i send DNS:
// an egress allow to kube-dns (or to peers check cannot rule out) on UDP 53,
// or an L3-only allow to them.
func (z *analysis) dnsAllowed(i int) bool {
	for _, p := range z.enforcing {
		for _, r := range p.rules {
			if !r.selects(z.eps[i]) {
				continue
			}
			for _, a := range r.dirs[1].allows {
				ps := z.peers(a)
				reachesDNS := ps.all || ps.external || len(z.kubeDNS) == 0 ||
					slices.ContainsFunc(z.kubeDNS, func(k int) bool { return ps.eps[k] })
				if !reachesDNS {
					continue
				}
				if a.l3Only {
					return true
				}
				for _, pr := range a.ports {
					if slices.ContainsFunc(portsOf(pr), coversDNS) {
						return true
					}
				}
			}
		}
	}
	return false
}

// protectedFindings returns CNP-003 for each child that targets a protected
// namespace: a CNP in one, or a CCNP whose selector does not exclude every
// protected namespace.
func protectedFindings(changes []change, protected []string) []findings.Finding {
	var out []findings.Finding
	for _, c := range changes {
		if detail, ok := protectedTarget(c.policy, protected); ok {
			out = append(out, finding(findings.CNP003, c.child.Object, detail))
		}
	}
	return out
}

func protectedTarget(p *policy, protected []string) (string, bool) {
	if p.kind == kindCNP {
		if slices.Contains(protected, p.namespace) {
			return "namespace " + p.namespace + " is protected", true
		}
		return "", false
	}
	for _, r := range p.rules {
		if r.node {
			continue
		}
		for _, ns := range protected {
			if !excludesNamespace(r.subject, ns) {
				return "the selector does not exclude protected namespace " + ns, true
			}
		}
	}
	return "", false
}

// excludesNamespace reports whether reqs can never select a pod in namespace
// ns: some requirement on the namespace label, or on the
// kubernetes.io/metadata.name namespace label, rules it out.
func excludesNamespace(reqs []requirement, ns string) bool {
	for _, r := range reqs {
		k := keyLabel(r.key)
		if k.source != sourceK8s && k.source != sourceAny {
			continue
		}
		if k.key != "io.kubernetes.pod.namespace" && k.key != "io.cilium.k8s.namespace.labels.kubernetes.io/metadata.name" {
			continue
		}
		switch r.op {
		case opIn:
			if !slices.Contains(r.values, ns) {
				return true
			}
		case opNotIn:
			if slices.Contains(r.values, ns) {
				return true
			}
		case opDoesNotExist:
			return true
		}
	}
	return false
}
```

```bash
git rm internal/selector/stub.go internal/selector/stub_test.go
```

Expected: two `rm` lines.

**Step 4: Run it and watch it pass.**

```bash
go test ./internal/selector/ ./internal/cli/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/selector` and `ok  	github.com/nomothetes/nomothetes/internal/cli`. (`internal/cli` still compiles: `stub_check.go` uses only the selector types.)

**Step 5: Commit.** `git rm` already staged the deletions.

```bash
gofmt -l internal/selector
make lint
git add internal/selector/analyze.go internal/selector/analyze_test.go
git commit -F - <<'EOF'
feat(selector): analyze flips and static findings

Analyze computes before and after default-deny, flips with CNP-001,
CNP-002 and CNP-007, and the static CNP-003, CNP-012, SPEC-002 and
EVAL-001 findings. The selector stubs are gone.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

Expected: `gofmt -l` prints nothing, and `make lint` ends with `0 issues.`

### M0.06-T10: Candidate widening

A candidate has `enableDefaultDeny: false`, so it never flips an endpoint. But on an endpoint direction that is already default-deny after the change, every allow the candidate makes applies at once (design §1 principle 5). `widening` lists those endpoint directions, and `wideningFindings` adds one CNP-011 per candidate (consent `widening`). An allow entry that allows nothing (T6) is not widening, so the `nmt-visibility` candidate (`ingress: [{}]`, `egress: [{}]`) stays side-effect free.

**Files:**
- Create: `internal/selector/widening.go`
- Modify: `internal/selector/analyze.go`
- Test: `internal/selector/widening_test.go`

**Step 1: Write the failing test.**

`internal/selector/widening_test.go`:

```go
package selector

import (
	"slices"
	"testing"

	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/render"
)

func TestAnalyzeCandidateWidening(t *testing.T) {
	live := cnp(t, "shop", "api", apiIngressFromWeb)
	cand := candidate(t, "shop", "api-nmt-c0a1b2c",
		`{endpointSelector: {matchLabels: {app: api}}, ingress: [{fromEndpoints: [{matchLabels: {app: db}}]}]}`)
	a := mustAnalyze(t, AnalyzeInput{Live: liveOf(live), Add: []*render.Child{cand}})
	if len(a.Flips) != 0 {
		t.Fatalf("a candidate flips nothing: %q", flipStrings(a.Flips))
	}
	if len(a.Widening) != 1 || a.Widening[0].Endpoint.Name != "api-1" || a.Widening[0].Direction != Ingress || a.Widening[0].Candidate != "api-nmt-c0a1b2c" {
		t.Fatalf("widening = %+v", a.Widening)
	}
	if got := findingCodes(a); !slices.Equal(got, []findings.Code{findings.CNP011}) {
		t.Fatalf("findings = %v", got)
	}
}

func TestAnalyzeCandidateOnAllowAllEndpointIsNotWidening(t *testing.T) {
	cand := candidate(t, "shop", "web-nmt-c0a1b2c",
		`{endpointSelector: {matchLabels: {app: web}}, ingress: [{fromEndpoints: [{matchLabels: {app: db}}]}]}`)
	a := mustAnalyze(t, AnalyzeInput{Add: []*render.Child{cand}})
	if len(a.Widening) != 0 || len(a.Findings) != 0 {
		t.Fatalf("widening %+v findings %v", a.Widening, findingCodes(a))
	}
}

func TestAnalyzeVisibilityCandidateAllowsNothing(t *testing.T) {
	live := cnp(t, "shop", "api", apiIngressFromWeb)
	vis := candidate(t, "shop", "nmt-visibility-nmt-c0a1b2c", `{endpointSelector: {}, ingress: [{}], egress: [{}]}`)
	a := mustAnalyze(t, AnalyzeInput{Live: liveOf(live), Add: []*render.Child{vis}})
	if len(a.Widening) != 0 || len(a.L7Bypass) != 0 || len(a.Flips) != 0 {
		t.Fatalf("visibility must be side-effect free: %+v %+v %+v", a.Widening, a.L7Bypass, a.Flips)
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/selector/
```

Expected: `FAIL`, with `--- FAIL: TestAnalyzeCandidateWidening` and `widening = []`.

**Step 3: Write the implementation.**

`internal/selector/widening.go`:

```go
package selector

import (
	"cmp"
	"fmt"
	"slices"

	"github.com/nomothetes/nomothetes/internal/findings"
)

// widening lists endpoint-directions that are default-deny after the change
// where a candidate allows something.
func (z *analysis) widening() []Widening {
	var out []Widening
	for _, c := range z.cands {
		for i, e := range z.eps {
			for d, dir := range directions {
				if !defaultDeny(z.after[i], d) {
					continue
				}
				if slices.ContainsFunc(c.policy.rules, func(r *rule) bool { return r.selects(e) && len(r.dirs[d].allows) > 0 }) {
					out = append(out, Widening{Endpoint: e.Endpoint, Direction: dir, Candidate: c.policy.name})
				}
			}
		}
	}
	slices.SortStableFunc(out, func(x, y Widening) int {
		return cmp.Or(cmp.Compare(x.Candidate, y.Candidate), cmp.Compare(x.Endpoint.Namespace, y.Endpoint.Namespace),
			cmp.Compare(x.Endpoint.Name, y.Endpoint.Name), cmp.Compare(dirOrder(x.Direction), dirOrder(y.Direction)))
	})
	return out
}

// wideningFindings returns one CNP-011 per candidate that has widening entries.
func (z *analysis) wideningFindings(ws []Widening) []findings.Finding {
	var out []findings.Finding
	for _, c := range z.cands {
		n := 0
		for _, w := range ws {
			if w.Candidate == c.policy.name {
				n++
			}
		}
		if n > 0 {
			out = append(out, finding(findings.CNP011, c.child.Object, fmt.Sprintf("%d endpoint-directions are already default-deny", n)))
		}
	}
	return out
}
```

In `internal/selector/analyze.go`, find the last lines of `Analyze`:

```go
	out.Findings = append(out.Findings, z.flipFindings(prims, out.Before)...)
	return out, nil
}
```

and replace them with:

```go
	out.Findings = append(out.Findings, z.flipFindings(prims, out.Before)...)
	out.Widening = z.widening()
	out.Findings = append(out.Findings, z.wideningFindings(out.Widening)...)
	return out, nil
}
```

**Step 4: Run it and watch it pass.**

```bash
go test ./internal/selector/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/selector`.

**Step 5: Commit.**

```bash
gofmt -l internal/selector
make lint
git add internal/selector/widening.go internal/selector/widening_test.go internal/selector/analyze.go
git commit -F - <<'EOF'
feat(selector): report candidate widening (CNP-011)

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

Expected: `gofmt -l` prints nothing, and `make lint` ends with `0 issues.`

### M0.06-T11: L7 bypass

An enforcing policy can filter at L7: HTTP methods and paths, DNS names, Kafka topics. If the candidate adds an allow on the same port for the same peers without L7 rules, Cilium merges the two and the L7 filter stops filtering for as long as the candidate exists (design §1 principle 5).

DESIGN DEVIATION: design §1 and §6 describe l7-bypass as "an L4-only or DNS-`*` rule on a port where an enforcing policy has L7 rules", reported as endpoint-port pairs. Verified Cilium behaviour makes it narrower in one way and wider in two:

- **Only default-deny endpoint directions.** Since 1.18.0 the agent adds an L7 allow-all wherever the endpoint direction is not default-deny, so L7 rules do not filter there and there is nothing to bypass.
- **Peer overlap decides, not only the port.** For the same selector, the L7 sets merge with a wildcard; across selectors, the identities both select are unfiltered (Cilium 1.20 NPDS). So an entry is reported when the candidate's peers and the enforcing rule's peers overlap (T8).
- **L3-only allows count.** Whether an allow without `toPorts` also bypasses L7 on that port is not verified. Until a kind test settles it (see the M0.09 note), it counts.

Each entry is one endpoint, direction, port and protocol (the M0.01 `L7Bypass` type). The port and protocol are the enforcing L7 rule's, or the candidate's where the L7 rule says "every port" or `ANY`. Candidate HTTP rules on a port where the enforcing policy also has HTTP rules combine and are reported as widening, not bypass. Live candidates of other policies are not enforcing (T6), so their L7 rules never count.

**Files:**
- Create: `internal/selector/l7.go`
- Modify: `internal/selector/analyze.go`
- Test: `internal/selector/l7_test.go`

**Step 1: Write the failing test.** Each row pairs one enforcing policy with one candidate on `app=api` and lists the expected entries.

`internal/selector/l7_test.go`:

```go
package selector

import (
	"slices"
	"strconv"
	"testing"

	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/render"
)

func TestAnalyzeL7Bypass(t *testing.T) {
	cases := []struct {
		name string
		live string // spec of the enforcing policy on app=api
		cand string // spec of the candidate
		want []string
	}{
		{"L4-only on the HTTP port from the same peers", apiHTTPFromWeb,
			`{endpointSelector: {matchLabels: {app: api}}, ingress: [{fromEndpoints: [{matchLabels: {app: web}}], toPorts: [{ports: [{port: "80", protocol: TCP}]}]}]}`,
			[]string{"shop/api-1 ingress 80/TCP"}},
		{"L3-only from the same peers", apiHTTPFromWeb,
			`{endpointSelector: {matchLabels: {app: api}}, ingress: [{fromEndpoints: [{matchLabels: {app: web}}]}]}`,
			[]string{"shop/api-1 ingress 80/TCP"}},
		{"every peer on every port", apiHTTPFromWeb,
			`{endpointSelector: {matchLabels: {app: api}}, ingress: [{toPorts: [{ports: [{port: "0"}]}]}]}`,
			[]string{"shop/api-1 ingress 80/TCP"}},
		{"other peers do not bypass", apiHTTPFromWeb,
			`{endpointSelector: {matchLabels: {app: api}}, ingress: [{fromEndpoints: [{matchLabels: {app: db}}], toPorts: [{ports: [{port: "80", protocol: TCP}]}]}]}`,
			nil},
		{"another port does not bypass", apiHTTPFromWeb,
			`{endpointSelector: {matchLabels: {app: api}}, ingress: [{fromEndpoints: [{matchLabels: {app: web}}], toPorts: [{ports: [{port: "81", protocol: TCP}]}]}]}`,
			nil},
		{"HTTP rules combine and do not bypass", apiHTTPFromWeb,
			`{endpointSelector: {matchLabels: {app: api}}, ingress: [{fromEndpoints: [{matchLabels: {app: web}}], toPorts: [{ports: [{port: "80", protocol: TCP}], rules: {http: [{method: POST}]}}]}]}`,
			nil},
		{"no bypass where the endpoint is not default-deny",
			`{endpointSelector: {matchLabels: {app: api}}, enableDefaultDeny: {ingress: false}, ingress: [{fromEndpoints: [{matchLabels: {app: web}}], toPorts: [{ports: [{port: "80", protocol: TCP}], rules: {http: [{method: GET}]}}]}]}`,
			`{endpointSelector: {matchLabels: {app: api}}, ingress: [{fromEndpoints: [{matchLabels: {app: web}}], toPorts: [{ports: [{port: "80", protocol: TCP}]}]}]}`,
			nil},
		{"DNS star bypasses DNS filtering",
			`{endpointSelector: {matchLabels: {app: api}}, egress: [{toEndpoints: [{matchLabels: {k8s-app: kube-dns, io.kubernetes.pod.namespace: kube-system}}], toPorts: [{ports: [{port: "53", protocol: ANY}], rules: {dns: [{matchName: example.com}]}}]}]}`,
			`{endpointSelector: {matchLabels: {app: api}}, egress: [{toEndpoints: [{matchLabels: {k8s-app: kube-dns, io.kubernetes.pod.namespace: kube-system}}], toPorts: [{ports: [{port: "53", protocol: UDP}], rules: {dns: [{matchPattern: "*"}]}}]}]}`,
			[]string{"shop/api-1 egress 53/UDP"}},
		{"FQDN peers overlap other external peers",
			`{endpointSelector: {matchLabels: {app: api}}, egress: [{toFQDNs: [{matchName: api.example.com}], toPorts: [{ports: [{port: "443", protocol: TCP}], rules: {http: [{method: GET}]}}]}]}`,
			`{endpointSelector: {matchLabels: {app: api}}, egress: [{toCIDR: [192.0.2.0/24], toPorts: [{ports: [{port: "443", protocol: TCP}]}]}]}`,
			[]string{"shop/api-1 egress 443/TCP"}},
	}
	for _, c := range cases {
		a := mustAnalyze(t, AnalyzeInput{
			Live: liveOf(cnp(t, "shop", "api", c.live)),
			Add:  []*render.Child{candidate(t, "shop", "api-nmt-c0a1b2c", c.cand)},
		})
		var got []string
		for _, b := range a.L7Bypass {
			got = append(got, b.Endpoint.Namespace+"/"+b.Endpoint.Name+" "+string(b.Direction)+" "+strconv.Itoa(int(b.Port))+"/"+b.Protocol)
			if b.Candidate != "api-nmt-c0a1b2c" {
				t.Errorf("%s: candidate = %q", c.name, b.Candidate)
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: L7Bypass = %q, want %q", c.name, got, c.want)
		}
		if has := slices.Contains(findingCodes(a), findings.CNP009); has != (len(c.want) > 0) {
			t.Errorf("%s: CNP-009 present = %v", c.name, has)
		}
	}
}

func TestAnalyzeLiveCandidatesDoNotFilter(t *testing.T) {
	// Another policy's live candidate with HTTP rules is not an enforcing L7 filter.
	other := candidate(t, "shop", "other-nmt-c111111", apiHTTPFromWeb).Object
	enforcing := cnp(t, "shop", "api", apiIngressFromWeb)
	a := mustAnalyze(t, AnalyzeInput{
		Live: liveOf(enforcing, other),
		Add: []*render.Child{candidate(t, "shop", "api-nmt-c0a1b2c",
			`{endpointSelector: {matchLabels: {app: api}}, ingress: [{fromEndpoints: [{matchLabels: {app: web}}], toPorts: [{ports: [{port: "80", protocol: TCP}]}]}]}`)},
	})
	if len(a.L7Bypass) != 0 {
		t.Fatalf("L7Bypass = %+v", a.L7Bypass)
	}
}

func TestPortNumber(t *testing.T) {
	cases := map[portProto]int32{
		{port: "8080", endPort: 8090}: 8080,
		everyPort:                     0,
		{port: "http"}:                0,
	}
	for p, want := range cases {
		if got := p.number(); got != want {
			t.Errorf("%+v.number() = %d, want %d", p, got, want)
		}
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/selector/
```

Expected: a build failure, `p.number undefined (type portProto has no field or method number)`.

**Step 3: Write the implementation.**

`internal/selector/l7.go`:

```go
package selector

import (
	"cmp"
	"fmt"
	"slices"

	"github.com/nomothetes/nomothetes/internal/findings"
)

// number returns the port of p for reports: the first port of a range, or 0
// for every port or a named port.
func (p portProto) number() int32 {
	lo, _, ok := p.portRange()
	if !ok || p.port == "" || p.port == "0" {
		return 0
	}
	return int32(lo)
}

// bypassPorts returns the ports on which a candidate allow switches L7 off:
// every port for an L3-only allow, and the ports of L4-only and DNS "*" entries.
func bypassPorts(a *allowRule) []portProto {
	if a.l3Only {
		return []portProto{everyPort}
	}
	var out []portProto
	for _, pr := range a.ports {
		if pr.l7 == l7None || pr.l7 == l7DNSAll {
			out = append(out, portsOf(pr)...)
		}
	}
	return out
}

// portKey is a reported port and protocol.
type portKey struct {
	port  int32
	proto string
}

// bypassed returns the ports where candidate allow ac overlaps an L7 filter of
// enforcing allow ae. It reports the filter's port and protocol, or the
// candidate's where the filter's is "every" (0) or ANY.
func bypassed(ac, ae *allowRule) []portKey {
	var out []portKey
	for _, pr := range ae.ports {
		if pr.l7 != l7Filter {
			continue
		}
		for _, pe := range portsOf(pr) {
			for _, pc := range bypassPorts(ac) {
				if !pc.overlaps(pe) {
					continue
				}
				k := portKey{port: pe.number(), proto: pe.protocol}
				if k.port == 0 {
					k.port = pc.number()
				}
				if k.proto == "ANY" {
					k.proto = pc.protocol
				}
				out = append(out, k)
			}
		}
	}
	return out
}

// l7Filters returns the enforcing allows on endpoint i, direction d, that
// carry L7 filters.
func (z *analysis) l7Filters(i, d int) []*allowRule {
	var out []*allowRule
	for _, p := range z.enforcing {
		for _, r := range p.rules {
			if !r.selects(z.eps[i]) {
				continue
			}
			for _, a := range r.dirs[d].allows {
				if slices.ContainsFunc(a.ports, func(pr portRule) bool { return pr.l7 == l7Filter }) {
					out = append(out, a)
				}
			}
		}
	}
	return out
}

// l7Bypass lists endpoint-direction-ports where a candidate's allow switches
// off an enforcing policy's L7 filtering. L7 filters only on default-deny
// endpoint-directions: since Cilium 1.18 the agent adds an L7 allow-all
// elsewhere. The candidate allow and the L7 rule must overlap on port and on
// peers (verified Cilium behaviour: for the same selector the L7 sets merge
// with a wildcard; across selectors, overlapping identities are unfiltered).
func (z *analysis) l7Bypass() []L7Bypass {
	type key struct {
		i, d int
		portKey
		cand string
	}
	seen := map[key]bool{}
	var out []L7Bypass
	for _, c := range z.cands {
		for _, rc := range c.policy.rules {
			for i, e := range z.eps {
				if !rc.selects(e) {
					continue
				}
				for d, dir := range directions {
					if !defaultDeny(z.after[i], d) || len(rc.dirs[d].allows) == 0 {
						continue
					}
					filters := z.l7Filters(i, d)
					for _, ac := range rc.dirs[d].allows {
						for _, ae := range filters {
							if !z.peers(ac).overlaps(z.peers(ae)) {
								continue
							}
							for _, pk := range bypassed(ac, ae) {
								k := key{i: i, d: d, portKey: pk, cand: c.policy.name}
								if seen[k] {
									continue
								}
								seen[k] = true
								out = append(out, L7Bypass{Endpoint: e.Endpoint, Direction: dir, Port: pk.port, Protocol: pk.proto, Candidate: c.policy.name})
							}
						}
					}
				}
			}
		}
	}
	slices.SortStableFunc(out, func(x, y L7Bypass) int {
		return cmp.Or(cmp.Compare(x.Candidate, y.Candidate), cmp.Compare(x.Endpoint.Namespace, y.Endpoint.Namespace),
			cmp.Compare(x.Endpoint.Name, y.Endpoint.Name), cmp.Compare(dirOrder(x.Direction), dirOrder(y.Direction)),
			cmp.Compare(x.Port, y.Port), cmp.Compare(x.Protocol, y.Protocol))
	})
	return out
}

// bypassFindings returns one CNP-009 per candidate that has L7 bypass entries.
func (z *analysis) bypassFindings(bs []L7Bypass) []findings.Finding {
	var out []findings.Finding
	for _, c := range z.cands {
		n := 0
		for _, b := range bs {
			if b.Candidate == c.policy.name {
				n++
			}
		}
		if n > 0 {
			out = append(out, finding(findings.CNP009, c.child.Object, fmt.Sprintf("%d endpoint-ports lose L7 filtering", n)))
		}
	}
	return out
}
```

In `internal/selector/analyze.go`, find:

```go
	out.Findings = append(out.Findings, z.wideningFindings(out.Widening)...)
	return out, nil
}
```

and replace it with:

```go
	out.Findings = append(out.Findings, z.wideningFindings(out.Widening)...)
	out.L7Bypass = z.l7Bypass()
	out.Findings = append(out.Findings, z.bypassFindings(out.L7Bypass)...)
	return out, nil
}
```

**Step 4: Run it and watch it pass.**

```bash
go test ./internal/selector/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/selector`.

**Step 5: Commit.**

```bash
gofmt -l internal/selector
make lint
git add internal/selector/l7.go internal/selector/l7_test.go internal/selector/analyze.go
git commit -F - <<'EOF'
feat(selector): report L7 bypass (CNP-009)

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

Expected: `gofmt -l` prints nothing, and `make lint` ends with `0 issues.`

### M0.06-T12: `toFQDNs` without a DNS rule

`toFQDNs` learns addresses only through Cilium's DNS proxy, and the proxy runs for an endpoint only when some policy gives it an L7 DNS rule. Without one, the FQDN allow never matches (CNP-008). `fqdnFindings` checks, for every child that uses `toFQDNs`, each endpoint it selects: some policy after the change, or one of the change's candidates, must carry an egress DNS rule (any DNS rule, `matchPattern: "*"` included) on that endpoint. The finding counts the endpoints that lack one. Lint (M0.05) checks the same thing statically, within one file; `check` sees the other policies on the endpoint.

**Files:**
- Create: `internal/selector/fqdn.go`
- Modify: `internal/selector/analyze.go`
- Test: `internal/selector/fqdn_test.go`

**Step 1: Write the failing test.**

`internal/selector/fqdn_test.go`:

```go
package selector

import (
	"slices"
	"testing"

	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/render"
)

func TestAnalyzeFQDNNeedsDNSRule(t *testing.T) {
	without := `{endpointSelector: {matchLabels: {app: api}}, egress: [{toFQDNs: [{matchName: example.com}], toPorts: [{ports: [{port: "443", protocol: TCP}]}]}]}`
	with := `{endpointSelector: {matchLabels: {app: api}}, egress: [{toFQDNs: [{matchName: example.com}], toPorts: [{ports: [{port: "443", protocol: TCP}]}]}, {toEndpoints: [{matchLabels: {k8s-app: kube-dns, io.kubernetes.pod.namespace: kube-system}}], toPorts: [{ports: [{port: "53", protocol: ANY}], rules: {dns: [{matchPattern: "*"}]}}]}]}`
	a := mustAnalyze(t, AnalyzeInput{Add: []*render.Child{primary(t, "shop", "api", without)}})
	if !slices.Contains(findingCodes(a), findings.CNP008) {
		t.Fatalf("findings = %v, want CNP-008", findingCodes(a))
	}
	a = mustAnalyze(t, AnalyzeInput{Add: []*render.Child{primary(t, "shop", "api", with)}})
	if slices.Contains(findingCodes(a), findings.CNP008) {
		t.Fatalf("findings = %v, want no CNP-008", findingCodes(a))
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/selector/
```

Expected: `FAIL`, with `--- FAIL: TestAnalyzeFQDNNeedsDNSRule` and `findings = [CNP-001 CNP-002], want CNP-008`.

**Step 3: Write the implementation.**

`internal/selector/fqdn.go`:

```go
package selector

import (
	"fmt"
	"slices"

	"github.com/nomothetes/nomothetes/internal/findings"
)

// fqdnFindings returns CNP-008 for each child with toFQDNs on endpoints where
// no policy, the change's own candidates included, has an L7 DNS rule. The
// DNS proxy learns FQDN addresses only from such a rule.
func (z *analysis) fqdnFindings(changes []change) []findings.Finding {
	withCands := slices.Clone(z.all)
	for _, c := range z.cands {
		withCands = append(withCands, c.policy)
	}
	var out []findings.Finding
	for _, c := range changes {
		missing := 0
		for i, e := range z.eps {
			usesFQDN := slices.ContainsFunc(c.policy.rules, func(r *rule) bool {
				return r.selects(e) && slices.ContainsFunc(r.dirs[1].allows, func(a *allowRule) bool { return a.fqdn })
			})
			if usesFQDN && !hasDNSRule(withCands, z.eps[i]) {
				missing++
			}
		}
		if missing > 0 {
			out = append(out, finding(findings.CNP008, c.child.Object, fmt.Sprintf("%d endpoints have no L7 DNS rule", missing)))
		}
	}
	return out
}

func hasDNSRule(ps []*policy, e endpoint) bool {
	for _, p := range ps {
		for _, r := range p.rules {
			if !r.selects(e) {
				continue
			}
			for _, a := range r.dirs[1].allows {
				if slices.ContainsFunc(a.ports, func(pr portRule) bool { return pr.dns }) {
					return true
				}
			}
		}
	}
	return false
}
```

In `internal/selector/analyze.go`, find:

```go
	out.Findings = append(out.Findings, z.bypassFindings(out.L7Bypass)...)
	return out, nil
}
```

and replace it with:

```go
	out.Findings = append(out.Findings, z.bypassFindings(out.L7Bypass)...)
	out.Findings = append(out.Findings, z.fqdnFindings(changes)...)
	return out, nil
}
```

**Step 4: Run it and watch it pass.**

```bash
go test ./internal/selector/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/selector`.

Check that every contract function survived with its M0.01 signature:

```bash
go doc ./internal/selector | grep -E "^func|^    func"
```

Expected: exactly these lines (`go doc` shortens long parameter lists to `...`):

```text
func Matches(endpointSelector map[string]any, policyNamespace string, cfg Config, ...) (bool, error)
    func Analyze(in AnalyzeInput) (*Analysis, error)
    func ConfigFromInfo(c nomoinfo.CiliumConfig, ciliumMinor int) (Config, []findings.Finding)
    func EndpointFromCEP(cep *unstructured.Unstructured) (Endpoint, error)
    func Evaluate(p Policies, cfg Config, eps []Endpoint) ([]EndpointState, error)
    func Explain(endpointSelector map[string]any, policyNamespace string, cfg Config, ...) (Explanation, error)
```

**Step 5: Commit.**

```bash
gofmt -l internal/selector
make lint
git add internal/selector/fqdn.go internal/selector/fqdn_test.go internal/selector/analyze.go
git commit -F - <<'EOF'
feat(selector): report toFQDNs without a DNS rule (CNP-008)

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

Expected: `gofmt -l` prints nothing, and `make lint` ends with `0 issues.`

### M0.06-T13: `runCheck`: read the cluster, render, analyze

`runCheck` is the shared entry point that `check` (T14) and `plan` (M0.07) call. It only reads, with the caller's read-only credential:

1. **nomothetes-info** from `a.OperatorNamespace`. Not found, or stale (older than `nomoinfo.MaxAge`), is EVAL-004. A ConfigMap that `nomoinfo.FromConfigMap` cannot read is an environment error (exit 4), never EVAL-004 (owner decision of 2026-12-03). Another schema is CLI/operator skew outside N and N−1, which design §10 makes exit 4 and which no consent clears (design §16.3 item 4). Bad JSON, a missing `info.json` key or a known field of the wrong type is a fault to fix, not a gap in what `check` can see. Because `runCheck` returns an error and no finding, `plan` (M0.07) has nothing that `--accept inconclusive` could clear. Fields that a newer operator added are not an error: `FromConfigMap` ignores them (design §10 and §16.3 item 6, N and N−1 skew), and T17 pins both rules. Any other read error, such as a missing `nomothetes-view-info` binding, is an environment error (exit 4) too. With Info present, `selector.ConfigFromInfo` adds EVAL-003 or EVAL-004, and `disable-endpoint-crd: true` adds EVAL-002.
2. **Policies:** every CNP and CCNP through the dynamic client, every NetworkPolicy through the typed client (converted to unstructured with its kind set). A Cilium kind that is not served is an environment error: `check` needs Cilium.
3. **CiliumEndpoints**, sorted by namespace and name. Not served or forbidden is EVAL-002 (the catalogue: "disabled or unreadable"). Endpoints without an identity are skipped (T4).
4. **Tiered policies** (design §6: "reads discovery"): discovery lists the served versions of `policy.networking.k8s.io`, and each served AdminNetworkPolicy, BaselineAdminNetworkPolicy or ClusterNetworkPolicy resource gets one list with `limit=1`, at whatever version discovery reports. A kind that is not served is skipped. Any object sets `TieredPoliciesPresent` (EVAL-001 in `Analyze`). A served kind that cannot be listed, or a group version discovery cannot read, is EVAL-001 directly, because `check` cannot rule tiered policies out. Using discovery, not fixed versions, means a kind served at a version `check` has never seen still counts.
5. **Documents:** SPEC-001 for a document that does not parse. An MP or CMP renders as written, with the live object's uid: the candidate's `spec.log.value` carries the uid and its name comes from the content hash, so this makes candidate names match the operator's. An MP or CMP not yet in the cluster renders with no uid, so its candidate name is provisional (see Known limits). A raw `cilium.io/v2` CNP or CCNP renders as the `resource` of an MP or CMP with the same name. Every other document is skipped (lint reports it). An `InvalidSpec` from the renderer is SPEC-003. An MP or raw CNP without a namespace, a document without a name, or a CMP with a namespace is a usage error (exit 2), so the renderer never sees an owner it rejects.
6. **Replace:** for an MP or CMP, the live objects carrying its owner label; for any document with a primary, the live object with the primary's kind, namespace and name.
7. If any finding so far is inconclusive, no endpoint is evaluated (design principle 6), then `selector.Analyze` runs. CNP-013 (Cilium 1.20 or an unknown version) or CNP-014 (1.18, 1.19) is added for children with Kafka, `l7proto` or `l7` rules. Finally, findings that name a child are pointed at its document and duplicates are dropped.

DESIGN DEVIATION: design §6 refuses when "any ClusterNetworkPolicy or AdminNetworkPolicy exists". `check` also refuses on BaselineAdminNetworkPolicy (it is tiered too) and on any of the three kinds that is served but cannot be listed.

DESIGN DEVIATION (addition): design §6 does not say what FILE may hold. `check` also accepts raw `cilium.io/v2` CNP and CCNP documents, so a human or Claude can run `check` before `wrap`, as design §7's Write workflow needs ("run `wrap --as candidate` whenever `check` shows a flip").

All code lives in `cmd_check.go`, the file M0.01 assigned to this work package, and every identifier starts with `check` so it cannot collide with M0.07's files in the same package. The command itself stays a stub until T14.

Test design: every test runs against fake clients. `checkFixture` builds a `Kube` from a fake clientset (nomothetes-info, NetworkPolicies, and the discovery entries in `discovery`), a fake dynamic client (CEPs, CNPs, CCNPs, tiered objects) and a fake controller-runtime client (live MPs). The standard fixture serves ClusterNetworkPolicy with no objects, so every test also proves that a served but empty tiered kind does not refuse. The `errors` map makes a list call fail, to simulate a kind that is not served (NotFound) or not readable (Forbidden). `TestRunCheckCannotEvaluate` is the table of every "cannot evaluate" case; each must produce exactly one inconclusive finding, no flips and exit 3. Each must also be what `plan --accept inconclusive` clears (design §16.3 item 4): unconsented here, `findings.Cleared` once `findings.ApplyConsents` gives it `ConsentInconclusive`, and still exit 3. A new cannot-evaluate case added to the table is checked the same way. `TestRunCheckEnvironmentErrors` covers every read that must fail with an environment error (exit 4), not a finding: a Cilium kind not served, list calls that fail or are forbidden, and a nomothetes-info that `FromConfigMap` cannot read (not JSON, or another schema). T17 adds `TestRunCheckInfoSkew` for a nomothetes-info written by a newer operator or with another schema. `TestRunCheckUsageErrors` covers every document that must be a usage error.

**Files:**
- Modify: `internal/cli/cmd_check.go`
- Delete: `internal/cli/stub_check.go`
- Test: `internal/cli/cmd_check_test.go`

**Step 1: Write the failing test.**

`internal/cli/cmd_check_test.go`:

```go
package cli

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"sigs.k8s.io/controller-runtime/pkg/client"
	crfake "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/yaml"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/exitcode"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/kinds"
	"github.com/nomothetes/nomothetes/internal/manifest"
	"github.com/nomothetes/nomothetes/internal/nomoinfo"
)

var checkNow = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

// checkInfo returns a fresh nomothetes-info for a Helm-installed Cilium 1.20.
func checkInfo(edit func(*nomoinfo.Info)) *nomoinfo.Info {
	info := &nomoinfo.Info{
		Schema:              nomoinfo.Schema,
		UpdatedAt:           checkNow.Add(-time.Minute),
		OperatorVersion:     "v0.0.1",
		ClusterUID:          "cluster-uid",
		Guard:               nomoinfo.Guard{State: nomoinfo.GuardGuarded},
		ProtectedNamespaces: []string{"kube-system", "nomothetes-system"},
		Families:            []string{"ciliumNamespaced"},
		Cilium: nomoinfo.Cilium{Version: "1.20.5", Namespace: "kube-system", Config: nomoinfo.CiliumConfig{
			EnableNonDefaultDenyPolicies: "true",
			EnablePolicy:                 "default",
			PolicyDefaultLocalCluster:    "true",
			ClusterName:                  "default",
		}},
	}
	if edit != nil {
		edit(info)
	}
	return info
}

func checkInfoCM(t *testing.T, info *nomoinfo.Info) *corev1.ConfigMap {
	t.Helper()
	cm, err := info.ToConfigMap(v1alpha1.DefaultNamespace)
	if err != nil {
		t.Fatal(err)
	}
	return cm
}

func checkObj(t *testing.T, doc string) *unstructured.Unstructured {
	t.Helper()
	j, err := yaml.YAMLToJSON([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	u := &unstructured.Unstructured{}
	if err := u.UnmarshalJSON(j); err != nil {
		t.Fatal(err)
	}
	return u
}

func checkCEP(ns, name string, id int64, labels ...string) *unstructured.Unstructured {
	all := append([]string{"k8s:io.kubernetes.pod.namespace=" + ns, "k8s:io.cilium.k8s.policy.cluster=default"}, labels...)
	ls := make([]any, len(all))
	for i, l := range all {
		ls[i] = l
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v2", "kind": "CiliumEndpoint",
		"metadata": map[string]any{"namespace": ns, "name": name},
		"status":   map[string]any{"identity": map[string]any{"id": id, "labels": ls}},
	}}
}

// checkFixture describes the fake cluster a test runs against.
type checkFixture struct {
	core      []runtime.Object          // typed objects: the nomothetes-info ConfigMap, NetworkPolicies
	dynamic   []runtime.Object          // CiliumEndpoints, CNPs, CCNPs, tiered policies
	discovery []*metav1.APIResourceList // served network-policy-api kinds
	policies  []client.Object           // live ManagedPolicies
	errors    map[string]error          // list errors by resource name
}

func (f checkFixture) kube(t *testing.T) *Kube {
	t.Helper()
	scheme, err := Scheme()
	if err != nil {
		t.Fatal(err)
	}
	listKinds := map[schema.GroupVersionResource]string{
		checkCEPGVR:                                "CiliumEndpointList",
		kinds.CiliumNetworkPolicy.GVR():            "CiliumNetworkPolicyList",
		kinds.CiliumClusterwideNetworkPolicy.GVR(): "CiliumClusterwideNetworkPolicyList",
	}
	for _, rl := range f.discovery {
		gv, err := schema.ParseGroupVersion(rl.GroupVersion)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rl.APIResources {
			listKinds[gv.WithResource(r.Name)] = r.Kind + "List"
		}
	}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds, f.dynamic...)
	for resource, e := range f.errors {
		dyn.PrependReactor("list", resource, func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, e })
	}
	cs := k8sfake.NewClientset(f.core...)
	cs.Resources = f.discovery // what the fake discovery client serves
	return &Kube{
		Context:   "test-ctx",
		Server:    "https://127.0.0.1:6443",
		Client:    crfake.NewClientBuilder().WithScheme(scheme).WithObjects(f.policies...).Build(),
		Clientset: cs,
		Dynamic:   dyn,
		Warnings:  &WarningCollector{},
	}
}

// tieredServed is a discovery entry that serves one network-policy-api kind.
func tieredServed(version, resource, kind string) *metav1.APIResourceList {
	return &metav1.APIResourceList{
		GroupVersion: "policy.networking.k8s.io/" + version,
		APIResources: []metav1.APIResource{{Name: resource, Kind: kind}},
	}
}

// standardFixture is a cluster with nomothetes-info, two endpoints in shop,
// and ClusterNetworkPolicy served with no objects.
func standardFixture(t *testing.T) checkFixture {
	return checkFixture{
		core: []runtime.Object{checkInfoCM(t, checkInfo(nil))},
		dynamic: []runtime.Object{
			checkCEP("shop", "api-1", 1001, "k8s:app=api"),
			checkCEP("shop", "web-1", 1002, "k8s:app=web"),
		},
		discovery: []*metav1.APIResourceList{tieredServed("v1alpha2", "clusternetworkpolicies", "ClusterNetworkPolicy")},
	}
}

func checkDocs(t *testing.T, content string) ([]manifest.Document, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	docs, err := manifest.ReadPaths([]string{p})
	if err != nil {
		t.Fatal(err)
	}
	return docs, p
}

func testCheckApp() *App {
	a := NewApp(strings.NewReader(""), &strings.Builder{}, &strings.Builder{})
	a.Now = func() time.Time { return checkNow }
	return a
}

func checkCodes(fs []findings.Finding) []findings.Code {
	var out []findings.Code
	for _, f := range fs {
		out = append(out, f.Code)
	}
	slices.Sort(out)
	return out
}

const apiIngressMP = `apiVersion: policy.nomothetes.io/v1alpha1
kind: ManagedPolicy
metadata: {name: api-ingress, namespace: shop}
spec:
  resource:
    apiVersion: cilium.io/v2
    kind: CiliumNetworkPolicy
    metadata: {name: api-ingress}
    spec:
      endpointSelector: {matchLabels: {app: api}}
      ingress:
      - fromEndpoints: [{matchLabels: {app: web}}]
        toPorts: [{ports: [{port: "8080", protocol: TCP}]}]
`

func TestRunCheckFirstPolicy(t *testing.T) {
	docs, path := checkDocs(t, apiIngressMP)
	an, err := runCheck(context.Background(), testCheckApp(), standardFixture(t).kube(t), docs)
	if err != nil {
		t.Fatal(err)
	}
	if len(an.Flips) != 1 || an.Flips[0].Endpoint.Name != "api-1" || an.Flips[0].Direction != "ingress" || an.Flips[0].Before || !an.Flips[0].After {
		t.Fatalf("flips = %+v", an.Flips)
	}
	if got := checkCodes(an.Findings); !slices.Equal(got, []findings.Code{findings.CNP001}) {
		t.Fatalf("findings = %v", got)
	}
	f := an.Findings[0]
	want := findings.Observed{File: path, Kind: "ManagedPolicy", Namespace: "shop", Name: "api-ingress",
		Detail: "1 endpoint-directions turn default-deny (ingress 1, egress 0)"}
	if f.Observed != want || f.Line != 1 {
		t.Fatalf("CNP-001 = %+v line %d, want %+v line 1", f.Observed, f.Line, want)
	}
}

func TestRunCheckCannotEvaluate(t *testing.T) {
	cases := []struct {
		name   string
		edit   func(*checkFixture)
		want   findings.Code
		detail string
	}{
		{"no nomothetes-info", func(f *checkFixture) { f.core = nil }, findings.EVAL004, "not found"},
		{"stale nomothetes-info", func(f *checkFixture) {
			f.core = []runtime.Object{checkInfoCM(t, checkInfo(func(i *nomoinfo.Info) { i.UpdatedAt = checkNow.Add(-time.Hour) }))}
		}, findings.EVAL004, "operator may be down"},
		{"policy enforcement always", func(f *checkFixture) {
			f.core = []runtime.Object{checkInfoCM(t, checkInfo(func(i *nomoinfo.Info) { i.Cilium.Config.EnablePolicy = "always" }))}
		}, findings.EVAL003, "enable-policy"},
		{"endpoint CRD disabled", func(f *checkFixture) {
			f.core = []runtime.Object{checkInfoCM(t, checkInfo(func(i *nomoinfo.Info) { i.Cilium.Config.DisableEndpointCRD = "true" }))}
		}, findings.EVAL002, "disable-endpoint-crd"},
		{"CiliumEndpoints not served", func(f *checkFixture) {
			f.errors = map[string]error{"ciliumendpoints": apierrors.NewNotFound(schema.GroupResource{Resource: "ciliumendpoints"}, "")}
		}, findings.EVAL002, "not served"},
		{"CiliumEndpoints unreadable", func(f *checkFixture) {
			f.errors = map[string]error{"ciliumendpoints": apierrors.NewForbidden(schema.GroupResource{Resource: "ciliumendpoints"}, "", nil)}
		}, findings.EVAL002, "forbidden"},
		{"an AdminNetworkPolicy exists", func(f *checkFixture) {
			f.discovery = append(f.discovery, tieredServed("v1alpha1", "adminnetworkpolicies", "AdminNetworkPolicy"))
			f.dynamic = append(f.dynamic, checkObj(t, `{apiVersion: policy.networking.k8s.io/v1alpha1, kind: AdminNetworkPolicy, metadata: {name: a}}`))
		}, findings.EVAL001, ""},
		{"a ClusterNetworkPolicy exists at a version check has never seen", func(f *checkFixture) {
			f.discovery = []*metav1.APIResourceList{tieredServed("v1beta1", "clusternetworkpolicies", "ClusterNetworkPolicy")}
			f.dynamic = append(f.dynamic, checkObj(t, `{apiVersion: policy.networking.k8s.io/v1beta1, kind: ClusterNetworkPolicy, metadata: {name: c}}`))
		}, findings.EVAL001, ""},
		{"ClusterNetworkPolicy unreadable", func(f *checkFixture) {
			f.errors = map[string]error{"clusternetworkpolicies": apierrors.NewForbidden(schema.GroupResource{Resource: "clusternetworkpolicies"}, "", nil)}
		}, findings.EVAL001, "forbidden"},
	}
	for _, c := range cases {
		f := standardFixture(t)
		c.edit(&f)
		docs, _ := checkDocs(t, apiIngressMP)
		an, err := runCheck(context.Background(), testCheckApp(), f.kube(t), docs)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got := checkCodes(an.Findings); !slices.Equal(got, []findings.Code{c.want}) {
			t.Errorf("%s: findings = %v, want [%s] only", c.name, got, c.want)
			continue
		}
		if !strings.Contains(an.Findings[0].Observed.Detail, c.detail) {
			t.Errorf("%s: detail %q lacks %q", c.name, an.Findings[0].Observed.Detail, c.detail)
		}
		if len(an.Flips) != 0 || findings.ExitCode(an.Findings, findings.FailOnBlocking) != 3 {
			t.Errorf("%s: flips %+v; must evaluate nothing and exit 3", c.name, an.Flips)
		}
		// runCheck applies no consent. plan applies --accept (M0.07): the
		// consent inconclusive must clear every cannot-evaluate result, which
		// still exits 3 (design §16.3 item 4).
		accepted := findings.ApplyConsents(an.Findings, []findings.Consent{findings.ConsentInconclusive})
		if an.Findings[0].Consented || findings.Cleared(an.Findings, findings.FailOnBlocking) ||
			!findings.Cleared(accepted, findings.FailOnBlocking) || findings.ExitCode(accepted, findings.FailOnBlocking) != 3 {
			t.Errorf("%s: %s must be unconsented here, cleared by --accept inconclusive, and still exit 3", c.name, c.want)
		}
	}
}

func TestRunCheckEnvironmentErrors(t *testing.T) {
	listFails := func(resource string, err error) func(*checkFixture) {
		return func(f *checkFixture) { f.errors = map[string]error{resource: err} }
	}
	// A nomothetes-info that FromConfigMap cannot read is not EVAL-004:
	// another schema is CLI/operator skew outside N and N-1 (design §10),
	// which no consent clears (design §16.3 item 4). T17 pins the schema case.
	infoReads := func(raw string) func(*checkFixture) {
		return func(f *checkFixture) {
			cm := checkInfoCM(t, checkInfo(nil))
			cm.Data[nomoinfo.DataKey] = raw
			f.core = []runtime.Object{cm}
		}
	}
	cases := map[string]func(*checkFixture){
		"Cilium not installed":               listFails("ciliumnetworkpolicies", apierrors.NewNotFound(schema.GroupResource{Resource: "ciliumnetworkpolicies"}, "")),
		"endpoints list fails":               listFails("ciliumendpoints", apierrors.NewServiceUnavailable("apiserver is shutting down")),
		"tiered kind list fails":             listFails("clusternetworkpolicies", apierrors.NewServiceUnavailable("apiserver is shutting down")),
		"policies forbidden to see":          listFails("ciliumclusterwidenetworkpolicies", apierrors.NewForbidden(schema.GroupResource{Resource: "ciliumclusterwidenetworkpolicies"}, "", nil)),
		"nomothetes-info is not JSON":        infoReads("{"),
		"nomothetes-info has another schema": infoReads(`{"schema":"nomothetes.io/info/v2"}`),
	}
	for name, edit := range cases {
		f := standardFixture(t)
		edit(&f)
		docs, _ := checkDocs(t, apiIngressMP)
		if _, err := runCheck(context.Background(), testCheckApp(), f.kube(t), docs); err == nil || exitcode.Code(err) != exitcode.Environment {
			t.Errorf("%s: runCheck must fail with an environment error (exit 4), got %v", name, err)
		}
	}
}

func TestRunCheckCandidateWidening(t *testing.T) {
	f := standardFixture(t)
	f.dynamic = append(f.dynamic,
		checkCEP("shop", "db-1", 1003, "k8s:app=db"),
		checkObj(t, `
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: api-ingress
  namespace: shop
  labels: {app.kubernetes.io/managed-by: nomothetes, policy.nomothetes.io/owner: shop.api-ingress}
spec:
  endpointSelector: {matchLabels: {app: api}}
  ingress: [{fromEndpoints: [{matchLabels: {app: web}}]}]
`))
	mp := &v1alpha1.ManagedPolicy{}
	mp.Name, mp.Namespace, mp.UID = "api-ingress", "shop", "6f1c2a7e-0000-4000-8000-000000000001"
	f.policies = []client.Object{mp}
	docs, _ := checkDocs(t, `apiVersion: policy.nomothetes.io/v1alpha1
kind: ManagedPolicy
metadata: {name: api-ingress, namespace: shop}
spec:
  resource:
    apiVersion: cilium.io/v2
    kind: CiliumNetworkPolicy
    metadata: {name: api-ingress}
    spec:
      endpointSelector: {matchLabels: {app: api}}
      ingress: [{fromEndpoints: [{matchLabels: {app: web}}]}]
  candidate:
    apiVersion: cilium.io/v2
    kind: CiliumNetworkPolicy
    metadata: {name: api-ingress}
    spec:
      endpointSelector: {matchLabels: {app: api}}
      ingress: [{fromEndpoints: [{matchLabels: {app: web}}, {matchLabels: {app: db}}]}]
`)
	an, err := runCheck(context.Background(), testCheckApp(), f.kube(t), docs)
	if err != nil {
		t.Fatal(err)
	}
	if len(an.Flips) != 0 {
		t.Fatalf("an unchanged resource flips nothing: %+v", an.Flips)
	}
	if len(an.Widening) != 1 || an.Widening[0].Endpoint.Name != "api-1" || !strings.HasPrefix(an.Widening[0].Candidate, "api-ingress-nmt-c") {
		t.Fatalf("widening = %+v", an.Widening)
	}
	if got := checkCodes(an.Findings); !slices.Equal(got, []findings.Code{findings.CNP011}) || an.Findings[0].Observed.Name != "api-ingress" {
		t.Fatalf("findings = %+v", an.Findings)
	}
}

func TestRunCheckRemovingTheResourceFlipsBack(t *testing.T) {
	f := standardFixture(t)
	f.dynamic = append(f.dynamic, checkObj(t, `
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: api-ingress
  namespace: shop
  labels: {app.kubernetes.io/managed-by: nomothetes, policy.nomothetes.io/owner: shop.api-ingress}
spec:
  endpointSelector: {matchLabels: {app: api}}
  ingress: [{fromEndpoints: [{matchLabels: {app: web}}]}]
`))
	docs, _ := checkDocs(t, `apiVersion: policy.nomothetes.io/v1alpha1
kind: ManagedPolicy
metadata: {name: api-ingress, namespace: shop}
spec:
  candidate:
    apiVersion: cilium.io/v2
    kind: CiliumNetworkPolicy
    spec:
      endpointSelector: {matchLabels: {app: api}}
      ingress: [{fromEndpoints: [{matchLabels: {app: web}}]}]
`)
	an, err := runCheck(context.Background(), testCheckApp(), f.kube(t), docs)
	if err != nil {
		t.Fatal(err)
	}
	if len(an.Flips) != 1 || an.Flips[0].Endpoint.Name != "api-1" || !an.Flips[0].Before || an.Flips[0].After {
		t.Fatalf("the owned primary is replaced, so api-1 flips back: %+v", an.Flips)
	}
}

func TestRunCheckRawCiliumPolicy(t *testing.T) {
	docs, _ := checkDocs(t, `apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: api, namespace: shop}
spec:
  endpointSelector: {matchLabels: {app: api}}
  ingress: [{fromEndpoints: [{matchLabels: {app: web}}]}]
`)
	an, err := runCheck(context.Background(), testCheckApp(), standardFixture(t).kube(t), docs)
	if err != nil {
		t.Fatal(err)
	}
	if len(an.Flips) != 1 || len(an.Findings) != 1 || an.Findings[0].Observed.Kind != "CiliumNetworkPolicy" {
		t.Fatalf("flips %+v findings %+v", an.Flips, an.Findings)
	}
}

func TestRunCheckUsageErrors(t *testing.T) {
	const cnpRes = `{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, spec: {endpointSelector: {}, ingress: [{}]}}`
	const ccnpRes = `{apiVersion: cilium.io/v2, kind: CiliumClusterwideNetworkPolicy, spec: {endpointSelector: {}, ingress: [{}]}}`
	cases := map[string]struct{ doc, want string }{
		"MP without a namespace": {`{apiVersion: policy.nomothetes.io/v1alpha1, kind: ManagedPolicy, metadata: {name: a}, spec: {resource: ` + cnpRes + `}}`,
			"needs metadata.namespace"},
		"MP without a name": {`{apiVersion: policy.nomothetes.io/v1alpha1, kind: ManagedPolicy, metadata: {namespace: shop}, spec: {resource: ` + cnpRes + `}}`,
			"needs metadata.name"},
		"CMP with a namespace": {`{apiVersion: policy.nomothetes.io/v1alpha1, kind: ClusterManagedPolicy, metadata: {name: a, namespace: shop}, spec: {resource: ` + ccnpRes + `}}`,
			"must not set metadata.namespace"},
		"raw CNP without a namespace": {`{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: api}, spec: {endpointSelector: {}, ingress: [{}]}}`,
			"needs metadata.namespace"},
		"raw CNP without a name": {`{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {namespace: shop}, spec: {endpointSelector: {}, ingress: [{}]}}`,
			"needs metadata.name"},
	}
	for name, c := range cases {
		docs, _ := checkDocs(t, c.doc)
		_, err := runCheck(context.Background(), testCheckApp(), standardFixture(t).kube(t), docs)
		if err == nil || exitcode.Code(err) != exitcode.Usage || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v; want a usage error (exit 2) mentioning %q", name, err, c.want)
		}
	}
}

func TestRunCheckDocumentFindings(t *testing.T) {
	docs, path := checkDocs(t, `key: [unclosed
---
apiVersion: policy.nomothetes.io/v1alpha1
kind: ManagedPolicy
metadata: {name: fin, namespace: shop}
spec:
  resource:
    apiVersion: cilium.io/v2
    kind: CiliumNetworkPolicy
    metadata: {name: fin, finalizers: [x]}
    spec: {endpointSelector: {}, ingress: [{}]}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: ignored, namespace: shop}
`)
	an, err := runCheck(context.Background(), testCheckApp(), standardFixture(t).kube(t), docs)
	if err != nil {
		t.Fatal(err)
	}
	if got := checkCodes(an.Findings); !slices.Equal(got, []findings.Code{findings.SPEC001, findings.SPEC003}) {
		t.Fatalf("findings = %v", got)
	}
	for _, f := range an.Findings {
		if f.Observed.File != path || f.Line == 0 {
			t.Errorf("%s must point at the file and line: %+v", f.Code, f)
		}
	}
}

func TestRunCheckL7TypeFindings(t *testing.T) {
	kafka := `apiVersion: policy.nomothetes.io/v1alpha1
kind: ManagedPolicy
metadata: {name: k, namespace: shop}
spec:
  resource:
    apiVersion: cilium.io/v2
    kind: CiliumNetworkPolicy
    spec:
      endpointSelector: {matchLabels: {app: api}}
      ingress:
      - toPorts: [{ports: [{port: "9092", protocol: TCP}], rules: {kafka: [{topic: orders}]}}]
`
	f := standardFixture(t)
	f.core = []runtime.Object{checkInfoCM(t, checkInfo(func(i *nomoinfo.Info) { i.Cilium.Version = "1.19.11" }))}
	docs, _ := checkDocs(t, kafka)
	an, err := runCheck(context.Background(), testCheckApp(), f.kube(t), docs)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(checkCodes(an.Findings), findings.CNP014) {
		t.Fatalf("Cilium 1.19: findings = %v, want CNP-014", checkCodes(an.Findings))
	}
	// On 1.20 the renderer may refuse Kafka itself (SPEC-003); either way it blocks.
	an, err = runCheck(context.Background(), testCheckApp(), standardFixture(t).kube(t), docs)
	if err != nil {
		t.Fatal(err)
	}
	got := checkCodes(an.Findings)
	if !slices.Contains(got, findings.CNP013) && !slices.Contains(got, findings.SPEC003) {
		t.Fatalf("Cilium 1.20: findings = %v, want CNP-013 or SPEC-003", got)
	}
}

func TestRunCheckSkipsEndpointsWithoutIdentity(t *testing.T) {
	f := standardFixture(t)
	starting := checkCEP("shop", "api-2", 0, "k8s:app=api")
	unstructured.RemoveNestedField(starting.Object, "status")
	f.dynamic = append(f.dynamic, starting)
	docs, _ := checkDocs(t, apiIngressMP)
	an, err := runCheck(context.Background(), testCheckApp(), f.kube(t), docs)
	if err != nil {
		t.Fatal(err)
	}
	if len(an.Flips) != 1 || an.Flips[0].Endpoint.Name != "api-1" {
		t.Fatalf("flips = %+v", an.Flips)
	}
}

func TestRunCheckCountsNetworkPolicies(t *testing.T) {
	f := standardFixture(t)
	f.core = append(f.core, &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "api-deny", Namespace: "shop"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
		},
	})
	docs, _ := checkDocs(t, apiIngressMP)
	an, err := runCheck(context.Background(), testCheckApp(), f.kube(t), docs)
	if err != nil {
		t.Fatal(err)
	}
	if !an.Before[0].IngressDefaultDeny || len(an.Flips) != 0 || len(an.Findings) != 0 {
		t.Fatalf("api-1 is already ingress default-deny through the NetworkPolicy: before %+v flips %+v findings %+v", an.Before, an.Flips, an.Findings)
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/cli/
```

Expected: a build failure, `undefined: checkCEPGVR`.

**Step 3: Write the implementation.** Replace the whole of `internal/cli/cmd_check.go` with the following, then delete the M0.01 stub.

`internal/cli/cmd_check.go`:

```go
package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/exitcode"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/kinds"
	"github.com/nomothetes/nomothetes/internal/manifest"
	"github.com/nomothetes/nomothetes/internal/nomoinfo"
	"github.com/nomothetes/nomothetes/internal/render"
	"github.com/nomothetes/nomothetes/internal/selector"
)

// checkCEPGVR is the CiliumEndpoint resource.
var checkCEPGVR = schema.GroupVersionResource{Group: "cilium.io", Version: "v2", Resource: "ciliumendpoints"}

// checkTieredGroup serves the network-policy-api kinds whose presence makes
// check refuse (design §6).
const checkTieredGroup = "policy.networking.k8s.io"

// checkTieredResources are those kinds: AdminNetworkPolicy,
// BaselineAdminNetworkPolicy and ClusterNetworkPolicy (Cilium 1.20 reads
// v1alpha2). check finds their served versions through discovery.
var checkTieredResources = []string{"adminnetworkpolicies", "baselineadminnetworkpolicies", "clusternetworkpolicies"}

// checkDoc identifies the policy document a rendered child came from.
type checkDoc struct {
	File      string
	Line      int
	Kind      string // ManagedPolicy, ClusterManagedPolicy, or a raw Cilium kind
	Namespace string
	Name      string
}

// checkChild is one rendered child and its document.
type checkChild struct {
	Child *render.Child
	Doc   checkDoc
}

// checkResult is everything one check run gathered and computed.
type checkResult struct {
	Analysis  *selector.Analysis
	Config    selector.Config
	Endpoints []selector.Endpoint // nil when the run cannot evaluate
	Children  []checkChild
}

// runCheck evaluates docs against the cluster behind k: it reads
// nomothetes-info from a.OperatorNamespace, the CiliumEndpoints, CNPs, CCNPs,
// NetworkPolicies and tiered-policy objects, renders each MP or CMP with
// render.Render and calls selector.Analyze. `check` (M0.06) and `plan`
// (M0.07) both call it.
//
// Findings name the policy document (File, Line, Kind, Namespace, Name).
// Besides selector.Analyze's codes, runCheck reports SPEC-001 for a document
// that does not parse, SPEC-003 for one the renderer refuses, CNP-013 and
// CNP-014 for removed or deprecated L7 rule types, and EVAL-001, EVAL-002 or
// EVAL-004 when the cluster cannot be evaluated. A document that is neither an
// MP, a CMP nor a raw cilium.io/v2 CNP or CCNP is skipped. An MP or raw CNP
// without metadata.namespace, a document without metadata.name, or a CMP with
// metadata.namespace is a usage error. A nomothetes-info that
// nomoinfo.FromConfigMap cannot read, another schema included, is an
// environment error (exit 4) that no consent clears (design §10 and §16.3
// item 4).
//
// runCheck applies no consent: every finding it returns has Consented false.
// plan applies --accept with findings.ApplyConsents and writes a plan file
// when findings.Cleared holds. Every inconclusive finding runCheck returns is
// EVAL-001 to EVAL-004, which findings.ConsentInconclusive clears (design
// §16.3 item 4); a cleared result still exits 3.
func runCheck(ctx context.Context, a *App, k *Kube, docs []manifest.Document) (*selector.Analysis, error) {
	res, err := gatherCheck(ctx, a, k, docs)
	if err != nil {
		return nil, err
	}
	return res.Analysis, nil
}

// gatherCheck is runCheck plus the data `check --explain-selector` needs. It
// only reads. When any finding is inconclusive it evaluates no endpoint:
// refuse rather than guess (design principle 6).
func gatherCheck(ctx context.Context, a *App, k *Kube, docs []manifest.Document) (*checkResult, error) {
	res := &checkResult{}
	info, fs, err := checkReadInfo(ctx, a, k)
	if err != nil {
		return nil, err
	}
	minor := 0
	var protected []string
	if info != nil {
		minor = nomoinfo.CiliumMinor(info.Cilium.Version)
		cfg, cfgFindings := selector.ConfigFromInfo(info.Cilium.Config, minor)
		res.Config = cfg
		fs = append(fs, cfgFindings...)
		protected = info.ProtectedNamespaces
		if off, _ := nomoinfo.ParseBool(info.Cilium.Config.DisableEndpointCRD); off {
			fs = append(fs, findings.New(findings.EVAL002, findings.Observed{Detail: "cilium-config disable-endpoint-crd is true"}))
		}
	}
	live, err := checkListPolicies(ctx, k)
	if err != nil {
		return nil, err
	}
	eps, epFindings, err := checkListEndpoints(ctx, k)
	if err != nil {
		return nil, err
	}
	fs = append(fs, epFindings...)
	tiered, tieredFindings, err := checkTiered(ctx, k)
	if err != nil {
		return nil, err
	}
	fs = append(fs, tieredFindings...)
	children, replace, docFindings, err := checkRender(ctx, k, docs, live, minor)
	if err != nil {
		return nil, err
	}
	fs = append(fs, docFindings...)
	if slices.ContainsFunc(fs, func(f findings.Finding) bool { return f.Severity == findings.Inconclusive }) {
		eps = nil
	}
	add := make([]*render.Child, len(children))
	for i, c := range children {
		add[i] = c.Child
	}
	an, err := selector.Analyze(selector.AnalyzeInput{
		Config:                res.Config,
		Endpoints:             eps,
		Live:                  live,
		Replace:               replace,
		Add:                   add,
		TieredPoliciesPresent: tiered,
		ProtectedNamespaces:   protected,
	})
	if err != nil {
		return nil, err
	}
	for _, c := range children {
		fs = append(fs, checkL7TypeFindings(c, minor)...)
	}
	fs = append(fs, checkRelabel(an.Findings, children)...)
	an.Findings = checkDedupe(fs)
	res.Analysis, res.Endpoints, res.Children = an, eps, children
	return res, nil
}

// checkReadInfo reads nomothetes-info. A missing or stale ConfigMap is
// EVAL-004 and returns no Info. A ConfigMap that nomoinfo.FromConfigMap
// cannot read is an environment error (exit 4), never EVAL-004: another
// schema is CLI/operator skew outside N and N-1 (design §10), which no
// consent clears (design §16.3 item 4), and bad JSON is a fault to fix, not
// a gap in what check can see. Returning an error, not a finding, means plan
// has nothing that --accept inconclusive could clear. Any other read error
// (for example a missing nomothetes-view-info binding) is an environment
// error too.
func checkReadInfo(ctx context.Context, a *App, k *Kube) (*nomoinfo.Info, []findings.Finding, error) {
	eval004 := func(detail string) []findings.Finding {
		return []findings.Finding{findings.New(findings.EVAL004, findings.Observed{Namespace: a.OperatorNamespace, Name: nomoinfo.Name, Detail: detail})}
	}
	cm, err := k.Clientset.CoreV1().ConfigMaps(a.OperatorNamespace).Get(ctx, nomoinfo.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, eval004("ConfigMap not found; is the Nomothetes operator installed?"), nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read ConfigMap %s/%s (needs the nomothetes-view-info Role): %w", a.OperatorNamespace, nomoinfo.Name, err)
	}
	info, err := nomoinfo.FromConfigMap(cm)
	if err != nil {
		return nil, nil, fmt.Errorf("read ConfigMap %s/%s: %w (CLI/operator skew beyond N and N-1 is unsupported; no consent clears this)", a.OperatorNamespace, nomoinfo.Name, err)
	}
	if info.Stale(a.Now()) {
		return nil, eval004("last updated " + info.UpdatedAt.UTC().Format(time.RFC3339) + "; the operator may be down"), nil
	}
	return info, nil, nil
}

func checkList(ctx context.Context, k *Kube, gvr schema.GroupVersionResource, limit int64) ([]*unstructured.Unstructured, error) {
	l, err := k.Dynamic.Resource(gvr).List(ctx, metav1.ListOptions{Limit: limit})
	if err != nil {
		return nil, err
	}
	out := make([]*unstructured.Unstructured, len(l.Items))
	for i := range l.Items {
		out[i] = &l.Items[i]
	}
	return out, nil
}

// checkListPolicies lists every CNP, CCNP and NetworkPolicy. Cilium kinds
// that are not served are an environment error: check needs Cilium.
func checkListPolicies(ctx context.Context, k *Kube) (selector.Policies, error) {
	var p selector.Policies
	for _, kind := range []kinds.Kind{kinds.CiliumNetworkPolicy, kinds.CiliumClusterwideNetworkPolicy} {
		items, err := checkList(ctx, k, kind.GVR(), 0)
		if apierrors.IsNotFound(err) {
			return p, fmt.Errorf("%s %s is not served; check needs Cilium", kind.APIVersion(), kind.Kind)
		}
		if err != nil {
			return p, fmt.Errorf("list %s: %w", kind.Resource, err)
		}
		p.Cilium = append(p.Cilium, items...)
	}
	nps, err := k.Clientset.NetworkingV1().NetworkPolicies(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
	if err != nil {
		return p, fmt.Errorf("list networkpolicies: %w", err)
	}
	for i := range nps.Items {
		m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&nps.Items[i])
		if err != nil {
			return p, err
		}
		u := &unstructured.Unstructured{Object: m}
		u.SetAPIVersion("networking.k8s.io/v1")
		u.SetKind("NetworkPolicy")
		p.NetworkPolicies = append(p.NetworkPolicies, u)
	}
	return p, nil
}

// checkListEndpoints lists the CiliumEndpoints, sorted by namespace and name.
// Endpoints without an identity yet are skipped. A CiliumEndpoint resource
// that is not served or cannot be listed is EVAL-002 ("disabled or
// unreadable"); any other list error is an environment error.
func checkListEndpoints(ctx context.Context, k *Kube) ([]selector.Endpoint, []findings.Finding, error) {
	items, err := checkList(ctx, k, checkCEPGVR, 0)
	switch {
	case apierrors.IsNotFound(err):
		return nil, []findings.Finding{findings.New(findings.EVAL002, findings.Observed{Detail: "cilium.io/v2 CiliumEndpoint is not served"})}, nil
	case apierrors.IsForbidden(err):
		return nil, []findings.Finding{findings.New(findings.EVAL002, findings.Observed{Detail: "cannot list ciliumendpoints.cilium.io: forbidden"})}, nil
	case err != nil:
		return nil, nil, fmt.Errorf("list ciliumendpoints: %w", err)
	}
	eps := []selector.Endpoint{}
	for _, it := range items {
		e, err := selector.EndpointFromCEP(it)
		if errors.Is(err, selector.ErrNoIdentity) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		eps = append(eps, e)
	}
	slices.SortFunc(eps, func(x, y selector.Endpoint) int {
		return cmp.Or(cmp.Compare(x.Namespace, y.Namespace), cmp.Compare(x.Name, y.Name))
	})
	return eps, nil, nil
}

// checkTiered reports whether any tiered network-policy-api object exists. It
// reads discovery for the served versions of checkTieredGroup and lists each
// served tiered kind once, at the version discovery reports, so a kind served
// at a version check has never seen still counts. A kind that is not served is
// skipped. A served kind that cannot be listed, or a group version discovery
// cannot read, is EVAL-001: check cannot rule tiered policies out.
func checkTiered(ctx context.Context, k *Kube) (bool, []findings.Finding, error) {
	disc := k.Clientset.Discovery()
	groups, err := disc.ServerGroups()
	if err != nil {
		return false, nil, fmt.Errorf("discovery: %w", err)
	}
	present := false
	var fs []findings.Finding
	listed := map[string]bool{}
	for _, g := range groups.Groups {
		if g.Name != checkTieredGroup {
			continue
		}
		for _, v := range g.Versions {
			rl, err := disc.ServerResourcesForGroupVersion(v.GroupVersion)
			if err != nil {
				fs = append(fs, findings.New(findings.EVAL001, findings.Observed{Detail: "cannot discover " + v.GroupVersion + ": " + err.Error()}))
				continue
			}
			for _, r := range rl.APIResources {
				if !slices.Contains(checkTieredResources, r.Name) || listed[r.Name] {
					continue
				}
				listed[r.Name] = true
				items, err := checkList(ctx, k, schema.GroupVersionResource{Group: checkTieredGroup, Version: v.Version, Resource: r.Name}, 1)
				switch {
				case apierrors.IsNotFound(err): // removed since discovery
				case apierrors.IsForbidden(err):
					fs = append(fs, findings.New(findings.EVAL001, findings.Observed{Detail: "cannot list " + r.Name + "." + checkTieredGroup + ": forbidden"}))
				case err != nil:
					return false, nil, fmt.Errorf("list %s: %w", r.Name, err)
				case len(items) > 0:
					present = true
				}
			}
		}
	}
	return present, fs, nil
}

// checkRender renders every policy document. It returns the children, the
// live objects they replace, and SPEC-001 and SPEC-003 findings.
func checkRender(ctx context.Context, k *Kube, docs []manifest.Document, live selector.Policies, minor int) ([]checkChild, []*unstructured.Unstructured, []findings.Finding, error) {
	var children []checkChild
	var replace []*unstructured.Unstructured
	var fs []findings.Finding
	for _, d := range docs {
		if d.Err != nil {
			f := findings.New(findings.SPEC001, findings.Observed{File: d.Path, Detail: d.Err.Error()})
			f.Line = d.Line
			fs = append(fs, f)
			continue
		}
		owner, spec, doc, ok, err := checkSource(ctx, k, d)
		if err != nil {
			return nil, nil, nil, err
		}
		if !ok {
			continue
		}
		r, err := render.Render(owner, spec, render.Options{CiliumMinor: minor})
		if render.IsInvalidSpec(err) {
			f := findings.New(findings.SPEC003, findings.Observed{File: doc.File, Kind: doc.Kind, Namespace: doc.Namespace, Name: doc.Name, Detail: err.Error()})
			f.Line = doc.Line
			fs = append(fs, f)
			continue
		}
		if err != nil {
			return nil, nil, nil, fmt.Errorf("%s:%d: render: %w", doc.File, doc.Line, err)
		}
		for _, c := range r.Children() {
			children = append(children, checkChild{Child: c, Doc: doc})
		}
		replace = append(replace, checkReplaced(live, owner, r, d.Policy != nil)...)
	}
	return children, replace, fs, nil
}

// checkSource returns the owner and spec to render for one document. An MP or
// CMP renders as written; its owner uid comes from the live object. The
// candidate's spec.log.value carries that uid and its name follows its content
// hash, so candidate names match the operator's. An MP or CMP not yet in the
// cluster renders with no uid, so its candidate name is provisional. A raw
// cilium.io/v2 CNP or CCNP renders as the resource of an MP or CMP with the
// same name. ok is false for any other document.
func checkSource(ctx context.Context, k *Kube, d manifest.Document) (owner render.Owner, spec *v1alpha1.ManagedPolicySpec, doc checkDoc, ok bool, err error) {
	doc = checkDoc{File: d.Path, Line: d.Line}
	if p := d.Policy; p != nil {
		doc.Kind, doc.Namespace, doc.Name = p.PolicyKind(), p.GetNamespace(), p.GetName()
		switch {
		case p.GetName() == "":
			return owner, nil, doc, false, exitcode.Usagef("%s:%d: %s needs metadata.name", d.Path, d.Line, p.PolicyKind())
		case p.ClusterScoped() && p.GetNamespace() != "":
			return owner, nil, doc, false, exitcode.Usagef("%s:%d: %s %s must not set metadata.namespace", d.Path, d.Line, p.PolicyKind(), p.GetName())
		case !p.ClusterScoped() && p.GetNamespace() == "":
			return owner, nil, doc, false, exitcode.Usagef("%s:%d: %s %s needs metadata.namespace", d.Path, d.Line, p.PolicyKind(), p.GetName())
		}
		owner = render.OwnerOf(p)
		livePolicy := v1alpha1.NewPolicyObject(p.PolicyKind())
		err := k.Client.Get(ctx, client.ObjectKey{Namespace: p.GetNamespace(), Name: p.GetName()}, livePolicy)
		switch {
		case apierrors.IsNotFound(err):
			owner.UID = ""
		case err != nil:
			return owner, nil, doc, false, fmt.Errorf("read %s %s: %w", p.PolicyKind(), p.GetName(), err)
		default:
			owner.UID = livePolicy.GetUID()
		}
		return owner, p.PolicySpec(), doc, true, nil
	}
	o := d.Object
	if o == nil {
		return owner, nil, doc, false, nil
	}
	kind, known := kinds.Lookup(o.GetAPIVersion(), o.GetKind())
	if !known || (kind.Kind != kinds.CiliumNetworkPolicy.Kind && kind.Kind != kinds.CiliumClusterwideNetworkPolicy.Kind) {
		return owner, nil, doc, false, nil
	}
	doc.Kind, doc.Namespace, doc.Name = o.GetKind(), o.GetNamespace(), o.GetName()
	if o.GetName() == "" {
		return owner, nil, doc, false, exitcode.Usagef("%s:%d: %s needs metadata.name", d.Path, d.Line, o.GetKind())
	}
	owner = render.Owner{Kind: v1alpha1.KindClusterManagedPolicy, Name: o.GetName()}
	if kind.Namespaced {
		if o.GetNamespace() == "" {
			return owner, nil, doc, false, exitcode.Usagef("%s:%d: %s %s needs metadata.namespace", d.Path, d.Line, o.GetKind(), o.GetName())
		}
		owner.Kind, owner.Namespace = v1alpha1.KindManagedPolicy, o.GetNamespace()
	}
	return owner, &v1alpha1.ManagedPolicySpec{Resource: &runtime.RawExtension{Raw: d.JSON}}, doc, true, nil
}

// checkReplaced returns the live objects a change replaces: those carrying
// the owner's label (MPs and CMPs only), and the object its primary would
// overwrite.
func checkReplaced(live selector.Policies, owner render.Owner, r *render.Result, managed bool) []*unstructured.Unstructured {
	children := r.Children()
	if len(children) == 0 {
		return nil
	}
	kind := children[0].Object.GetKind()
	var out []*unstructured.Unstructured
	for _, o := range live.Cilium {
		if o.GetKind() != kind || o.GetNamespace() != owner.Namespace {
			continue
		}
		owned := managed && o.GetLabels()[v1alpha1.LabelOwner] == owner.LabelValue()
		overwritten := r.Primary != nil && o.GetName() == r.Primary.Object.GetName()
		if owned || overwritten {
			out = append(out, o)
		}
	}
	return out
}

// checkL7TypeFindings returns CNP-013 when a child uses an L7 rule type that
// this Cilium minor removed (Kafka, l7proto and l7 are gone in 1.20), and
// CNP-014 when the type is only deprecated (1.18 and 1.19). An unknown minor
// counts as the newest.
func checkL7TypeFindings(c checkChild, minor int) []findings.Finding {
	types := checkL7Types(c.Child.Object)
	if len(types) == 0 {
		return nil
	}
	code := findings.CNP014
	if minor == 0 || minor >= 20 {
		code = findings.CNP013
	}
	f := findings.New(code, findings.Observed{File: c.Doc.File, Kind: c.Doc.Kind, Namespace: c.Doc.Namespace, Name: c.Doc.Name, Detail: strings.Join(types, ", ")})
	f.Line = c.Doc.Line
	return []findings.Finding{f}
}

// checkL7Types lists the Kafka, l7proto and l7 rule types in o's allow rules.
func checkL7Types(o *unstructured.Unstructured) []string {
	seen := map[string]bool{}
	rules := []any{o.Object["spec"]}
	if specs, ok := o.Object["specs"].([]any); ok {
		rules = append(rules, specs...)
	}
	for _, r := range rules {
		rm, _ := r.(map[string]any)
		for _, dir := range []string{"ingress", "egress"} {
			entries, _ := rm[dir].([]any)
			for _, e := range entries {
				em, _ := e.(map[string]any)
				ports, _ := em["toPorts"].([]any)
				for _, p := range ports {
					pm, _ := p.(map[string]any)
					l7, _ := pm["rules"].(map[string]any)
					if list, _ := l7["kafka"].([]any); len(list) > 0 {
						seen["kafka"] = true
					}
					if s, _ := l7["l7proto"].(string); s != "" {
						seen["l7proto"] = true
					}
					if list, _ := l7["l7"].([]any); len(list) > 0 {
						seen["l7"] = true
					}
				}
			}
		}
	}
	return slices.Sorted(maps.Keys(seen))
}

// checkRelabel points findings that name a rendered child at the child's
// document, so they name the policy file and the ignore file can match them.
func checkRelabel(fs []findings.Finding, children []checkChild) []findings.Finding {
	byChild := map[string]checkDoc{}
	for _, c := range children {
		o := c.Child.Object
		byChild[o.GetKind()+"/"+o.GetNamespace()+"/"+o.GetName()] = c.Doc
	}
	out := slices.Clone(fs)
	for i, f := range out {
		d, ok := byChild[f.Observed.Kind+"/"+f.Observed.Namespace+"/"+f.Observed.Name]
		if !ok {
			continue
		}
		out[i].Observed = findings.Observed{File: d.File, Kind: d.Kind, Namespace: d.Namespace, Name: d.Name, Detail: f.Observed.Detail}
		out[i].Line = d.Line
	}
	return out
}

// checkDedupe drops repeated findings, such as CNP-003 for both children of
// one policy. It never returns nil.
func checkDedupe(fs []findings.Finding) []findings.Finding {
	seen := map[string]bool{}
	out := []findings.Finding{}
	for _, f := range fs {
		key := fmt.Sprintf("%s|%d|%#v", f.Code, f.Line, f.Observed)
		if !seen[key] {
			seen[key] = true
			out = append(out, f)
		}
	}
	return out
}

// newCheckCmd is a placeholder until task M0.06-T14 adds the command.
func newCheckCmd(a *App) *cobra.Command {
	return stubCommand(a, "check FILE... --context C", "Evaluate policies against a live cluster (read-only)", "M0.06")
}
```

```bash
git rm internal/cli/stub_check.go
```

Expected: `rm 'internal/cli/stub_check.go'`.

**Step 4: Run it and watch it pass.**

```bash
go test ./internal/cli/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/cli`.

**Step 5: Commit.**

```bash
gofmt -l internal/cli
make lint
git add internal/cli/cmd_check.go internal/cli/cmd_check_test.go
git commit -F - <<'EOF'
feat(cli): add runCheck, shared by check and plan

runCheck reads nomothetes-info, CiliumEndpoints, CNPs, CCNPs,
NetworkPolicies and tiered-policy kinds, renders every policy
document and calls selector.Analyze. It never writes.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

Expected: `gofmt -l` prints nothing, and `make lint` ends with `0 issues.`

### M0.06-T14: The `nomo check` command

`nomo check FILE... --context C` prints a `CheckResult` envelope with the evidence label `estimate` and the data path `apiserver`. Items are `flip`, `widening` and `l7-bypass` entries; every endpoint and candidate name sits under `observed` (design §6, JSON contract). `Complete` is false when any finding is inconclusive. The exit code comes from the findings (M0.01-T13): 1 for an unconsented blocking finding (there is no `--accept` on `check`; consents belong to `plan`), 3 for inconclusive, otherwise 0. `check` applies no consent, so a cannot-evaluate result exits 3 even though `plan --accept inconclusive` can clear it (design §16.3 item 4); T18 makes the table and help say so. `--estimate` and `--window` belong to milestone M5: they are registered, so `--help` shows them, and fail with a usage error (exit 2) that names the milestone.

The M0.01 root test lists every stub command and expects exit 4 from each. `check` is no longer a stub, so it leaves that list.

**Files:**
- Modify: `internal/cli/cmd_check.go`, `internal/cli/root_test.go`
- Test: `internal/cli/cmd_check_cmd_test.go`

**Step 1: Write the failing test, and take `check` out of the stub list.**

`internal/cli/cmd_check_cmd_test.go`:

```go
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/nomothetes/nomothetes/internal/exitcode"
)

// runCheckCommand runs `nomo check ARGS...` against k.
func runCheckCommand(t *testing.T, k *Kube, args ...string) (int, string, error) {
	t.Helper()
	var out bytes.Buffer
	a := NewApp(strings.NewReader(""), &out, io.Discard)
	a.Now = func() time.Time { return checkNow }
	a.NewKube = func(string) (*Kube, error) { return k, nil }
	root := NewRootCommand(a)
	root.SetArgs(append([]string{"check"}, args...))
	root.SetOut(&out)
	root.SetErr(io.Discard)
	err := root.ExecuteContext(context.Background())
	return exitcode.Code(err), out.String(), err
}

func TestCheckCommandUsage(t *testing.T) {
	_, path := checkDocs(t, apiIngressMP)
	k := standardFixture(t).kube(t)
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"no context", []string{path}, "--context is required"},
		{"no files", []string{"--context", "c"}, "at least one FILE"},
		{"estimate is later", []string{path, "--context", "c", "--estimate"}, "milestone M5"},
		{"window is later", []string{path, "--context", "c", "--window", "7d"}, "milestone M5"},
	}
	for _, c := range cases {
		code, _, err := runCheckCommand(t, k, c.args...)
		if code != exitcode.Usage || err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: code %d err %v; want exit 2 mentioning %q", c.name, code, err, c.want)
		}
	}
}

func TestCheckCommandJSON(t *testing.T) {
	_, path := checkDocs(t, apiIngressMP)
	code, out, _ := runCheckCommand(t, standardFixture(t).kube(t), path, "--context", "test-ctx", "-o", "json")
	if code != exitcode.Blocking {
		t.Fatalf("code = %d, want 1 for the unconsented CNP-001:\n%s", code, out)
	}
	var env struct {
		Kind     string `json:"kind"`
		Context  string `json:"context"`
		Evidence string `json:"evidence"`
		DataPath string `json:"dataPath"`
		Complete bool   `json:"complete"`
		ExitCode int    `json:"exitCode"`
		Items    []struct {
			Type      string `json:"type"`
			Direction string `json:"direction"`
			Before    *bool  `json:"before"`
			After     *bool  `json:"after"`
			Identity  int64  `json:"identity"`
			Observed  struct {
				Namespace string `json:"namespace"`
				Endpoint  string `json:"endpoint"`
			} `json:"observed"`
		} `json:"items"`
		Findings []struct {
			Code string `json:"code"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if env.Kind != "CheckResult" || env.Context != "test-ctx" || env.Evidence != "estimate" || env.DataPath != "apiserver" || !env.Complete || env.ExitCode != 1 {
		t.Fatalf("envelope = %+v", env)
	}
	if len(env.Items) != 1 {
		t.Fatalf("items = %+v", env.Items)
	}
	it := env.Items[0]
	if it.Type != "flip" || it.Direction != "ingress" || *it.Before || !*it.After || it.Identity != 1001 ||
		it.Observed.Namespace != "shop" || it.Observed.Endpoint != "api-1" {
		t.Fatalf("item = %+v", it)
	}
	if len(env.Findings) != 1 || env.Findings[0].Code != "CNP-001" {
		t.Fatalf("findings = %+v", env.Findings)
	}
}

func TestCheckCommandInconclusiveIsIncomplete(t *testing.T) {
	_, path := checkDocs(t, apiIngressMP)
	f := standardFixture(t)
	f.core = nil
	code, out, _ := runCheckCommand(t, f.kube(t), path, "--context", "c", "-o", "json")
	if code != exitcode.Inconclusive || !strings.Contains(out, `"complete":false`) || !strings.Contains(out, `"EVAL-004"`) {
		t.Fatalf("code %d, out %s", code, out)
	}
}

func TestCheckCommandTable(t *testing.T) {
	_, path := checkDocs(t, apiIngressMP)
	_, out, _ := runCheckCommand(t, standardFixture(t).kube(t), path, "--context", "c", "-o", "table")
	for _, want := range []string{
		"Default-deny flips: 1",
		"ingress  shop/api-1  allow-all -> default-deny",
		"Widening, candidate allows that apply at once: 0",
		"L7 bypass, L7 filtering off during evaluation: 0",
		"CNP-001",
		"exit 1 (blocking)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("table lacks %q:\n%s", want, out)
		}
	}
}
```

In `internal/cli/root_test.go`, in `TestStubCommandsExitWithEnvironment`, remove `"check", ` from the list. If no other work package has edited the line yet, change:

```go
	for _, cmd := range []string{"lint", "verify", "check", "plan", "apply", "gitops", "status", "doctor",
```

to:

```go
	for _, cmd := range []string{"lint", "verify", "plan", "apply", "gitops", "status", "doctor",
```

If other names are already gone, remove only `"check"`.

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/cli/
```

Expected: `FAIL`, with `--- FAIL: TestCheckCommandUsage` and lines such as `no context: code 4 err nomo check is not implemented yet (work package M0.06); want exit 2`, then `--- FAIL: TestCheckCommandJSON`.

**Step 3: Write the implementation.** Two edits in `internal/cli/cmd_check.go`. First, replace the import block:

```go
import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/exitcode"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/kinds"
	"github.com/nomothetes/nomothetes/internal/manifest"
	"github.com/nomothetes/nomothetes/internal/nomoinfo"
	"github.com/nomothetes/nomothetes/internal/render"
	"github.com/nomothetes/nomothetes/internal/selector"
)
```

with:

```go
import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/envelope"
	"github.com/nomothetes/nomothetes/internal/exitcode"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/kinds"
	"github.com/nomothetes/nomothetes/internal/manifest"
	"github.com/nomothetes/nomothetes/internal/nomoinfo"
	"github.com/nomothetes/nomothetes/internal/render"
	"github.com/nomothetes/nomothetes/internal/selector"
)
```

Second, replace everything from the line `// newCheckCmd is a placeholder until task M0.06-T14 adds the command.` to the end of the file with:

```go
// newCheckCmd is `nomo check FILE... --context C`.
func newCheckCmd(a *App) *cobra.Command {
	var contextName, window string
	var estimate bool
	cmd := &cobra.Command{
		Use:   "check FILE... --context C",
		Short: "Evaluate policies against a live cluster (read-only)",
		Long: `check renders each ManagedPolicy, ClusterManagedPolicy or raw Cilium policy in
FILE... with the shared renderer and evaluates it against the cluster's
CiliumEndpoints. It lists endpoint-directions whose default-deny changes
(flips), endpoints where a candidate's allows apply at once (widening), and
endpoint-ports where a candidate switches L7 filtering off (l7-bypass).
check only reads. Its evidence label is "estimate".

Exit codes: 0 pass, 1 blocking finding, 2 usage, 3 cannot evaluate,
4 environment.`,
		RunE: a.run(func(cmd *cobra.Command, args []string) error {
			switch {
			case estimate:
				return exitcode.Usagef("--estimate replays recorded history; it arrives in milestone M5")
			case cmd.Flags().Changed("window"):
				return exitcode.Usagef("--window sets the --estimate window; it arrives in milestone M5")
			case contextName == "":
				return exitcode.Usagef("--context is required; nomo never uses the current context")
			case len(args) == 0:
				return exitcode.Usagef("check needs at least one FILE or DIR")
			}
			docs, err := manifest.ReadPaths(args)
			if err != nil {
				return err
			}
			if len(docs) == 0 {
				return exitcode.Usagef("no YAML or JSON documents found in %s", strings.Join(args, " "))
			}
			k, err := a.NewKube(contextName)
			if err != nil {
				return err
			}
			res, err := gatherCheck(cmd.Context(), a, k, docs)
			if err != nil {
				return err
			}
			env := checkEnvelope(res, contextName)
			env.SetExitFromFindings(a.FailOn)
			k.Warnings.DrainInto(env)
			return a.Emit(env, checkTable(env))
		}),
	}
	f := cmd.Flags()
	f.StringVar(&contextName, "context", "", "kubeconfig context to evaluate against (required)")
	f.BoolVar(&estimate, "estimate", false, "replay recorded history (milestone M5; not available yet)")
	f.StringVar(&window, "window", "", "history window for --estimate (milestone M5; not available yet)")
	return cmd
}

// checkItem is one CheckResult item. Type is "flip", "widening" or
// "l7-bypass". Strings from the cluster or the policy files sit in Observed.
type checkItem struct {
	Type      string        `json:"type"`
	Direction string        `json:"direction,omitempty"`
	Before    *bool         `json:"before,omitempty"` // flip: default-deny before the change
	After     *bool         `json:"after,omitempty"`  // flip: default-deny after the change
	Port      int32         `json:"port,omitempty"`
	Protocol  string        `json:"protocol,omitempty"`
	Identity  int64         `json:"identity,omitempty"`
	Observed  checkObserved `json:"observed"`
}

type checkObserved struct {
	Namespace string `json:"namespace,omitempty"` // the endpoint's namespace
	Endpoint  string `json:"endpoint,omitempty"`  // the CiliumEndpoint name
	Candidate string `json:"candidate,omitempty"` // candidate child name
}

// checkEnvelope builds the CheckResult envelope. Complete is false when any
// finding is inconclusive.
func checkEnvelope(res *checkResult, contextName string) *envelope.Envelope {
	env := envelope.New("CheckResult", envelope.Estimate, envelope.DataPathAPIServer)
	env.Context = contextName
	an := res.Analysis
	for _, f := range an.Flips {
		before, after := f.Before, f.After
		env.Items = append(env.Items, checkItem{Type: "flip", Direction: string(f.Direction), Before: &before, After: &after,
			Identity: f.Endpoint.Identity, Observed: checkObserved{Namespace: f.Endpoint.Namespace, Endpoint: f.Endpoint.Name}})
	}
	for _, w := range an.Widening {
		env.Items = append(env.Items, checkItem{Type: "widening", Direction: string(w.Direction), Identity: w.Endpoint.Identity,
			Observed: checkObserved{Namespace: w.Endpoint.Namespace, Endpoint: w.Endpoint.Name, Candidate: w.Candidate}})
	}
	for _, b := range an.L7Bypass {
		env.Items = append(env.Items, checkItem{Type: "l7-bypass", Direction: string(b.Direction), Port: b.Port, Protocol: b.Protocol,
			Identity: b.Endpoint.Identity, Observed: checkObserved{Namespace: b.Endpoint.Namespace, Endpoint: b.Endpoint.Name, Candidate: b.Candidate}})
	}
	env.Findings = append(env.Findings, an.Findings...)
	for _, f := range an.Findings {
		if f.Severity == findings.Inconclusive {
			env.Complete = false
		}
	}
	return env
}

func checkPosture(defaultDeny bool) string {
	if defaultDeny {
		return "default-deny"
	}
	return "allow-all"
}

// checkTable prints the items of a CheckResult envelope. Emit adds the findings.
func checkTable(env *envelope.Envelope) TableFunc {
	return func(w io.Writer) error {
		var flips, widening, bypass []checkItem
		for _, it := range env.Items {
			ci, ok := it.(checkItem)
			if !ok {
				continue
			}
			switch ci.Type {
			case "flip":
				flips = append(flips, ci)
			case "widening":
				widening = append(widening, ci)
			case "l7-bypass":
				bypass = append(bypass, ci)
			}
		}
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintf(tw, "Default-deny flips: %d\n", len(flips))
		for _, f := range flips {
			fmt.Fprintf(tw, "  %s\t%s/%s\t%s -> %s\n", f.Direction, f.Observed.Namespace, f.Observed.Endpoint, checkPosture(*f.Before), checkPosture(*f.After))
		}
		fmt.Fprintf(tw, "Widening, candidate allows that apply at once: %d\n", len(widening))
		for _, x := range widening {
			fmt.Fprintf(tw, "  %s\t%s/%s\tcandidate %s\n", x.Direction, x.Observed.Namespace, x.Observed.Endpoint, x.Observed.Candidate)
		}
		fmt.Fprintf(tw, "L7 bypass, L7 filtering off during evaluation: %d\n", len(bypass))
		for _, x := range bypass {
			fmt.Fprintf(tw, "  %s\t%s/%s\t%d/%s\tcandidate %s\n", x.Direction, x.Observed.Namespace, x.Observed.Endpoint, x.Port, x.Protocol, x.Observed.Candidate)
		}
		return tw.Flush()
	}
}
```

**Step 4: Run it and watch it pass.**

```bash
go test ./internal/cli/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/cli`.

**Step 5: Commit.**

```bash
gofmt -l internal/cli
make lint
git add internal/cli/cmd_check.go internal/cli/cmd_check_cmd_test.go internal/cli/root_test.go
git commit -F - <<'EOF'
feat(cli): add nomo check

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

Expected: `gofmt -l` prints nothing, and `make lint` ends with `0 issues.`

### M0.06-T15: `check --explain-selector`

`--explain-selector` answers "why did (or didn't) this selector match?" without Claude reading Pods (design §7: prefer `check --explain-selector` over `kubectl get -o yaml`). For every rendered child, every rule's `endpointSelector` (`spec`, or `specs[N]`; `nodeSelector` rules are skipped) and every CiliumEndpoint, it runs `selector.Explain` and adds a `selector` item when the selector matched, or missed by exactly one requirement. The near misses are the useful ones: a wrong label value, or a pod in another namespace. Each item lists the requirements in Cilium form with `met` true or false. The table prints `[x]` for a met requirement and `[ ]` for a missed one.

**Files:**
- Modify: `internal/cli/cmd_check.go`
- Test: `internal/cli/cmd_check_explain_test.go`

**Step 1: Write the failing test.**

`internal/cli/cmd_check_explain_test.go`:

```go
package cli

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCheckCommandExplainSelector(t *testing.T) {
	_, path := checkDocs(t, apiIngressMP)
	k := standardFixture(t).kube(t)
	_, out, _ := runCheckCommand(t, k, path, "--context", "c", "--explain-selector", "-o", "json")
	var env struct {
		Items []struct {
			Type     string `json:"type"`
			Matched  *bool  `json:"matched"`
			Rule     string `json:"rule"`
			Observed struct {
				Endpoint     string `json:"endpoint"`
				Policy       string `json:"policy"`
				Requirements []struct {
					Requirement string `json:"requirement"`
					Met         bool   `json:"met"`
				} `json:"requirements"`
			} `json:"observed"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	got := map[string]string{}
	for _, it := range env.Items {
		if it.Type != "selector" {
			continue
		}
		if it.Observed.Policy != "api-ingress" || it.Rule != "spec" || len(it.Observed.Requirements) != 2 {
			t.Fatalf("selector item = %+v", it)
		}
		r := it.Observed.Requirements
		got[it.Observed.Endpoint] = r[0].Requirement + "=" + boolWord(r[0].Met) + " " + r[1].Requirement + "=" + boolWord(r[1].Met)
		if *it.Matched != (r[0].Met && r[1].Met) {
			t.Fatalf("matched disagrees with requirements: %+v", it)
		}
	}
	want := map[string]string{
		"api-1": "any:app In [api]=met k8s:io.kubernetes.pod.namespace In [shop]=met",
		"web-1": "any:app In [api]=missed k8s:io.kubernetes.pod.namespace In [shop]=met",
	}
	if len(got) != len(want) || got["api-1"] != want["api-1"] || got["web-1"] != want["web-1"] {
		t.Fatalf("selector items = %v, want %v", got, want)
	}

	_, table, _ := runCheckCommand(t, k, path, "--context", "c", "--explain-selector", "-o", "table")
	for _, line := range []string{
		"Selector api-ingress spec on shop/api-1: matched",
		"    [x] any:app In [api]",
		"Selector api-ingress spec on shop/web-1: missed",
		"    [ ] any:app In [api]",
	} {
		if !strings.Contains(table, line) {
			t.Errorf("table lacks %q:\n%s", line, table)
		}
	}
}

func boolWord(b bool) string {
	if b {
		return "met"
	}
	return "missed"
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/cli/
```

Expected: `FAIL`, with `--- FAIL: TestCheckCommandExplainSelector` and `not JSON: unexpected end of JSON input` (cobra rejects the unknown flag, so nothing is printed).

**Step 3: Write the implementation.** In `internal/cli/cmd_check.go`, replace everything from the line ``// newCheckCmd is `nomo check FILE... --context C`.`` to the end of the file with:

```go
// newCheckCmd is `nomo check FILE... --context C [--explain-selector]`.
func newCheckCmd(a *App) *cobra.Command {
	var contextName, window string
	var explain, estimate bool
	cmd := &cobra.Command{
		Use:   "check FILE... --context C",
		Short: "Evaluate policies against a live cluster (read-only)",
		Long: `check renders each ManagedPolicy, ClusterManagedPolicy or raw Cilium policy in
FILE... with the shared renderer and evaluates it against the cluster's
CiliumEndpoints. It lists endpoint-directions whose default-deny changes
(flips), endpoints where a candidate's allows apply at once (widening), and
endpoint-ports where a candidate switches L7 filtering off (l7-bypass).
check only reads. Its evidence label is "estimate".

Exit codes: 0 pass, 1 blocking finding, 2 usage, 3 cannot evaluate,
4 environment.`,
		RunE: a.run(func(cmd *cobra.Command, args []string) error {
			switch {
			case estimate:
				return exitcode.Usagef("--estimate replays recorded history; it arrives in milestone M5")
			case cmd.Flags().Changed("window"):
				return exitcode.Usagef("--window sets the --estimate window; it arrives in milestone M5")
			case contextName == "":
				return exitcode.Usagef("--context is required; nomo never uses the current context")
			case len(args) == 0:
				return exitcode.Usagef("check needs at least one FILE or DIR")
			}
			docs, err := manifest.ReadPaths(args)
			if err != nil {
				return err
			}
			if len(docs) == 0 {
				return exitcode.Usagef("no YAML or JSON documents found in %s", strings.Join(args, " "))
			}
			k, err := a.NewKube(contextName)
			if err != nil {
				return err
			}
			res, err := gatherCheck(cmd.Context(), a, k, docs)
			if err != nil {
				return err
			}
			env := checkEnvelope(res, contextName, explain)
			env.SetExitFromFindings(a.FailOn)
			k.Warnings.DrainInto(env)
			return a.Emit(env, checkTable(env))
		}),
	}
	f := cmd.Flags()
	f.StringVar(&contextName, "context", "", "kubeconfig context to evaluate against (required)")
	f.BoolVar(&explain, "explain-selector", false, "show which identity labels each selector matched or missed")
	f.BoolVar(&estimate, "estimate", false, "replay recorded history (milestone M5; not available yet)")
	f.StringVar(&window, "window", "", "history window for --estimate (milestone M5; not available yet)")
	return cmd
}

// checkItem is one CheckResult item. Type is "flip", "widening", "l7-bypass"
// or "selector" (--explain-selector). Strings from the cluster or the policy
// files sit in Observed.
type checkItem struct {
	Type      string        `json:"type"`
	Direction string        `json:"direction,omitempty"`
	Before    *bool         `json:"before,omitempty"` // flip: default-deny before the change
	After     *bool         `json:"after,omitempty"`  // flip: default-deny after the change
	Port      int32         `json:"port,omitempty"`
	Protocol  string        `json:"protocol,omitempty"`
	Identity  int64         `json:"identity,omitempty"`
	Matched   *bool         `json:"matched,omitempty"` // selector
	Rule      string        `json:"rule,omitempty"`    // selector: "spec" or "specs[N]"
	Observed  checkObserved `json:"observed"`
}

type checkObserved struct {
	Namespace    string             `json:"namespace,omitempty"` // the endpoint's namespace
	Endpoint     string             `json:"endpoint,omitempty"`  // the CiliumEndpoint name
	Candidate    string             `json:"candidate,omitempty"` // candidate child name
	Policy       string             `json:"policy,omitempty"`    // selector: child name
	Requirements []checkRequirement `json:"requirements,omitempty"`
}

type checkRequirement struct {
	Requirement string `json:"requirement"`
	Met         bool   `json:"met"`
}

// checkEnvelope builds the CheckResult envelope. Complete is false when any
// finding is inconclusive.
func checkEnvelope(res *checkResult, contextName string, explain bool) *envelope.Envelope {
	env := envelope.New("CheckResult", envelope.Estimate, envelope.DataPathAPIServer)
	env.Context = contextName
	an := res.Analysis
	for _, f := range an.Flips {
		before, after := f.Before, f.After
		env.Items = append(env.Items, checkItem{Type: "flip", Direction: string(f.Direction), Before: &before, After: &after,
			Identity: f.Endpoint.Identity, Observed: checkObserved{Namespace: f.Endpoint.Namespace, Endpoint: f.Endpoint.Name}})
	}
	for _, w := range an.Widening {
		env.Items = append(env.Items, checkItem{Type: "widening", Direction: string(w.Direction), Identity: w.Endpoint.Identity,
			Observed: checkObserved{Namespace: w.Endpoint.Namespace, Endpoint: w.Endpoint.Name, Candidate: w.Candidate}})
	}
	for _, b := range an.L7Bypass {
		env.Items = append(env.Items, checkItem{Type: "l7-bypass", Direction: string(b.Direction), Port: b.Port, Protocol: b.Protocol,
			Identity: b.Endpoint.Identity, Observed: checkObserved{Namespace: b.Endpoint.Namespace, Endpoint: b.Endpoint.Name, Candidate: b.Candidate}})
	}
	if explain {
		env.Items = append(env.Items, checkExplainItems(res)...)
	}
	env.Findings = append(env.Findings, an.Findings...)
	for _, f := range an.Findings {
		if f.Severity == findings.Inconclusive {
			env.Complete = false
		}
	}
	return env
}

// checkExplainItems returns one "selector" item per rendered rule and
// endpoint that the selector matched or missed by exactly one requirement.
func checkExplainItems(res *checkResult) []any {
	var out []any
	for _, c := range res.Children {
		o := c.Child.Object
		for _, rs := range checkSelectors(o) {
			for _, e := range res.Endpoints {
				ex, err := selector.Explain(rs.selector, o.GetNamespace(), res.Config, e)
				if err != nil {
					break // Analyze already reported SPEC-002 for this child
				}
				unmet := 0
				reqs := make([]checkRequirement, len(ex.Requirements))
				for i, r := range ex.Requirements {
					reqs[i] = checkRequirement{Requirement: r.Requirement, Met: r.Met}
					if !r.Met {
						unmet++
					}
				}
				if unmet > 1 {
					continue
				}
				matched := ex.Matched
				out = append(out, checkItem{Type: "selector", Matched: &matched, Rule: rs.rule, Identity: e.Identity,
					Observed: checkObserved{Namespace: e.Namespace, Endpoint: e.Name, Policy: o.GetName(), Requirements: reqs}})
			}
		}
	}
	return out
}

type checkRuleSelector struct {
	rule     string
	selector map[string]any
}

// checkSelectors returns the endpointSelector of spec and of each specs
// entry. Rules with a nodeSelector select nodes and are skipped.
func checkSelectors(o *unstructured.Unstructured) []checkRuleSelector {
	var out []checkRuleSelector
	if es, ok, _ := unstructured.NestedMap(o.Object, "spec", "endpointSelector"); ok {
		out = append(out, checkRuleSelector{rule: "spec", selector: es})
	}
	specs, _, _ := unstructured.NestedSlice(o.Object, "specs")
	for i, s := range specs {
		if m, ok := s.(map[string]any); ok {
			if es, ok := m["endpointSelector"].(map[string]any); ok {
				out = append(out, checkRuleSelector{rule: fmt.Sprintf("specs[%d]", i), selector: es})
			}
		}
	}
	return out
}

func checkPosture(defaultDeny bool) string {
	if defaultDeny {
		return "default-deny"
	}
	return "allow-all"
}

// checkTable prints the items of a CheckResult envelope. Emit adds the findings.
func checkTable(env *envelope.Envelope) TableFunc {
	return func(w io.Writer) error {
		var flips, widening, bypass, selectors []checkItem
		for _, it := range env.Items {
			ci, ok := it.(checkItem)
			if !ok {
				continue
			}
			switch ci.Type {
			case "flip":
				flips = append(flips, ci)
			case "widening":
				widening = append(widening, ci)
			case "l7-bypass":
				bypass = append(bypass, ci)
			case "selector":
				selectors = append(selectors, ci)
			}
		}
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintf(tw, "Default-deny flips: %d\n", len(flips))
		for _, f := range flips {
			fmt.Fprintf(tw, "  %s\t%s/%s\t%s -> %s\n", f.Direction, clean(f.Observed.Namespace), clean(f.Observed.Endpoint), checkPosture(*f.Before), checkPosture(*f.After))
		}
		fmt.Fprintf(tw, "Widening, candidate allows that apply at once: %d\n", len(widening))
		for _, x := range widening {
			fmt.Fprintf(tw, "  %s\t%s/%s\tcandidate %s\n", x.Direction, clean(x.Observed.Namespace), clean(x.Observed.Endpoint), clean(x.Observed.Candidate))
		}
		fmt.Fprintf(tw, "L7 bypass, L7 filtering off during evaluation: %d\n", len(bypass))
		for _, x := range bypass {
			fmt.Fprintf(tw, "  %s\t%s/%s\t%d/%s\tcandidate %s\n", x.Direction, clean(x.Observed.Namespace), clean(x.Observed.Endpoint), x.Port, x.Protocol, clean(x.Observed.Candidate))
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		for _, s := range selectors {
			verdict := "missed"
			if *s.Matched {
				verdict = "matched"
			}
			fmt.Fprintf(w, "Selector %s %s on %s/%s: %s\n", clean(s.Observed.Policy), s.Rule, clean(s.Observed.Namespace), clean(s.Observed.Endpoint), verdict)
			for _, r := range s.Observed.Requirements {
				mark := " "
				if r.Met {
					mark = "x"
				}
				fmt.Fprintf(w, "    [%s] %s\n", mark, clean(r.Requirement))
			}
		}
		return nil
	}
}
```

**Step 4: Run it and watch it pass.**

```bash
go test ./internal/cli/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/cli`.

**Step 5: Commit.**

```bash
gofmt -l internal/cli
make lint
git add internal/cli/cmd_check.go internal/cli/cmd_check_explain_test.go
git commit -F - <<'EOF'
feat(cli): add check --explain-selector

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

Expected: `gofmt -l` prints nothing, and `make lint` ends with `0 issues.`

### M0.06-T17: `runCheck` reads nomothetes-info from a newer operator

Do this task after T15 and before T16.

Design §10 supports a `nomo` one release behind the operator (N and N−1). A newer operator adds fields to nomothetes-info: M0.04-T9 adds `queryApiExposure`, and M1 adds recorder fields. If `nomoinfo.FromConfigMap` rejected unknown fields, `check` would fail with exit 4 on every cluster whose operator is one release ahead. So would `plan` (M0.07), because it calls `runCheck`. Design §16.3 item 6 settles this: `nomo` ignores unknown fields in nomothetes-info. M0.01-T19 makes `FromConfigMap` ignore them while still requiring schema `nomothetes.io/info/v1`. That change does not belong to this plan. This task pins the behaviour at the point where `check` depends on it.

This task writes no production code. `checkReadInfo` (T13) returns any `FromConfigMap` error as an environment error (exit 4) and passes a decoded Info on unchanged, so `cmd_check.go` needs no change once `FromConfigMap` is relaxed.

Test design: one table with two rows, run through `runCheck` against the standard fixture and the first-policy MP from T13.
- Row 1 appends a field that no plan defines (`addedByANewerOperator`) to the JSON the operator writes. The name stays unknown after M0.04-T9 and M1 add their fields, so the row keeps its meaning. `check` must evaluate as if the field were absent: one CNP-001 flip and exit 1, exactly what `TestRunCheckFirstPolicy` expects with no extra field.
- Row 2 changes only the schema string to `nomothetes.io/info/v2`. `runCheck` must fail with an environment error (exit 4) that names the schema, and return no findings. This row stops the relaxation from also dropping the schema check, and stops another schema from becoming a finding again.

Decided by the owner on 2026-12-03 (design §10 and §16.3 item 4): a nomothetes-info with another schema is CLI/operator skew outside N and N−1. It is an environment error (exit 4) and no consent clears it, `--accept inconclusive` included. EVAL-004 keeps only a nomothetes-info that is not found or stale, and unknown Cilium configuration. Row 2 pins this where `plan` depends on it: `runCheck` returns an error, not a finding, so `plan` (M0.07) never sees a finding that `--accept inconclusive` could clear. T13's `checkReadInfo` and this row were written together for that decision; do not change one without the other.

**Files:**
- Modify: `internal/cli/cmd_check_test.go`

**Step 1: Write the test.** Append this to the end of `internal/cli/cmd_check_test.go`, after one blank line. It needs no new imports.

```go
// TestRunCheckInfoSkew pins design §10's N and N−1 skew support where check
// depends on it. A newer operator adds fields to nomothetes-info (M0.04 adds
// queryApiExposure, M1 adds recorder fields). This nomo must ignore them and
// evaluate. Another schema is skew outside N and N−1: an environment error
// (exit 4), not a finding, so no consent can clear it (design §16.3 item 4).
func TestRunCheckInfoSkew(t *testing.T) {
	v1 := checkInfoCM(t, checkInfo(nil)).Data[nomoinfo.DataKey]
	cases := []struct {
		name   string
		raw    string
		want   []findings.Code // nil: runCheck must return an environment error
		flips  int
		exit   int
		errHas string
	}{
		{"a field from a newer operator", strings.TrimSuffix(v1, "}") + `,"addedByANewerOperator":{"enabled":true}}`,
			[]findings.Code{findings.CNP001}, 1, 1, ""},
		{"another schema", strings.Replace(v1, nomoinfo.Schema, "nomothetes.io/info/v2", 1),
			nil, 0, exitcode.Environment, `"nomothetes.io/info/v2"`},
	}
	for _, c := range cases {
		f := standardFixture(t)
		cm := checkInfoCM(t, checkInfo(nil))
		cm.Data[nomoinfo.DataKey] = c.raw
		f.core = []runtime.Object{cm}
		docs, _ := checkDocs(t, apiIngressMP)
		an, err := runCheck(context.Background(), testCheckApp(), f.kube(t), docs)
		if c.want == nil {
			if err == nil {
				t.Errorf("%s: findings = %v; want an environment error (exit 4) that no consent clears", c.name, checkCodes(an.Findings))
			} else if exitcode.Code(err) != c.exit || !strings.Contains(err.Error(), c.errHas) {
				t.Errorf("%s: error %q exits %d; want exit %d and %s", c.name, err, exitcode.Code(err), c.exit, c.errHas)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got := checkCodes(an.Findings); !slices.Equal(got, c.want) {
			t.Errorf("%s: findings = %v, want %v; findings: %+v", c.name, got, c.want, an.Findings)
			continue
		}
		if len(an.Flips) != c.flips || findings.ExitCode(an.Findings, findings.FailOnBlocking) != c.exit {
			t.Errorf("%s: flips = %+v, want %d; exit must be %d", c.name, an.Flips, c.flips, c.exit)
		}
	}
}
```

**Step 2: Run it.**

```bash
go test ./internal/cli/ -run TestRunCheckInfoSkew -v
```

Expected: `--- PASS: TestRunCheckInfoSkew` and `ok  	github.com/nomothetes/nomothetes/internal/cli`. The test passes as soon as it is written, because the code it checks belongs to M0.01-T19 and to T13 of this plan. That is the expected result here, not a sign of a weak test. The replay also ran it against a strict decoder (`json.Decoder` with `DisallowUnknownFields`), where it failed like this. The unknown field makes `FromConfigMap` fail, and T13's `checkReadInfo` returns that as an environment error:

```
=== RUN   TestRunCheckInfoSkew
    cmd_check_test.go:581: a field from a newer operator: read ConfigMap nomothetes-system/nomothetes-info: nomothetes-info: json: unknown field "addedByANewerOperator" (CLI/operator skew beyond N and N-1 is unsupported; no consent clears this)
--- FAIL: TestRunCheckInfoSkew (0.05s)
FAIL
```

If you see that failure, `FromConfigMap` still rejects unknown fields: your tree lacks M0.01-T19 as planned (design §16.3 item 6). Stop. Do not work around it in `cmd_check.go` or weaken this test. Bring M0.01-T19's `FromConfigMap` into your tree, then rerun this step.

If row 2 fails with `another schema: findings = [CNP-001]; want an environment error (exit 4) that no consent clears`, the relaxed `FromConfigMap` no longer checks the schema. That is a defect in the M0.01 change. Report it there; do not change this test. `TestRunCheckEnvironmentErrors` (T13) fails at the same time, on its `nomothetes-info has another schema` row.

If row 2 fails with `another schema: findings = [EVAL-004]; want an environment error (exit 4) that no consent clears`, your `checkReadInfo` still turns a `FromConfigMap` error into EVAL-004, the rule before the owner's decision of 2026-12-03. Take T13's `checkReadInfo` as this plan gives it; do not change this test to expect EVAL-004.

**Step 3: Run the package.**

```bash
go test ./internal/cli/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/cli`.

**Step 4: Commit.**

```bash
gofmt -l internal/cli
make lint
git add internal/cli/cmd_check_test.go
git commit -F - <<'EOF'
test(cli): pin nomothetes-info version skew in runCheck

check must read nomothetes-info written by a newer operator, whose
extra fields this nomo does not know (design section 10: N and N-1).
A different schema is skew outside N and N-1: an environment error
(exit 4) that no consent clears (design section 16.3 item 4).

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

Expected: `gofmt -l` prints nothing, and `make lint` ends with `0 issues.`

### M0.06-T18: `check` names what `plan --accept inconclusive` clears

Do this task after T17 and before T16.

Design §16.3 item 4 (owner decision of 2026-12-03): `plan --accept inconclusive` writes a plan on exit 3 when every inconclusive finding takes that consent, and `apply` recomputes and honours it. M0.01-T13 gives EVAL-001 to EVAL-004 the consent `inconclusive` and gives trust findings (VER-001 from M0.05, WAVE-002 from M0.07) none. `check` has no `--accept` and applies no consent, so its exit code does not change: a cannot-evaluate result exits 3 and `complete` stays false. What changes is that `check` says which of its inconclusive findings that consent clears, so the reader knows before running `plan` whether `--accept inconclusive` is an option:
- **JSON:** nothing new. Every finding already carries `consent` from the catalogue (`findings.New`) and `consented: false`. The test pins `"consent":"inconclusive","consented":false` on EVAL-004.
- **Table:** one line after the item counts, `Cannot evaluate, plan --accept inconclusive clears: EVAL-004`. An inconclusive finding that no consent clears gets `Cannot evaluate, no consent clears: <codes>` instead. `check` emits none today; the line exists so that the table never promises more than `plan` does.
- **`--help`:** says that `check` takes no `--accept`, names the consent, and says that `check` still exits 3.

`checkInconclusive` decides with `findings.ApplyConsents`, which reads each code's consent from the catalogue (M0.01-T13). So `check` and `plan` agree by construction, and a finding whose `Consent` field was set by hand cannot change the line.

Test design: `TestCheckCommandNamesWhatInconclusiveClears` runs the command against the standard fixture without nomothetes-info (EVAL-004), in JSON, as a table and with `--help`. `TestCheckInconclusiveSplitsByCatalogue` calls `checkInconclusive` and `checkTable` with EVAL-004, EVAL-001 twice, a hand-built VER-999 that claims the consent `inconclusive` (it stands in for a trust finding), and CNP-001. It also checks that no line appears when no finding is inconclusive. Mutations run on 2026-12-03: deciding from the finding's own `Consent` field instead of `ApplyConsents` fails `TestCheckInconclusiveSplitsByCatalogue` (`clearable [EVAL-001 EVAL-004 VER-999], other []`), and dropping `ConsentInconclusive` from EVAL-004 in the catalogue fails both new tests and `TestRunCheckCannotEvaluate`.

**Files:**
- Modify: `internal/cli/cmd_check.go`
- Test: `internal/cli/cmd_check_consent_test.go`

**Step 1: Write the failing test.**

`internal/cli/cmd_check_consent_test.go`:

```go
package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/nomothetes/nomothetes/internal/envelope"
	"github.com/nomothetes/nomothetes/internal/exitcode"
	"github.com/nomothetes/nomothetes/internal/findings"
)

// TestCheckCommandNamesWhatInconclusiveClears: check applies no consent, so a
// cannot-evaluate result exits 3 and stays incomplete. Its output names the
// plan consent that clears it (design §16.3 item 4).
func TestCheckCommandNamesWhatInconclusiveClears(t *testing.T) {
	_, path := checkDocs(t, apiIngressMP)
	f := standardFixture(t)
	f.core = nil // no nomothetes-info: EVAL-004
	k := f.kube(t)

	code, out, _ := runCheckCommand(t, k, path, "--context", "c", "-o", "json")
	var env struct {
		Complete bool `json:"complete"`
		ExitCode int  `json:"exitCode"`
		Findings []struct {
			Code      string `json:"code"`
			Consent   string `json:"consent"`
			Consented bool   `json:"consented"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if code != exitcode.Inconclusive || env.ExitCode != exitcode.Inconclusive || env.Complete {
		t.Fatalf("check must exit 3 and stay incomplete: code %d, envelope %+v", code, env)
	}
	if len(env.Findings) != 1 || env.Findings[0].Code != "EVAL-004" || env.Findings[0].Consent != "inconclusive" || env.Findings[0].Consented {
		t.Fatalf("findings = %+v; want EVAL-004 with consent inconclusive, not consented", env.Findings)
	}

	_, table, _ := runCheckCommand(t, k, path, "--context", "c", "-o", "table")
	for _, want := range []string{
		"Cannot evaluate, plan --accept inconclusive clears: EVAL-004\n",
		"exit 3 (inconclusive)\n",
	} {
		if !strings.Contains(table, want) {
			t.Errorf("table lacks %q:\n%s", want, table)
		}
	}
	if strings.Contains(table, "no consent clears") {
		t.Errorf("EVAL-004 takes the consent inconclusive:\n%s", table)
	}

	_, help, _ := runCheckCommand(t, k, "--help")
	for _, want := range []string{"check takes no --accept", "plan --accept inconclusive", "check still exits 3"} {
		if !strings.Contains(help, want) {
			t.Errorf("help lacks %q:\n%s", want, help)
		}
	}
}

// TestCheckInconclusiveSplitsByCatalogue: whether --accept inconclusive clears
// a finding comes from the catalogue, as in findings.ApplyConsents, never from
// the finding. VER-999 stands in for a trust finding (VER-001 in M0.05,
// WAVE-002 in M0.07) and claims the consent: check never emits such a
// finding, but the table must not promise that a consent clears it.
func TestCheckInconclusiveSplitsByCatalogue(t *testing.T) {
	forged := findings.Finding{Code: "VER-999", Severity: findings.Inconclusive, Consent: findings.ConsentInconclusive}
	fs := []findings.Finding{
		findings.New(findings.EVAL004, findings.Observed{}),
		findings.New(findings.EVAL001, findings.Observed{Name: "a"}),
		findings.New(findings.EVAL001, findings.Observed{Name: "b"}),
		forged,
		findings.New(findings.CNP001, findings.Observed{}),
	}
	clearable, other := checkInconclusive(fs)
	if strings.Join(clearable, ",") != "EVAL-001,EVAL-004" || strings.Join(other, ",") != "VER-999" {
		t.Fatalf("clearable %v, other %v; want [EVAL-001 EVAL-004] and [VER-999]", clearable, other)
	}

	env := envelope.New("CheckResult", envelope.Estimate, envelope.DataPathAPIServer)
	env.Findings = fs
	var b strings.Builder
	if err := checkTable(env)(&b); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Cannot evaluate, plan --accept inconclusive clears: EVAL-001, EVAL-004\n",
		"Cannot evaluate, no consent clears: VER-999\n",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("table lacks %q:\n%s", want, b.String())
		}
	}

	none := envelope.New("CheckResult", envelope.Estimate, envelope.DataPathAPIServer)
	none.Findings = []findings.Finding{findings.New(findings.CNP001, findings.Observed{})}
	b.Reset()
	if err := checkTable(none)(&b); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "Cannot evaluate") {
		t.Errorf("no finding is inconclusive, so no line:\n%s", b.String())
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/cli/
```

Expected: a build failure, `undefined: checkInconclusive`.

**Step 3: Write the implementation.** Five edits in `internal/cli/cmd_check.go`, all in the code T15 wrote. First, in the `Long` help of `newCheckCmd`, find:

```go
Exit codes: 0 pass, 1 blocking finding, 2 usage, 3 cannot evaluate,
4 environment.`,
```

and replace it with:

```go
check takes no --accept and applies no consent. In JSON output each
finding's "consent" names the plan --accept value that clears it.
plan --accept inconclusive clears the cannot-evaluate findings EVAL-001
to EVAL-004 (never VER-001 or WAVE-002); check still exits 3 for them.

Exit codes: 0 pass, 1 blocking finding, 2 usage, 3 cannot evaluate,
4 environment.`,
```

Second, find the doc comment of `checkEnvelope`:

```go
// checkEnvelope builds the CheckResult envelope. Complete is false when any
// finding is inconclusive.
```

and replace it with:

```go
// checkEnvelope builds the CheckResult envelope. Complete is false when any
// finding is inconclusive, whether or not a consent clears it: check applies
// no consent, so every finding keeps Consented false and the exit code is
// findings.ExitCode of the findings as they are. A finding's Consent names
// the plan --accept value that clears it ("inconclusive" for EVAL-001 to
// EVAL-004, design §16.3 item 4).
```

Third, find:

```go
func checkPosture(defaultDeny bool) string {
```

and replace it with:

```go
// checkInconclusive returns the codes of the inconclusive findings in fs,
// sorted and without duplicates, split by whether `plan --accept
// inconclusive` clears them (design §16.3 item 4). It asks
// findings.ApplyConsents, which reads each code's consent from the
// catalogue, so check and plan agree: EVAL-001 to EVAL-004 are clearable,
// and any other inconclusive code (VER-001, WAVE-002) is not. It only
// reports: check applies no consent, and a cannot-evaluate result still
// exits 3.
func checkInconclusive(fs []findings.Finding) (clearable, other []string) {
	for _, f := range findings.ApplyConsents(fs, []findings.Consent{findings.ConsentInconclusive}) {
		if f.Severity != findings.Inconclusive {
			continue
		}
		if f.Consented {
			clearable = append(clearable, string(f.Code))
		} else {
			other = append(other, string(f.Code))
		}
	}
	slices.Sort(clearable)
	slices.Sort(other)
	return slices.Compact(clearable), slices.Compact(other)
}

func checkPosture(defaultDeny bool) string {
```

Fourth, find the doc comment of `checkTable`:

```go
// checkTable prints the items of a CheckResult envelope. Emit adds the findings.
```

and replace it with:

```go
// checkTable prints the items of a CheckResult envelope and names the
// inconclusive findings that `plan --accept inconclusive` clears (and any that
// no consent clears). Emit adds the findings.
```

Fifth, in `checkTable`, find:

```go
		if err := tw.Flush(); err != nil {
			return err
		}
		for _, s := range selectors {
```

and replace it with:

```go
		if err := tw.Flush(); err != nil {
			return err
		}
		clearable, other := checkInconclusive(env.Findings)
		if len(clearable) > 0 {
			fmt.Fprintf(w, "Cannot evaluate, plan --accept inconclusive clears: %s\n", strings.Join(clearable, ", "))
		}
		if len(other) > 0 {
			fmt.Fprintf(w, "Cannot evaluate, no consent clears: %s\n", strings.Join(other, ", "))
		}
		for _, s := range selectors {
```

`cmd_check.go` already imports `fmt`, `slices` and `strings`, so the import block does not change.

**Step 4: Run it and watch it pass.**

```bash
go test ./internal/cli/
go test ./internal/cli/ -run 'TestCheckCommandNamesWhatInconclusiveClears|TestCheckInconclusiveSplitsByCatalogue|TestRunCheckCannotEvaluate' -v | grep -c '^--- PASS'
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/cli`, then `3`.

**Step 5: Commit.**

```bash
gofmt -l internal/cli
make lint
git add internal/cli/cmd_check.go internal/cli/cmd_check_consent_test.go
git commit -F - <<'EOF'
feat(cli): say what plan --accept inconclusive clears in check

check applies no consent, so a cannot-evaluate result still exits 3.
Its table and help now name the inconclusive findings that the plan
consent inconclusive clears (design section 16.3 item 4): EVAL-001 to
EVAL-004, never a trust finding such as VER-001 or WAVE-002.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

Expected: `gofmt -l` prints nothing, and `make lint` ends with `0 issues.`

### M0.06-T16: Final verification

Nothing new is written in this task unless a check fails. If one fails, fix it in the task that owns the file and commit the fix as `fix(selector): ...` or `fix(cli): ...`.

**Step 1: Formatting, lint and unit tests.**

```bash
make fmt-check
make lint
make test
```

Expected: `fmt-check` prints nothing; `lint` ends with `0 issues.`; `test` prints `ok` for every package, including `internal/selector` and `internal/cli`.

**Step 2: No stubs and no new dependencies.**

```bash
ls internal/selector/stub.go internal/selector/stub_test.go internal/cli/stub_check.go 2>&1 | grep -c "No such file"
git diff main -- go.mod go.sum | wc -l
```

Expected: `3`, then `0`.

**Step 3: Coverage.**

```bash
go test -cover ./internal/selector/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/selector` with `coverage:` at 85% or more of statements (the replay measured about 92%).

**Step 4: The command without a cluster.** These checks need no API server, because flags are validated before any client is built.

```bash
make build
bin/nomo check --help | grep -cE '^ +--(context|explain-selector|estimate|window) '
bin/nomo check policy.yaml --context x --estimate | grep -o '"serverMessages":\[[^]]*\]'; echo "exit=${PIPESTATUS[0]}"
bin/nomo check policy.yaml | grep -o '"serverMessages":\[[^]]*\]'; echo "exit=${PIPESTATUS[0]}"
```

Expected: `4`; then `"serverMessages":["--estimate replays recorded history; it arrives in milestone M5"]`, the stderr line `nomo: exit 2 (usage)` and `exit=2`; then `"serverMessages":["--context is required; nomo never uses the current context"]`, `nomo: exit 2 (usage)` and `exit=2`. The file need not exist: flags are checked first. Run these lines in bash: `PIPESTATUS` is a bash variable.

The live check against a kind cluster is part of M0.09 (`test/e2e`), which runs `nomo check` on the rewritten demo fixtures. Its floor profile is Kubernetes 1.33 with Cilium 1.18.17 (design §16.3 item 1). M0.09 also owns the run on the k3s floor host (single-node k3s v1.33.13+k3s2, Cilium 1.18.17, arm64; by default a local Lima VM since 2026-12-11, when the DGX Spark left M0), which never gates CI. Nothing in this plan needs a cluster of a particular Kubernetes minor.

## Done when

- [ ] `make fmt-check` prints nothing, `make lint` reports `0 issues.` and `make test` passes for every package.
- [ ] `internal/selector/stub.go`, `internal/selector/stub_test.go` and `internal/cli/stub_check.go` are deleted, and `go doc ./internal/selector` shows every M0.01-T23 signature unchanged plus `ErrNoIdentity`.
- [ ] `go.mod` and `go.sum` are unchanged.
- [ ] `Matches` and `Explain` apply Cilium's scoping: a CNP selector never selects another namespace; a CCNP `{}` selects every endpoint; `In [x]` plus `DoesNotExist` never matches.
- [ ] `Evaluate` counts CNPs, CCNPs and (when enabled) NetworkPolicies, honours `enableDefaultDeny: false` only while `enable-non-default-deny-policies` is true, treats init endpoints as default-deny and skips policies the agent would refuse.
- [ ] `Analyze` reports flips from primaries only (CNP-001, CNP-002, CNP-007), widening (CNP-011) and l7-bypass (CNP-009) from candidates, CNP-003, CNP-008, CNP-012 and SPEC-002, and EVAL-001 with no evaluation when tiered policies exist.
- [ ] `runCheck` reports EVAL-001, EVAL-002, EVAL-003 or EVAL-004 and evaluates no endpoint whenever the cluster cannot be evaluated; it finds tiered kinds through discovery at any served version; its findings name the policy file, line and MP; malformed documents are usage errors (exit 2); a nomothetes-info that `FromConfigMap` cannot read is an environment error (exit 4), not EVAL-004 (`TestRunCheckEnvironmentErrors`).
- [ ] `TestRunCheckCannotEvaluate` (T13) shows that every cannot-evaluate result is unconsented in `runCheck`, is cleared (`findings.Cleared`) once `--accept inconclusive` is applied, and still exits 3 (design §16.3 item 4).
- [ ] `TestRunCheckInfoSkew` (T17) passes: `runCheck` evaluates normally when nomothetes-info carries a field this `nomo` does not know (design §10 and §16.3 item 6, N and N−1), and returns an environment error (exit 4) and no findings for another schema, so no consent clears it (design §10 and §16.3 item 4).
- [ ] `nomo check` against a cluster it cannot evaluate exits 3 with `complete: false`; its EVAL-* findings read `consent: inconclusive` and `consented: false`; the table prints `Cannot evaluate, plan --accept inconclusive clears: <codes>`; `--help` says that `check` takes no `--accept` and still exits 3 (T18).
- [ ] `checkSource` (T13) renders an MP or CMP with the live object's uid, and its doc comment says that a candidate name for an MP or CMP not yet in the cluster is provisional.
- [ ] `nomo check FILE... --context C` prints a `CheckResult` envelope (evidence `estimate`, data path `apiserver`) with `flip`, `widening` and `l7-bypass` items, and exits 0, 1 or 3 from its findings.
- [ ] `--explain-selector` adds `selector` items with each requirement and whether it was met; `--estimate` and `--window` exit 2 naming milestone M5; a missing `--context` exits 2.
- [ ] Every commit message ends with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
