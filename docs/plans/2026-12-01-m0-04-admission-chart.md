# Nomothetes M0.04 Admission and Chart Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Ship the three ValidatingAdmissionPolicies (authorizer, children-guard, crd-guard) with the operator's guard and protected-namespace check, the Helm chart `charts/nomothetes`, and the leader-only `nomothetes-info` publisher, each proven by envtest on Kubernetes 1.33.0 (the floor, design §16.3 item 1), 1.36.2 and 1.37.0 and by helm tests. The chart refuses clusters older than Kubernetes 1.33.

**Architecture:** `internal/admission` builds the VAPs and bindings as Go objects from `opconfig.Config`; only six configuration values (operator username, system deleters, GitOps appliers, break-glass groups, protected namespaces, enabled kinds) enter the CEL, each as the whole expression of one VAP variable. A generator (`hack/genchart`) writes the chart's admission template from the same builders with those variables templated, and a chart test proves that `helm template` renders objects the guard's `Compare` accepts. The publisher in `internal/nomoinfo` runs as a leader-only manager Runnable, reads only named objects through an uncached reader (matching the chart's name-scoped RBAC) and publishes the same Cilium facts M0.03's reconciler acts on.

**Tech Stack:** Go toolchain go1.27.4 (go.mod `go 1.26.0`); sigs.k8s.io/controller-runtime v0.25.3; k8s.io/api, apimachinery, client-go, apiextensions-apiserver v0.37.3; github.com/go-logr/logr v1.4.3 (already in go.sum); sigs.k8s.io/yaml v1.6.0; controller-gen v0.23.0; setup-envtest v0.25.3 with envtest binaries 1.33.0, 1.36.2, 1.37.0; Helm 3.19.0 (needs 3.10+ for `--set-json`; without `--kube-version` it renders for Kubernetes v1.34.0, which the chart's `>=1.33.0-0` admits); golangci-lint v2.15.0. Images: `golang:1.27.4-trixie` and `gcr.io/distroless/static-debian13:nonroot`, pinned by digest.

**Depends on:** `2026-12-01-m0-01-foundation.md`, every task (in particular T3 Makefile and envtest binaries, T4 well-known names, T6 and T7 the API and CRDs, T9 `kinds`, T12 `canon`, T13 the bound consents annotation (`findings.BindConsents`, `FormatConsentAnnotation`, `ParseConsentAnnotation`, `ConsentsFor`), T19 `nomoinfo`, T20 `opconfig`, T21 `render` types and `render.DesiredSpecHash`, T24 the admission contract, T29 the Kubernetes floor constants in `internal/version`). `2026-12-01-m0-02-render.md`: none of its functions; only the `render.Result` and `render.Child` types, which M0.01 owns. `2026-12-01-m0-03-reconcile.md`, used by task M0.04-T18 only: T3 (`controller.NewCiliumFacts`, `FactsSource`, `FactsFunc`, `Facts`) and T14 (`cmd/operator/main.go` and its flags). M0.04 runs after M0.03.

**Design refs:** §3 (VAPs, RBAC, protected namespaces, guard, cleanup), §5 (operator CNP, nomothetes-info, queryApiExposure), §9 (boundaries), §10 (failure table), §11 (envtest cases, "every chart value is read"), §12 (chart values, CRDs as templates, floors), §16.3 (owner decisions of 2026-12-03: the 1.33 floor, consents bound to content, nomothetes-info skew).

---

## Read this first

### What this plan produces

| Path | What |
|---|---|
| `internal/admission/` | `literals.go`, `policies.go` (the three VAPs, `ExpectedObjects`), `compare.go` (`Compare`), `protected.go` (`CheckProtected`), `guard.go` (`NewGuard`, `GuardResult.Info`), `chart.go` (`ChartTemplate`); unit tests; envtest suites for every VAP rule. `stub.go` and `stub_test.go` are deleted. |
| `internal/nomoinfo/` | `exposure.go`, `visibility.go`, `publisher.go` and tests; one additive field on `Info` (CONTRACT CHANGE, task T9). |
| `internal/chartgen/`, `hack/genchart/` | The generator for the CRD, admission and family-RBAC chart templates. |
| `charts/nomothetes/` | The chart: CRDs as templates, Deployment, operator and user RBAC, VAPs, operator CNP, `nomothetes-config`, `nomothetes-info`, `values.schema.json`. |
| `test/chart/` | helm lint, template, schema and value-coverage tests; an envtest suite that applies the rendered RBAC and checks it with SubjectAccessReviews and restricted Pod Security. |
| `test/crds/` | Minimal test CRDs for CiliumNetworkPolicy, CiliumClusterwideNetworkPolicy and TracingPolicy, for this plan's envtest suites. (M0.03 keeps its own in `internal/controller/testdata/{crds,crds-later}/`. Both sets stay for M0; see cross-plan resolution 2.) |
| `Dockerfile`, `.dockerignore` | The distroless, non-root operator image the chart runs. |
| `cmd/operator/info.go` | `addInfoPublisher`, called with one line from M0.03's `main.go`; it feeds the publisher M0.03's Cilium facts. |
| `Makefile` | New targets `chart`, `chart-test`, `docker-build` (appended; nothing else changes). |

### How the pieces fit

```
opconfig.Config ──literalsFor──> 6 CEL literals ──build──> 3 VAPs + 3 bindings (ExpectedObjects)
      ^                                                   │                 │
      │ parse                                             │ Compare         │ ChartTemplate (literals → Helm includes)
nomothetes-config  <──helm template── charts/nomothetes <─┴─ hack/genchart ─┘
      │                                   │
      │                                   └── VAP objects  ──test/chart──> Compare(ExpectedObjects(cfg), rendered) == none
      v
operator: NewGuard(reader, cfg).Check  ──>  Ready=False GuardMissing on any mismatch (M0.03)
          Publisher (leader, 1/min)    ──>  nomothetes-info: guard, cilium-config, versions, queryApiExposure
```

### Rules carried from M0.01 (the contract)

- Signatures in `internal/admission/types.go`, `internal/nomoinfo/nomoinfo.go` and every other M0.01 file are fixed. This plan adds new exported identifiers only in new files, except one CONTRACT CHANGE in task T9 (an additive struct field), committed alone as `refactor(contract): ...`.
- envtest files start with `//go:build envtest`. `make test` runs no API server.
- Never run `gofmt -w` on a directory. Check with `make fmt-check` (it runs `gofmt -l`), and format only the files a task created or changed, by name.
- Every commit uses a conventional message ending with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`, written with `git commit -F -` and a heredoc.
- Run every command from the repository root.

### Running one envtest package on one version

`make envtest` runs every envtest package on 1.37.0. To run one package on one version, after M0.01 downloaded the binaries (`make envtest-matrix`):

```bash
for v in 1.33.0 1.36.2 1.37.0; do
  KUBEBUILDER_ASSETS="$(bin/setup-envtest-v0.25.3 use $v --bin-dir "$PWD/bin/k8s" -i -p path)" \
    go test -tags envtest -count=1 ./internal/admission/
done
```

`--bin-dir` must be absolute: `go test` runs inside the package directory. `-i` uses only installed binaries, so no network is needed. 1.33.0 is the floor (M0.01's `version.EnvtestFloorVersion` and the first entry of the Makefile's `ENVTEST_K8S_VERSIONS`).

### VAP rules in one table

This is what tasks T2 to T8 build and prove. "Check" means an `authorizer` call: one per CEL variable, each `...check(verb).allowed()`.

| Policy | Request | Rule |
|---|---|---|
| authorizer | MP/CMP `status` write | only the operator ServiceAccount |
| authorizer | CREATE, or UPDATE that changes spec or annotations | `applied-by` equals the requester's username, unless the requester is in `gitopsAppliers` |
| authorizer | child created (new `resource`/`candidate`, or kind changed) | check `create` on the child kind in the namespace |
| authorizer | `resource` content changed, same kind | check `update` on the kind and the policy's name |
| authorizer | `candidate` content changed | check `create` and `delete` (a new candidate child per content) |
| authorizer | child removed or kind changed | check `delete` (`resource`: by name) |
| authorizer | DELETE | check `delete` on every child, unless orphaning (`orphanDependents`, else `propagationPolicy: Orphan`) or a system deleter |
| authorizer | UPDATE that drops the `orphan` finalizer of a terminating MP/CMP | system deleter, or check `delete` on every child |
| authorizer | `adopt` annotation added or changed | check `update` and `delete` on the primary's kind and name |
| authorizer | `allow-protected: "true"` on a create or change | check `use` on `protectednamespaces` (name = namespace for an MP; no name for a CMP) |
| children-guard | operator write | enabled family; `managed-by=nomothetes`, owner label and one matching controller ownerReference; protected label in a protected namespace on create and on adoption; updates only of its own children (same controller uid) or of an `adoptable` object naming the owner; deletes only of `managed-by` objects |
| children-guard | anyone else | may not update or delete a live child (`managed-by` plus a controller ownerReference to an MP/CMP); may not add `managed-by=nomothetes`; may not use reserved names, `spec.log.value` or `nmt:` tags; may not add an ownerReference to an MP/CMP |
| children-guard | system deleters | may delete; may update when spec, specs, labels and annotations are unchanged (GC orphaning) |
| children-guard | break-glass groups, dry runs | exempt |
| crd-guard | DELETE of either Nomothetes CRD | needs `policy.nomothetes.io/allow-delete: "true"` |

No VAP reads the value of `policy.nomothetes.io/consents`. Adding or changing it is an annotation edit, so only the `applied-by` row applies. Each entry is bound to `render.DesiredSpecHash` of the spec it approves (`<consent>@sha256:<64 hex>`, design §16.3 items 3 and 4). That hash covers `resource` and `candidate` together, as design §16.3 item 3 says (M0.01 Appendix B item 18, resolved). Only `verify` (M0.05) honours an entry, and only while its hash matches the changed spec. `plan` and `apply` (M0.07) take consents only from `--accept`; `apply` writes the bound annotation as a record, replacing any existing value, and `gitops write` keeps an existing value but never writes one. The operator (M0.03) lists in status only the entries bound to the current spec and decides nothing from them. A kept entry that no longer matches is harmless, so admission does not need to refuse it. T6 shows that the authorizer admits one.

### Verified facts this plan relies on (2026-12-01, floor re-run 2026-12-03)

Each was confirmed by running the suites in this plan against real envtest API servers: 1.30.3, 1.36.2 and 1.37.0 on 2026-12-01, then 1.33.0 (the floor), 1.36.2 and 1.37.0 on 2026-12-03 with the patched foundation. Facts marked otherwise were not run.

- **Empty request fields are absent, not empty.** On every version, `request.subResource`, `request.namespace` and similar fields are missing keys when empty, so `request.subResource == 'status'` is a runtime error ("no such key: subResource"), which `failurePolicy: Fail` turns into a denial of every request. Every such access uses optional syntax: `request.?subResource.orValue('')`. Task T2 has a unit test that enforces this. Re-checked on 1.33.0 on 2026-12-03: with the `isStatus` variable changed to a bare `request.subResource`, the authorizer denied `alice`'s create with `composited variable "isStatus" fails to evaluate: no such key: subResource`.
- Optional types (`.?`, `[?k]`, `orValue`) are in the CEL library set every supported server compiles VAPs with (introduced 1.28). A 1.33 server compiles new VAP CEL against the 1.32 library set (M0.01 Appendix A.2). This plan's CEL uses nothing newer than the 1.29 set, so it stays valid from the floor up.
- Each authorizer `check` costs 350,000 of a 1,000,000 per-expression limit. A variable's cost is charged to the binding's 10,000,000 budget, not to the expression that reads it (apiserver `admission/plugin/cel/composition.go`, `filter.go`). One check per variable is therefore safe; the largest change in T6 runs 6 checks.
- `check(verb)` returns a Decision; `.allowed()` gives the boolean.
- `request.options` on DELETE is the DeleteOptions map; `propagationPolicy` and `orphanDependents` are readable when the client set them.
- DeleteCollection items reach admission one by one with `oldObject` set; the guards read names from `object`/`oldObject`, never `request.name`. A `generateName` create has `object.metadata.name` set at validating admission.
- The GC orphans a dependent with a PATCH that removes its ownerReference (an UPDATE), and an orphan delete leaves the owner terminating with the `orphan` finalizer until the GC removes it.
- The API server's defaulting of VAPs and bindings causes no `Compare` mismatch when every defaulted field is set explicitly (T8 proves it on all three versions).
- envtest runs RBAC and the PodSecurity admission plugin, so the chart's RBAC can be checked with SubjectAccessReviews and its pod with restricted Pod Security (T16).
- Helm 3.19.0 applies `kubeVersion: ">=1.33.0-0"` as the floor needs (run 2026-12-03 with `helm template --kube-version`). `v1.32.9` and `1.32.0` fail with `Error: chart requires kubeVersion: >=1.33.0-0 which is incompatible with Kubernetes v1.32.x`. `v1.33.0`, `v1.33.13+k3s2` (a k3s build: the k3s floor host's), `v1.33.5-eks-3025e55` and `v1.37.0` render. Build metadata such as `+k3s2` is ignored, and the `-0` admits provider pre-release forms. Without `--kube-version`, `helm template` and `helm lint` assume v1.34.0, so the chart tests need no flag.
- k3s v1.33.13+k3s2 starts kube-controller-manager with `use-service-account-credentials: "true"` (`pkg/daemons/control/server.go` at that tag, read 2026-12-03, not run). The default `systemDeleters` are therefore the garbage collector's and namespace controller's identities on the k3s floor host too.
- `argocd.argoproj.io/sync-options: Prune=false,Delete=false` and `kustomize.toolkit.fluxcd.io/prune: disabled` are the documented prune-disabling annotations (Argo CD `docs/user-guide/sync-options.md`; Flux kustomizations docs).
- Image digests were read from the registries on 2026-12-01 with `docker buildx imagetools inspect`. The Docker daemon was not running, so the image build itself is **not** verified.

### Design deviations in this plan

Each is marked "DESIGN DEVIATION:" in the task that implements it.

1. **Authorizer checks** (T2). Design §3 writes `authorizer...check(verb)`. It must be `check(verb).allowed()`, one check per variable.
2. **Verbs per child change** (T2). Design: "kept child → update". Here an unchanged child needs no verb; a changed `resource` needs `update`; a changed `candidate` needs `create` and `delete`, because each candidate content is a new child.
3. **Adoption target** (T2). CEL cannot parse the `adopt` annotation's JSON. The check targets the primary child's identity (the policy's kind, namespace and name). M0.03 must adopt nothing else.
4. **Orphan finalizer** (T2). The authorizer also runs on UPDATEs that drop the `orphan` finalizer of a terminating MP or CMP; otherwise a user without child `delete` could orphan-delete and then let the GC delete the children.
5. **System deleters** (T2). Design: exempt. Here they may delete, and may update only when spec, specs, labels and annotations are unchanged (the GC's orphaning PATCH). Their identities are only trusted that far.
6. **Orphaned children are released** (T2). Design: nobody but the operator may change an object carrying `managed-by`. Here the guard protects only objects that carry `managed-by` **and** a controller ownerReference to an MP or CMP. Otherwise `kubectl delete mp --cascade=orphan` would leave children nobody can ever edit or delete.
7. **Dry runs** (T2). The children-guard skips `dryRun` requests, which persist nothing, so `nomo plan` (M0.07) can dry-run rendered children with a human's credential.
8. **Reserved ownerReferences** (T2, addition). Only the operator may add an ownerReference to an MP or CMP, so nobody can attach an object to a policy's GC tree or fake ownership.
9. **crd-guard matching** (T2). It matches every CRD DELETE and filters on `oldObject.metadata.name`, because `resourceNames` never match DeleteCollection items. Design §10 "CRD delete denied unless allow-delete" holds only while the crd-guard VAP and binding exist: no VAP can protect VAPs.
10. **Compare also rejects `paramKind` and `paramRef`** (T3, addition). A binding with a missing param and `parameterNotFoundAction: Allow` skips the policy.
11. **Chart values** (T13). Design §12 lists recorder, retention, persistence and Tetragon values; they arrive with M1 and M4, because every value must be read. Added for M0: `image.*`, `cilium.namespace`, `rbac.protectedOverrideNamespaces`. `kinds.tetragon*` and `kinds.gatewayRoutes` exist but the schema forces them false.
12. **Release namespace** (T13). The chart fails unless installed in `nomothetes-system`, which the CLI and user roles assume.
13. **Operator CNP** (T14). Adds ingress from the `host` entity on the health port, for kubelet probes where Cilium runs with `allow-localhost: policy` (GKE). Omits the Tetragon gRPC egress rule until M4. `apiSources` accepts only the `kube-apiserver`, `host` and `remote-node` entities or a namespace-plus-labels pod source, so `cluster`, `all`, `world`, `world-ipv4` and `world-ipv6` are all rejected.
14. **queryApiExposure** (T9, T10). Reported in nomothetes-info (CONTRACT CHANGE) as `Restricted` only when CNP `nomothetes-operator` equals the chart's copy in `nomothetes-config` and Cilium reports `Valid=True`.
15. **Operator RBAC** (T14). The core ClusterRole gets get, list and watch on VAPs and bindings (design: get only; watches need list and watch), get on namespace `kube-system` (cluster UID), and status get/update/patch. The Cilium-namespace Role adds get on Lease `cilium-operator-resource-lock` (validator liveness) and leaves out Services and EndpointSlices until M1's recorder needs them.
16. **nomothetes-view** (T14) also reads `policy.networking.k8s.io` kinds, which `check` needs to refuse when they exist.
17. **Image** (T17, addition). A Dockerfile is not in the work-package table; the chart and the kind e2e need one.
18. **Protected label on adoption** (T2, addition). Design §3 asks for `policy.nomothetes.io/protected: "true"` when the operator creates a child in a protected namespace. Adoption is an update, so the guard also asks for it when the operator updates an object that still carries `adoptable`. Otherwise adoption would bypass the checked override. M0.03's adoption body already copies the label.

### Cross-plan resolutions (2026-12-01)

These settle conflicts found when all ten plans were read together. Neither is a design deviation: resolution 1 restores design §10, and resolution 2 changes no behaviour.

1. **nomothetes-info decoding** (plans 01, 04, 06, 07; index open question 5, decided by the owner on 2026-12-03 as design §16.3 item 6: `nomo` ignores unknown fields in nomothetes-info). M0.01-T19's `FromConfigMap` first decoded with `DisallowUnknownFields`. T9 adds `queryApiExposure`, and M1 adds recorder fields, so an older `nomo` would fail to read a newer operator's nomothetes-info. That breaks design §10's N and N−1 skew support, on which `check`, `plan` and `doctor` depend. Fix: the change lands in M0.01-T19 before execution, which the foundation plan now does: `FromConfigMap` uses `json.Unmarshal`, ignores unknown fields at every level, still requires schema `nomothetes.io/info/v1`, and has the test `TestFromConfigMapIgnoresUnknownFields`. T9 here adds no decoder change. Its Step 1 refuses to add the field if the decoder is still strict, and its new test `TestExposureNextToUnknownFields` shows `queryApiExposure` decoding next to unknown fields. Verified on 2026-12-01 by replaying the current M0.01-T19 and then T9 with go1.27.4 and k8s.io/api v0.37.3 (see T9 for the outputs).
2. **Two sets of test Cilium CRDs** (plans 03, 04). M0.03 ships `internal/controller/testdata/{crds,crds-later}/` and this plan ships `test/crds/` (CNP, CCNP, TracingPolicy). Keep both for M0: each plan was replayed with its own, and merging them now would change two verified plans. No change before execution. After M0, merge them into `test/crds/`, which this plan owns, or load M0.05's `internal/bundles` CRDs instead.

### Owner decisions of 2026-12-03 (design §16.3)

Design §16.3 is now the design, so none of these is a design deviation. No task is added; the changes sit in the tasks that own the files.

1. **Kubernetes floor 1.33** (§16.3 item 1). Every envtest loop runs 1.33.0, 1.36.2 and 1.37.0 (T6, T7, T8, T16, and "Running one envtest package on one version"). The chart's `kubeVersion` is `>=1.33.0-0`, and T13 adds `TestChartKubeVersionIsTheFloor` (it equals `version.ChartKubeVersion`) and `TestChartRefusesClustersBelowTheFloor` (Helm refuses v1.32 and renders the floor, k3s and EKS builds). `values.yaml` says the chart needs Kubernetes 1.33 and Cilium 1.18. Every suite of this plan passed on a 1.33.0 API server on 2026-12-03.
2. **The DGX Spark** (§16.3 item 1) is a manual arm64 floor cluster: single-node k3s v1.33.13+k3s2 with Cilium 1.18.17 in `kube-system`. It never gates CI. This plan only makes sure the chart and image suit it: the chart admits `v1.33.13+k3s2` (T13), the default `systemDeleters` match k3s (verified facts), the default `cilium.namespace` is `kube-system`, and the Dockerfile builds an arm64 image natively on an arm64 host (T17). M0.09 owns the Spark run; see "Notes for other work packages". *Superseded 2026-12-11: the Spark left M0; see the 2026-12-11 entry below.*
3. **Probe timeout holds the update** (§16.3 item 2). Nothing here: no task in this plan writes the `Pending` or `NotValidated` text.
4. **Consents bound to content** (§16.3 item 3). No VAP parses the annotation, and that stays so (see "VAP rules in one table"). T6 now writes the bound form (`findings.FormatConsentAnnotation(findings.BindConsents(...))` over `render.DesiredSpecHash`). It also shows that a spec change keeping the entry is admitted, and that the entry then matches nothing.
5. **`--accept inconclusive`** (§16.3 item 4). Nothing here: admission and the chart know no findings.
6. **Confirmed defaults** (§16.3 items 5 to 8). Only item 6 (nomothetes-info ignores unknown fields) touches this plan. Cross-plan resolution 1, T9 and the notes now cite it as decided instead of open. Reverts, the first-policy L7 reduction, `ShadowUnsafe` and M0.09-T8's narrow helper need nothing here.

**Owner decision of 2026-12-11.** The DGX Spark left M0. Its arm64 floor role moves to the k3s floor host, by default a local, disposable Lima VM on the workstation with the same pins: single-node k3s v1.33.13+k3s2 with Cilium 1.18.17 in `kube-system` (index, "Owner decision of 2026-12-11: the DGX Spark leaves M0"). Item 2 holds for it unchanged: the chart admits `v1.33.13+k3s2`, the default `systemDeleters` match k3s, `cilium.namespace` defaults to `kube-system`, and the image is arm64. Only wording changed here (the verified facts, item 2, the T13 note, a comment in T13's `TestChartRefusesClustersBelowTheFloor`, the T17 intro and "Notes for other work packages"); no code, test or step behaves differently.

### Contracts used (from M0.01, unchanged)

- `api/v1alpha1`: `LabelManagedBy`, `LabelManagedByValue`, `LabelOwner`, `LabelAdoptable`, `LabelProtected`, `AnnotationAppliedBy`, `AnnotationAllowProtected`, `AnnotationAdopt`, `AnnotationConsents`, `OperatorServiceAccount`, `OperatorUsername`, `DefaultNamespace`, `GroupVersion`, `OwnerValueOf`, `PolicyObject`, `ManagedPolicy`, `ClusterManagedPolicy`, `RolePrimary`.
- `internal/admission/types.go`: `PolicyAuthorizer`, `PolicyChildrenGuard`, `PolicyCRDGuard`, `PolicyNames`, `Expected`, `Mismatch`, `GuardResult`, `Guard`, `GuardFunc`, `ProtectedDecision`, and the signatures of `ExpectedObjects`, `Compare`, `NewGuard`, `CheckProtected`.
- `internal/opconfig`: `Config`, `Default`, `Parse`, `Validate`, `ProtectedSet`, `Kinds.EnabledFamilies`, `ConfigMapName`, `ConfigMapKey`, `DefaultPath`.
- `internal/kinds`: `All`, `Kind`, `Family`.
- `internal/nomoinfo`: `Info`, `Guard`, `GuardState` constants, `CiliumConfig`, `Cilium`, `Capabilities`, `Name`, `DataKey`, `Schema`, `FromConfigMap`, `ToConfigMap`, `CiliumMinor`. `FromConfigMap` ignores unknown fields and requires schema `nomothetes.io/info/v1` (M0.01-T19; cross-plan resolution 1; design §16.3 item 6). T9 relies on that.
- `internal/render`: `Result`, `Child` (types only), and `DesiredSpecHash` (M0.01-T21; T6's authorizer suite only).
- `internal/findings` (M0.01-T13; T6's authorizer suite only): `Consent`, `ConsentWidening`, `BindConsents`, `FormatConsentAnnotation`, `ParseConsentAnnotation`, `ConsentsFor`.
- `internal/canon`: `SHA256`. `internal/version`: `Get`, and the floor constants of M0.01-T29: `ChartKubeVersion` (`">=1.33.0-0"`), `KubernetesFloorMajor`, `KubernetesFloorMinor` and `EnvtestFloorVersion` (`"1.33.0"`), used by T13's chart tests.
- Makefile targets `manifests`, `envtest`, `envtest-matrix`, `fmt-check`, `lint`, `test`, `build`, `verify-generated`, the variables `VERSION` and `COMMIT`, and `config/crd/bases/`.

### Contracts used (from M0.03, unchanged)

- `internal/controller`: `NewCiliumFacts(r client.Reader, namespace string, ttl time.Duration) *CiliumFacts`, `FactsSource`, `FactsFunc`, `Facts{Cilium nomoinfo.Cilium; ValidatorDisabled bool}` (M0.03-T3). Task T18 only.
- `cmd/operator/main.go` (M0.03-T14): `run` names `mgr`, `cfg`, `guard`, `configPath` (a `*string`) and `logger`, and returns 1 on setup errors. Flags `--config`, `--health-probe-bind-address`, `--metrics-bind-address`; `/healthz` and `/readyz`.
- Behaviour the VAPs rely on: the operator writes only the status subresource of MPs and CMPs; it reads `cilium-config`, DaemonSet `cilium`, Deployment `cilium-operator` and Lease `cilium-operator-resource-lock` by name with `mgr.GetAPIReader()`; it adopts only the primary child's identity and copies the protected label on adoption; child updates keep the controller ownerReference; it watches VAPs and bindings.

### Contracts added

| Identifier | Package / path | Used by |
|---|---|---|
| `ChartTemplate() ([]byte, error)` | `internal/admission` | `internal/chartgen` |
| `(GuardResult) Info() nomoinfo.Guard` | `internal/admission` | `cmd/operator` (T18) |
| `Generate(root string) (map[string][]byte, error)`, `TemplatesDir`, `CRDAnnotations` | `internal/chartgen` | `hack/genchart`, `test/chart` |
| **CONTRACT CHANGE:** `Info.QueryAPIExposure Exposure` (`json:"queryApiExposure"`) | `internal/nomoinfo/nomoinfo.go` | M0.07 `doctor`, M1 query API |
| `Exposure`, `ExposureRestricted`, `ExposureUnrestricted`, `ExposureUnknown`, `OperatorNetworkPolicyName`, `OperatorNetworkPolicyKey` | `internal/nomoinfo/exposure.go` | chart, M0.07, M1 |
| `VisibilityTested map[int]bool` (M0.10 owns its contents) | `internal/nomoinfo/visibility.go` | M0.10 |
| `PublishInterval`, `GuardFunc`, `CiliumFunc`, `PublisherOptions`, `Publisher`, `NewPublisher` | `internal/nomoinfo/publisher.go` | `cmd/operator` |
| `addInfoPublisher(mgr, cfg, configPath, guard) error` | `cmd/operator/info.go` | M0.03 `main.go` (one call, added in T18) |
| The children-guard admits every `dryRun` request | VAP behaviour | M0.07 `plan` |
| Operator args `--config=/etc/nomothetes/config.yaml`, `--health-probe-bind-address=:8081`, `--metrics-bind-address=:8082`; `/healthz` and `/readyz` on 8081; query API port 8080 (M1) | chart Deployment and CNP | M0.03 accepts these flags (M0.03-T14); M1 listens on 8080 |
| Named objects in other namespaces are read with `mgr.GetAPIReader()` | chart RBAC (get by name only) | M0.03 `CiliumFacts` already does this |
| `test/crds/` | test fixtures | this plan's envtest suites |
| Makefile `chart`, `chart-test`, `docker-build`, `IMG` | Makefile | M0.09 CI and kind |

### File and directory ownership added

| Path | Owner |
|---|---|
| `internal/chartgen/`, `hack/genchart/`, `charts/nomothetes/`, `test/chart/`, `test/crds/`, `Dockerfile`, `.dockerignore`, `cmd/operator/info.go`, `cmd/operator/info_test.go` | 04 |
| `internal/nomoinfo/{exposure,visibility,publisher}.go` and tests | 04 (`visibility.go` contents: 10) |
| Generated, never edited by hand: `charts/nomothetes/templates/{admission,crd-managedpolicies,crd-clustermanagedpolicies,rbac-operator-families}.yaml` | `make chart` |

## Tasks

### M0.04-T1: CEL literals for the configuration

Configuration values enter the VAPs as CEL literals. A JSON string is a valid CEL string literal, and Helm's `toJson` produces the same bytes as Go's `json.Marshal` for strings and lists of strings, which is what lets the chart and the operator agree byte for byte (T13 proves it).

**Files:**
- Create: `internal/admission/literals.go`
- Test: `internal/admission/literals_test.go`

**Step 1: Write the failing test.**

`internal/admission/literals_test.go`:

```go
package admission

import (
	"slices"
	"strings"
	"testing"

	"github.com/nomothetes/nomothetes/internal/opconfig"
)

func TestCELLiterals(t *testing.T) {
	if got := celStringList(nil); got != "[]" {
		t.Fatalf("celStringList(nil) = %s", got)
	}
	if got := celStringList([]string{"a", `b"c`}); got != `["a","b\"c"]` {
		t.Fatalf("celStringList = %s", got)
	}
	if got := celString("a'b\"c"); got != `"a'b\"c"` {
		t.Fatalf("celString = %s", got)
	}
}

func TestKindMapLiteralCoversEveryKind(t *testing.T) {
	got := kindMapLiteral()
	want := `{"cilium.io/v2/CiliumNetworkPolicy": ["cilium.io","ciliumnetworkpolicies"], ` +
		`"cilium.io/v2/CiliumClusterwideNetworkPolicy": ["cilium.io","ciliumclusterwidenetworkpolicies"], `
	if !strings.HasPrefix(got, want) {
		t.Fatalf("kindMapLiteral = %s", got)
	}
	for _, k := range []string{`"gateway.networking.k8s.io/v1/HTTPRoute"`, `"cilium.io/v1alpha1/TracingPolicyNamespaced"`} {
		if !strings.Contains(got, k) {
			t.Errorf("kindMapLiteral lacks %s", k)
		}
	}
}

func TestEnabledResources(t *testing.T) {
	k := opconfig.Default().Kinds
	if got := enabledResources(k); !slices.Equal(got, []string{"cilium.io/ciliumnetworkpolicies"}) {
		t.Fatalf("default = %v", got)
	}
	k.CiliumClusterwide = true
	if got := enabledResources(k); !slices.Equal(got, []string{"cilium.io/ciliumnetworkpolicies", "cilium.io/ciliumclusterwidenetworkpolicies"}) {
		t.Fatalf("with clusterwide = %v", got)
	}
}

func TestLiteralsFor(t *testing.T) {
	cfg := opconfig.Default()
	l, err := literalsFor(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if l.OperatorUser != `"system:serviceaccount:nomothetes-system:nomothetes-operator"` || l.GitOpsAppliers != "[]" ||
		l.ProtectedNamespaces != `["kube-system","nomothetes-system"]` {
		t.Fatalf("literals = %+v", l)
	}
	cfg.Kinds.CiliumNamespaced = false // no family enabled: invalid
	if _, err := literalsFor(cfg); err == nil {
		t.Fatal("an invalid configuration must be an error")
	}
	if _, err := literalsFor(nil); err == nil {
		t.Fatal("a nil configuration must be an error")
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/admission/
```

Expected: a build failure, `undefined: celStringList` (and `celString`, `kindMapLiteral`, `enabledResources`, `literalsFor`).

**Step 3: Write the implementation.**

`internal/admission/literals.go`:

```go
package admission

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/kinds"
	"github.com/nomothetes/nomothetes/internal/opconfig"
)

// literals holds the CEL source text of every value that comes from the
// operator configuration. Each one is the whole expression of one VAP
// variable, so the chart can template exactly these and nothing else.
type literals struct {
	OperatorUser        string // CEL string
	SystemDeleters      string // CEL list of strings
	GitOpsAppliers      string
	BreakGlassGroups    string
	ProtectedNamespaces string
	EnabledResources    string // "group/resource" of every kind in an enabled family
}

// celString returns s as a CEL string literal. A JSON string is a valid CEL
// string literal, and Helm's toJson produces the same bytes.
func celString(s string) string {
	b, _ := json.Marshal(s) // a string always marshals
	return string(b)
}

// celStringList returns ss as a CEL list literal, "[]" for nil.
func celStringList(ss []string) string {
	if ss == nil {
		ss = []string{}
	}
	b, _ := json.Marshal(ss)
	return string(b)
}

// operatorUsername is the operator ServiceAccount's username in namespace ns.
func operatorUsername(ns string) string {
	return "system:serviceaccount:" + ns + ":" + v1alpha1.OperatorServiceAccount
}

// enabledResources lists "group/resource" for every kind of every enabled
// family, in opconfig.Kinds.EnabledFamilies order, then kinds.All order.
func enabledResources(k opconfig.Kinds) []string {
	out := []string{}
	for _, f := range k.EnabledFamilies() {
		for _, kd := range kinds.All {
			if kd.Family == f {
				out = append(out, kd.Group+"/"+kd.Resource)
			}
		}
	}
	return out
}

func literalsFor(cfg *opconfig.Config) (literals, error) {
	if cfg == nil {
		return literals{}, fmt.Errorf("admission: nil config")
	}
	if err := cfg.Validate(); err != nil {
		return literals{}, fmt.Errorf("admission: %w", err)
	}
	return literals{
		OperatorUser:        celString(operatorUsername(cfg.Namespace)),
		SystemDeleters:      celStringList(cfg.AdmissionPolicy.SystemDeleters),
		GitOpsAppliers:      celStringList(cfg.AdmissionPolicy.GitOpsAppliers),
		BreakGlassGroups:    celStringList(cfg.AdmissionPolicy.BreakGlassGroups),
		ProtectedNamespaces: celStringList(cfg.ProtectedSet()),
		EnabledResources:    celStringList(enabledResources(cfg.Kinds)),
	}, nil
}

// kindMapLiteral is a CEL map from "apiVersion/kind" to [group, resource] for
// every in-scope kind. It does not depend on the configuration.
func kindMapLiteral() string {
	parts := make([]string, 0, len(kinds.All))
	for _, k := range kinds.All {
		parts = append(parts, celString(k.APIVersion()+"/"+k.Kind)+": "+celStringList([]string{k.Group, k.Resource}))
	}
	return "{" + strings.Join(parts, ", ") + "}"
}
```

**Step 4: Run it and watch it pass.**

```bash
go test ./internal/admission/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/admission`.

**Step 5: Commit.**

```bash
gofmt -l internal/admission/literals.go internal/admission/literals_test.go
git add internal/admission/literals.go internal/admission/literals_test.go
git commit -F - <<'EOF'
feat(admission): add CEL literal helpers for the VAP configuration

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

`gofmt -l` must print nothing before every commit in this plan.

### M0.04-T2: The three ValidatingAdmissionPolicies

This task writes all the CEL. Read the "VAP rules in one table" section above first. The rules that are easy to get wrong:

- **Every request field that can be empty uses optional access** (`request.?namespace.orValue('')`). A plain `request.subResource` is a runtime error when the field is empty, and `failurePolicy: Fail` turns it into a denial of everything. `TestRequestFieldsUseOptionalAccess` fails on any bare access.
- **Names come from `object` or `oldObject`**, never `request.name`, which is empty for DeleteCollection items and `generateName` creates.
- **One authorizer check per variable.** Each costs 350,000 of the 1,000,000 per-expression limit. `TestAtMostOneAuthorizerCheckPerExpression` enforces it. DESIGN DEVIATION: design §3 writes `check(verb)`; a check returns a Decision, so every check ends in `.allowed()`.
- **The children-guard matches main resources only**, never `*/status`, so Cilium can still write `Valid` on managed children and Gateway controllers can write route status.

The remaining deviations, all in `policies.go` and proven in T6 to T8:
- DESIGN DEVIATION: an unchanged child needs no verb. A changed `resource` needs `update` (by name); a changed `candidate` needs `create` and `delete`, because each candidate content is a new child (design §3: "kept child → update").
- DESIGN DEVIATION: adoption checks `update` and `delete` on the primary's identity (the policy's kind, namespace and name), because CEL cannot parse the `adopt` JSON. M0.03 must refuse an `AdoptRef` that names anything else.
- DESIGN DEVIATION: the authorizer also runs on an UPDATE that drops the `orphan` finalizer of a terminating MP or CMP. Without it, a user with only MP rights could orphan-delete, remove the finalizer before the GC orphans the children, and let the GC delete them.
- DESIGN DEVIATION: system deleters may delete, and may update only when spec, specs, labels and annotations are unchanged (the GC's orphaning PATCH). The design exempts them outright.
- DESIGN DEVIATION: the children-guard protects only live children: `managed-by=nomothetes` **and** a controller ownerReference to an MP or CMP. After `kubectl delete mp --cascade=orphan` the GC removes the ownerReference and the child is released to its users; otherwise nobody could ever change or delete it.
- DESIGN DEVIATION: the children-guard skips dry runs (a `matchCondition`), so `nomo plan` (M0.07) can dry-run rendered children with a human's credential. Dry runs persist nothing.
- DESIGN DEVIATION (addition): only the operator may add an ownerReference to an MP or CMP.
- DESIGN DEVIATION (addition): in a protected namespace the operator needs the `protected` label on adoption as well as on create. Adoption is an update of an object that still carries `adoptable`.
- DESIGN DEVIATION: the crd-guard matches every CRD DELETE and filters on `oldObject.metadata.name`, because `resourceNames` never match DeleteCollection items.
- `applied-by` must be present and equal the requester's username on a create, or on an update that changes spec or annotations, except for `gitopsAppliers`. A human who edits an MP with `kubectl` must set it to their own name; `nomo apply` always does.
- No rule reads the `consents` annotation's value. Its entries are bound to the spec hash, so a stale entry approves nothing. Only `verify` honours an entry, and status lists only the bound entries; `plan` and `apply` take consents only from `--accept` (design §16.3 item 3). Changing the annotation is an ordinary annotation edit under the `applied-by` rule.
- An orphaning delete needs only MP delete. It is decided from `request.options`: `orphanDependents` when set, otherwise `propagationPolicy == 'Orphan'`. A delete that relies on an `orphan` finalizer already on the object counts as non-orphaning, which is the conservative reading.

**Files:**
- Create: `internal/admission/policies.go`
- Modify: `internal/admission/stub.go`, `internal/admission/stub_test.go` (remove the `ExpectedObjects` stub)
- Test: `internal/admission/policies_test.go`

**Step 1: Write the failing test.**

`internal/admission/policies_test.go`:

```go
package admission

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"

	"github.com/nomothetes/nomothetes/internal/kinds"
	"github.com/nomothetes/nomothetes/internal/opconfig"
)

func mustExpected(t *testing.T, cfg *opconfig.Config) []Expected {
	t.Helper()
	want, err := ExpectedObjects(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return want
}

func variable(t *testing.T, spec admissionregistrationv1.ValidatingAdmissionPolicySpec, name string) string {
	t.Helper()
	for _, v := range spec.Variables {
		if v.Name == name {
			return v.Expression
		}
	}
	t.Fatalf("variable %q not found", name)
	return ""
}

func TestExpectedObjectsShape(t *testing.T) {
	want := mustExpected(t, opconfig.Default())
	if len(want) != len(PolicyNames) {
		t.Fatalf("got %d objects, want %d", len(want), len(PolicyNames))
	}
	for i, e := range want {
		if e.Policy.Name != PolicyNames[i] || e.Binding.Name != PolicyNames[i] || e.Binding.Spec.PolicyName != PolicyNames[i] {
			t.Errorf("object %d names: %s %s %s", i, e.Policy.Name, e.Binding.Name, e.Binding.Spec.PolicyName)
		}
		if *e.Policy.Spec.FailurePolicy != admissionregistrationv1.Fail || e.Policy.Spec.ParamKind != nil {
			t.Errorf("%s: failurePolicy or paramKind wrong", e.Policy.Name)
		}
		if !slices.Equal(e.Binding.Spec.ValidationActions, []admissionregistrationv1.ValidationAction{admissionregistrationv1.Deny}) {
			t.Errorf("%s: validationActions = %v", e.Policy.Name, e.Binding.Spec.ValidationActions)
		}
		if e.Binding.Spec.MatchResources != nil || e.Binding.Spec.ParamRef != nil {
			t.Errorf("%s: binding must not narrow or take params", e.Policy.Name)
		}
	}
}

func TestExpectedObjectsUseTheConfiguration(t *testing.T) {
	cfg := opconfig.Default()
	cfg.Kinds.CiliumClusterwide = true
	cfg.Cilium.Namespace = "cilium"
	cfg.AdmissionPolicy.BreakGlassGroups = []string{`odd"group`}
	cfg.AdmissionPolicy.GitOpsAppliers = []string{"system:serviceaccount:shop:flux"}
	want := mustExpected(t, cfg)
	authz, guard := want[0].Policy.Spec, want[1].Policy.Spec

	checks := map[string]string{
		variable(t, authz, "operatorUser"):        `"system:serviceaccount:nomothetes-system:nomothetes-operator"`,
		variable(t, authz, "gitopsAppliers"):      `["system:serviceaccount:shop:flux"]`,
		variable(t, guard, "breakGlassGroups"):    `["odd\"group"]`,
		variable(t, guard, "protectedNamespaces"): `["cilium","kube-system","nomothetes-system"]`,
		variable(t, guard, "enabledResources"):    `["cilium.io/ciliumnetworkpolicies","cilium.io/ciliumclusterwidenetworkpolicies"]`,
		variable(t, guard, "systemDeleters"):      `["system:serviceaccount:kube-system:generic-garbage-collector","system:serviceaccount:kube-system:namespace-controller"]`,
	}
	for got, want := range checks {
		if got != want {
			t.Errorf("expression = %s, want %s", got, want)
		}
	}
}

func TestExpectedObjectsRejectsAnInvalidConfig(t *testing.T) {
	cfg := opconfig.Default()
	cfg.AdmissionPolicy.Enabled = false // Required stays true
	if _, err := ExpectedObjects(cfg); err == nil {
		t.Fatal("an invalid configuration must be an error")
	}
	if _, err := ExpectedObjects(nil); err == nil {
		t.Fatal("a nil configuration must be an error")
	}
}

func TestChildrenGuardMatchesEveryKindButNoSubresource(t *testing.T) {
	guard := mustExpected(t, opconfig.Default())[1].Policy.Spec
	var got []string
	for _, r := range guard.MatchConstraints.ResourceRules {
		for _, res := range r.Resources {
			if strings.Contains(res, "/") {
				t.Errorf("rule matches subresource %q; controllers must keep writing status", res)
			}
			got = append(got, r.APIGroups[0]+"/"+res)
		}
	}
	for _, k := range kinds.All {
		if !slices.Contains(got, k.Group+"/"+k.Resource) {
			t.Errorf("children-guard does not match %s/%s", k.Group, k.Resource)
		}
	}
}

func allExpressions(spec admissionregistrationv1.ValidatingAdmissionPolicySpec) map[string]string {
	out := map[string]string{}
	for _, c := range spec.MatchConditions {
		out["matchCondition "+c.Name] = c.Expression
	}
	for _, v := range spec.Variables {
		out["variable "+v.Name] = v.Expression
	}
	for i, v := range spec.Validations {
		out["validation "+v.Message+string(rune('0'+i))] = v.Expression
	}
	return out
}

// Each authorizer check costs 350000 against a per-expression limit of
// 1000000. Variables are charged on their own, so one check per variable and
// none in validations keeps every expression under the limit.
func TestAtMostOneAuthorizerCheckPerExpression(t *testing.T) {
	for _, e := range mustExpected(t, opconfig.Default()) {
		for where, expr := range allExpressions(e.Policy.Spec) {
			n := strings.Count(expr, ".check(")
			if strings.HasPrefix(where, "validation") && n > 0 {
				t.Errorf("%s %s calls the authorizer; use a variable", e.Policy.Name, where)
			}
			// A ternary may name two checks but evaluates one.
			if n > 2 || (n == 2 && !strings.Contains(expr, " ? ")) {
				t.Errorf("%s %s has %d authorizer checks", e.Policy.Name, where, n)
			}
		}
	}
}

// Empty request fields are absent keys, not empty strings (verified on
// 1.30.3 and 1.33.0), and DeleteCollection and generateName requests have no
// request.name. Every such access must use optional syntax.
func TestRequestFieldsUseOptionalAccess(t *testing.T) {
	bare := regexp.MustCompile(`request\.(subResource|namespace|dryRun|options|name)\b|request\.userInfo\.groups|request\.resource\.group`)
	for _, e := range mustExpected(t, opconfig.Default()) {
		for where, expr := range allExpressions(e.Policy.Spec) {
			if m := bare.FindString(expr); m != "" {
				t.Errorf("%s %s reads %q without optional access", e.Policy.Name, where, m)
			}
		}
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/admission/
```

Expected: the stub `ExpectedObjects` still answers, so the tests compile and fail, for example
`--- FAIL: TestExpectedObjectsShape ... admission: not implemented (work package M0.04)`.

**Step 3: Remove the `ExpectedObjects` stub.** Replace `internal/admission/stub.go` with this version (the other three stubs stay until T3, T4 and T5):

`internal/admission/stub.go`:

```go
package admission

import (
	"context"
	"errors"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/opconfig"
	"github.com/nomothetes/nomothetes/internal/render"
)

// ErrNotImplemented is returned by the stubs until M0.04 lands.
var ErrNotImplemented = errors.New("admission: not implemented (work package M0.04)")

// Compare is a stub until M0.04-T3.
func Compare(want Expected, livePolicy *admissionregistrationv1.ValidatingAdmissionPolicy, liveBinding *admissionregistrationv1.ValidatingAdmissionPolicyBinding) []Mismatch {
	return []Mismatch{{Policy: "*", Field: "guard", Detail: ErrNotImplemented.Error()}}
}

// NewGuard is a stub until M0.04-T5.
func NewGuard(r client.Reader, cfg *opconfig.Config) Guard {
	return GuardFunc(func(context.Context) (GuardResult, error) { return GuardResult{}, ErrNotImplemented })
}

// CheckProtected is a stub until M0.04-T4.
func CheckProtected(p v1alpha1.PolicyObject, rendered *render.Result, cfg *opconfig.Config) ProtectedDecision {
	return ProtectedDecision{Protected: true, Allowed: false, Message: ErrNotImplemented.Error()}
}
```

and `internal/admission/stub_test.go` with:

```go
package admission

import (
	"context"
	"errors"
	"testing"

	"github.com/nomothetes/nomothetes/internal/opconfig"
)

// M0.04-T5 deletes this file together with stub.go.
func TestStubsReturnNotImplemented(t *testing.T) {
	if _, err := NewGuard(nil, opconfig.Default()).Check(context.Background()); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("Guard stub = %v", err)
	}
}
```

**Step 4: Write the policies.** The marker lines are long; keep each string on the lines shown.

`internal/admission/policies.go`:

```go
package admission

import (
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/kinds"
	"github.com/nomothetes/nomothetes/internal/opconfig"
)

// Labels on the VAPs and bindings. They are fixed, so the chart and the
// operator produce identical objects.
var objectLabels = map[string]string{
	"app.kubernetes.io/name":      "nomothetes",
	"app.kubernetes.io/part-of":   "nomothetes",
	"app.kubernetes.io/component": "admission",
}

// ExpectedObjects returns the three VAPs and bindings for cfg, in PolicyNames
// order. internal/chartgen generates the chart's admission template from the
// same builders, and a chart test proves that `helm template` renders objects
// Compare accepts for the rendered nomothetes-config.
func ExpectedObjects(cfg *opconfig.Config) ([]Expected, error) {
	l, err := literalsFor(cfg)
	if err != nil {
		return nil, err
	}
	return build(l), nil
}

func build(l literals) []Expected {
	return []Expected{
		pair(PolicyAuthorizer, authorizerSpec(l)),
		pair(PolicyChildrenGuard, childrenGuardSpec(l)),
		pair(PolicyCRDGuard, crdGuardSpec()),
	}
}

func pair(name string, spec admissionregistrationv1.ValidatingAdmissionPolicySpec) Expected {
	return Expected{
		Policy: &admissionregistrationv1.ValidatingAdmissionPolicy{
			TypeMeta:   metav1.TypeMeta{APIVersion: "admissionregistration.k8s.io/v1", Kind: "ValidatingAdmissionPolicy"},
			ObjectMeta: metav1.ObjectMeta{Name: name, Labels: copyLabels()},
			Spec:       spec,
		},
		Binding: &admissionregistrationv1.ValidatingAdmissionPolicyBinding{
			TypeMeta:   metav1.TypeMeta{APIVersion: "admissionregistration.k8s.io/v1", Kind: "ValidatingAdmissionPolicyBinding"},
			ObjectMeta: metav1.ObjectMeta{Name: name, Labels: copyLabels()},
			Spec: admissionregistrationv1.ValidatingAdmissionPolicyBindingSpec{
				PolicyName:        name,
				ValidationActions: []admissionregistrationv1.ValidationAction{admissionregistrationv1.Deny},
			},
		},
	}
}

func copyLabels() map[string]string {
	out := make(map[string]string, len(objectLabels))
	for k, v := range objectLabels {
		out[k] = v
	}
	return out
}

// matchResources sets every defaulted field explicitly, so the object the
// API server stores equals the one built here.
func matchResources(rules ...admissionregistrationv1.NamedRuleWithOperations) *admissionregistrationv1.MatchResources {
	return &admissionregistrationv1.MatchResources{
		NamespaceSelector: &metav1.LabelSelector{},
		ObjectSelector:    &metav1.LabelSelector{},
		MatchPolicy:       ptr.To(admissionregistrationv1.Equivalent),
		ResourceRules:     rules,
	}
}

func rule(group string, ops []admissionregistrationv1.OperationType, resources ...string) admissionregistrationv1.NamedRuleWithOperations {
	return admissionregistrationv1.NamedRuleWithOperations{
		RuleWithOperations: admissionregistrationv1.RuleWithOperations{
			Operations: ops,
			Rule: admissionregistrationv1.Rule{
				APIGroups:   []string{group},
				APIVersions: []string{"*"},
				Resources:   resources,
				Scope:       ptr.To(admissionregistrationv1.AllScopes),
			},
		},
	}
}

var writeOps = []admissionregistrationv1.OperationType{
	admissionregistrationv1.Create, admissionregistrationv1.Update, admissionregistrationv1.Delete,
}

func v(name, expr string) admissionregistrationv1.Variable {
	return admissionregistrationv1.Variable{Name: name, Expression: expr}
}

func check(expr, message string) admissionregistrationv1.Validation {
	return admissionregistrationv1.Validation{Expression: expr, Message: message}
}

// authorizerSpec: design §3 "nomothetes-authorizer".
func authorizerSpec(l literals) admissionregistrationv1.ValidatingAdmissionPolicySpec {
	g := v1alpha1.GroupVersion.Group
	return admissionregistrationv1.ValidatingAdmissionPolicySpec{
		FailurePolicy: ptr.To(admissionregistrationv1.Fail),
		MatchConstraints: matchResources(rule(g, writeOps,
			"managedpolicies", "managedpolicies/status", "clustermanagedpolicies", "clustermanagedpolicies/status")),
		MatchConditions: []admissionregistrationv1.MatchCondition{{
			Name:       "relevant-change",
			Expression: authorizerRelevant,
		}},
		Variables:   authorizerVariables(l),
		Validations: authorizerValidations,
	}
}

// authorizerRelevant skips UPDATEs that change neither spec nor annotations,
// unless they write status or drop the orphan finalizer of a terminating object.
const authorizerRelevant = "request.operation != 'UPDATE' || request.?subResource.orValue('') == 'status' || " +
	"object.spec != oldObject.spec || " +
	"object.metadata.?annotations.orValue({}) != oldObject.metadata.?annotations.orValue({}) || " +
	"(has(oldObject.metadata.deletionTimestamp) && 'orphan' in oldObject.metadata.?finalizers.orValue([]) && " +
	"!('orphan' in object.metadata.?finalizers.orValue([])))"

func authorizerVariables(l literals) []admissionregistrationv1.Variable {
	gr := func(kindVar string) string {
		return "variables." + kindVar + " in variables.kinds ? variables.kinds[variables." + kindVar + "] : ['unknown.nomothetes.io', 'unknown']"
	}
	authz := func(grVar, verb string, named bool) string {
		e := "authorizer.group(variables." + grVar + "[0]).resource(variables." + grVar + "[1]).namespace(variables.ns)"
		if named {
			e += ".name(variables.name)"
		}
		return e + ".check('" + verb + "').allowed()"
	}
	return []admissionregistrationv1.Variable{
		// Configuration: the chart templates these expressions (see chart.go).
		v("operatorUser", l.OperatorUser),
		v("systemDeleters", l.SystemDeleters),
		v("gitopsAppliers", l.GitOpsAppliers),
		// Fixed.
		v("kinds", kindMapLiteral()),
		v("isCreate", "request.operation == 'CREATE'"),
		v("isUpdate", "request.operation == 'UPDATE'"),
		v("isDelete", "request.operation == 'DELETE'"),
		v("isStatus", "request.?subResource.orValue('') == 'status'"),
		v("isSystemDeleter", "request.userInfo.username in variables.systemDeleters"),
		v("ns", "request.?namespace.orValue('')"),
		v("isGitOpsApplier", "request.userInfo.username in variables.gitopsAppliers"),
		// The primary child's name is always the policy's name (CRD CEL).
		v("name", "variables.isDelete ? oldObject.metadata.name : object.metadata.name"),
		v("newAnn", "variables.isDelete ? {} : object.metadata.?annotations.orValue({})"),
		v("oldAnn", "variables.isCreate ? {} : oldObject.metadata.?annotations.orValue({})"),
		v("specChanged", "variables.isCreate || (variables.isUpdate && object.spec != oldObject.spec)"),
		v("annotationsChanged", "variables.isCreate || (variables.isUpdate && variables.newAnn != variables.oldAnn)"),
		v("newR", "!variables.isDelete && has(object.spec.resource)"),
		v("oldR", "!variables.isCreate && has(oldObject.spec.resource)"),
		v("newC", "!variables.isDelete && has(object.spec.candidate)"),
		v("oldC", "!variables.isCreate && has(oldObject.spec.candidate)"),
		v("newRKind", "variables.newR ? object.spec.resource.apiVersion + '/' + object.spec.resource.kind : ''"),
		v("oldRKind", "variables.oldR ? oldObject.spec.resource.apiVersion + '/' + oldObject.spec.resource.kind : ''"),
		v("newCKind", "variables.newC ? object.spec.candidate.apiVersion + '/' + object.spec.candidate.kind : ''"),
		v("oldCKind", "variables.oldC ? oldObject.spec.candidate.apiVersion + '/' + oldObject.spec.candidate.kind : ''"),
		v("newRGR", gr("newRKind")),
		v("oldRGR", gr("oldRKind")),
		v("newCGR", gr("newCKind")),
		v("oldCGR", gr("oldCKind")),
		v("adoptGR", "variables.newR ? variables.newRGR : variables.newCGR"),
		// What happens to each child.
		v("rKindChanged", "variables.newR && variables.oldR && variables.newRKind != variables.oldRKind"),
		v("rCreated", "variables.newR && (!variables.oldR || variables.rKindChanged)"),
		v("rRemoved", "variables.oldR && (!variables.newR || variables.rKindChanged)"),
		v("rChanged", "variables.newR && variables.oldR && !variables.rKindChanged && object.spec.resource != oldObject.spec.resource"),
		v("cKindChanged", "variables.newC && variables.oldC && variables.newCKind != variables.oldCKind"),
		v("cCreated", "variables.newC && (!variables.oldC || variables.cKindChanged || object.spec.candidate != oldObject.spec.candidate)"),
		v("cRemoved", "variables.oldC && (!variables.newC || variables.cKindChanged || object.spec.candidate != oldObject.spec.candidate)"),
		v("orphaning", "variables.isDelete && (request.?options.?orphanDependents.hasValue() ? "+
			"request.?options.?orphanDependents.orValue(false) == true : request.?options.?propagationPolicy.orValue('') == 'Orphan')"),
		v("dropsOrphan", "variables.isUpdate && !variables.isStatus && has(oldObject.metadata.deletionTimestamp) && "+
			"'orphan' in oldObject.metadata.?finalizers.orValue([]) && !('orphan' in object.metadata.?finalizers.orValue([]))"),
		v("adoptSet", "!variables.isDelete && !variables.isStatus && 'policy.nomothetes.io/adopt' in variables.newAnn && "+
			"(variables.isCreate || variables.newAnn['policy.nomothetes.io/adopt'] != variables.oldAnn[?'policy.nomothetes.io/adopt'].orValue(''))"),
		v("protectedSet", "!variables.isDelete && !variables.isStatus && (variables.specChanged || variables.annotationsChanged) && "+
			"variables.newAnn[?'policy.nomothetes.io/allow-protected'].orValue('') == 'true'"),
		// One authorizer check per variable: each costs 350000 of the
		// 1000000 per-expression limit. Variables are evaluated lazily, once.
		v("mayCreateR", authz("newRGR", "create", false)),
		v("mayUpdateR", authz("newRGR", "update", true)),
		v("mayDeleteOldR", authz("oldRGR", "delete", true)),
		v("mayCreateC", authz("newCGR", "create", false)),
		v("mayDeleteOldC", authz("oldCGR", "delete", false)),
		v("mayAdoptUpdate", authz("adoptGR", "update", true)),
		v("mayAdoptDelete", authz("adoptGR", "delete", true)),
		v("mayUseProtected", "variables.ns == '' ? "+
			"authorizer.group('policy.nomothetes.io').resource('protectednamespaces').check('use').allowed() : "+
			"authorizer.group('policy.nomothetes.io').resource('protectednamespaces').name(variables.ns).check('use').allowed()"),
	}
}

var authorizerValidations = []admissionregistrationv1.Validation{
	check("!variables.isStatus || request.userInfo.username == variables.operatorUser",
		"only the nomothetes operator ServiceAccount may write status"),
	check("variables.isStatus || variables.isDelete || variables.isGitOpsApplier || !(variables.specChanged || variables.annotationsChanged) || "+
		"variables.newAnn[?'policy.nomothetes.io/applied-by'].orValue('') == request.userInfo.username",
		"annotation policy.nomothetes.io/applied-by must equal your username (nomo apply sets it); only admissionPolicy.gitopsAppliers are exempt"),
	check("variables.isStatus || !variables.rCreated || variables.mayCreateR",
		"creating the spec.resource child needs create on its kind in this namespace"),
	check("variables.isStatus || !variables.rChanged || variables.mayUpdateR",
		"changing spec.resource needs update on its kind and name in this namespace"),
	check("variables.isStatus || variables.isDelete || !variables.rRemoved || variables.mayDeleteOldR",
		"removing or replacing the spec.resource child needs delete on its kind and name in this namespace"),
	check("variables.isStatus || !variables.cCreated || variables.mayCreateC",
		"a new candidate child needs create on its kind in this namespace"),
	check("variables.isStatus || variables.isDelete || !variables.cRemoved || variables.mayDeleteOldC",
		"removing or replacing the candidate child needs delete on its kind in this namespace"),
	check("!variables.isDelete || variables.orphaning || variables.isSystemDeleter || "+
		"((!variables.oldR || variables.mayDeleteOldR) && (!variables.oldC || variables.mayDeleteOldC))",
		"deleting a policy deletes its children: you need delete on the child kind, or delete with propagationPolicy=Orphan"),
	check("!variables.dropsOrphan || variables.isSystemDeleter || "+
		"((!variables.oldR || variables.mayDeleteOldR) && (!variables.oldC || variables.mayDeleteOldC))",
		"removing the orphan finalizer lets the garbage collector delete the children: you need delete on the child kind"),
	check("!variables.adoptSet || (variables.mayAdoptUpdate && variables.mayAdoptDelete)",
		"policy.nomothetes.io/adopt takes over an existing object: you need update and delete on it"),
	check("!variables.protectedSet || variables.mayUseProtected",
		"policy.nomothetes.io/allow-protected needs the use verb on protectednamespaces.policy.nomothetes.io (ClusterRole nomothetes-protected-override)"),
}

// childrenGuardSpec: design §3 "nomothetes-children-guard". It matches the main
// resource of every in-scope kind, never a subresource, so controllers can
// still write status.
func childrenGuardSpec(l literals) admissionregistrationv1.ValidatingAdmissionPolicySpec {
	var rules []admissionregistrationv1.NamedRuleWithOperations
	idx := map[string]int{}
	for _, k := range kinds.All {
		i, ok := idx[k.Group]
		if !ok {
			i = len(rules)
			idx[k.Group] = i
			rules = append(rules, rule(k.Group, writeOps))
		}
		rules[i].Resources = append(rules[i].Resources, k.Resource)
	}
	return admissionregistrationv1.ValidatingAdmissionPolicySpec{
		FailurePolicy:    ptr.To(admissionregistrationv1.Fail),
		MatchConstraints: matchResources(rules...),
		MatchConditions: []admissionregistrationv1.MatchCondition{{
			// Dry runs persist nothing; `nomo plan` dry-runs rendered children
			// with a human's credential.
			Name:       "not-dry-run",
			Expression: "!request.?dryRun.orValue(false)",
		}},
		Variables:   childrenGuardVariables(l),
		Validations: childrenGuardValidations,
	}
}

const ctlFilter = ".filter(r, r.?controller.orValue(false) == true && r.apiVersion.startsWith('policy.nomothetes.io/'))"
const nmtFilter = ".filter(r, r.apiVersion.startsWith('policy.nomothetes.io/'))"

func childrenGuardVariables(l literals) []admissionregistrationv1.Variable {
	return []admissionregistrationv1.Variable{
		v("operatorUser", l.OperatorUser),
		v("systemDeleters", l.SystemDeleters),
		v("breakGlassGroups", l.BreakGlassGroups),
		v("protectedNamespaces", l.ProtectedNamespaces),
		v("enabledResources", l.EnabledResources),
		v("isCreate", "request.operation == 'CREATE'"),
		v("isUpdate", "request.operation == 'UPDATE'"),
		v("isDelete", "request.operation == 'DELETE'"),
		v("isOperator", "request.userInfo.username == variables.operatorUser"),
		v("isSystemDeleter", "request.userInfo.username in variables.systemDeleters"),
		v("isBreakGlass", "request.userInfo.?groups.orValue([]).exists(g, g in variables.breakGlassGroups)"),
		v("exempt", "variables.isOperator || variables.isBreakGlass"),
		v("ns", "request.?namespace.orValue('')"),
		v("name", "variables.isDelete ? oldObject.metadata.name : object.metadata.name"),
		v("newLabels", "variables.isDelete ? {} : object.metadata.?labels.orValue({})"),
		v("oldLabels", "variables.isCreate ? {} : oldObject.metadata.?labels.orValue({})"),
		v("newManaged", "variables.newLabels[?'app.kubernetes.io/managed-by'].orValue('') == 'nomothetes'"),
		v("oldManaged", "variables.oldLabels[?'app.kubernetes.io/managed-by'].orValue('') == 'nomothetes'"),
		v("newOwner", "variables.newLabels[?'policy.nomothetes.io/owner'].orValue('')"),
		v("oldAdoptable", "variables.oldLabels[?'policy.nomothetes.io/adoptable'].orValue('')"),
		v("newCtl", "variables.isDelete ? [] : object.metadata.?ownerReferences.orValue([])"+ctlFilter),
		v("oldCtl", "variables.isCreate ? [] : oldObject.metadata.?ownerReferences.orValue([])"+ctlFilter),
		v("newRefs", "variables.isDelete ? [] : object.metadata.?ownerReferences.orValue([])"+nmtFilter),
		v("oldRefs", "variables.isCreate ? [] : oldObject.metadata.?ownerReferences.orValue([])"+nmtFilter),
		v("ownerKind", "variables.ns == '' ? 'ClusterManagedPolicy' : 'ManagedPolicy'"),
		v("newCtlOK", "size(variables.newCtl) == 1 && variables.newCtl[0].kind == variables.ownerKind && "+
			"variables.newOwner == (variables.ns == '' ? variables.newCtl[0].name : variables.ns + '.' + variables.newCtl[0].name)"),
		// Guarded: a live child. An orphaned child (managed-by but no
		// controller reference) is released to its users.
		v("oldGuarded", "variables.oldManaged && size(variables.oldCtl) > 0"),
		v("metadataOnly", "variables.isUpdate && object.?spec.orValue(null) == oldObject.?spec.orValue(null) && "+
			"object.?specs.orValue(null) == oldObject.?specs.orValue(null) && variables.newLabels == variables.oldLabels && "+
			"object.metadata.?annotations.orValue({}) == oldObject.metadata.?annotations.orValue({})"),
		v("systemMetadataOnly", "variables.isSystemDeleter && variables.metadataOnly"),
		v("reservedName", "variables.name.startsWith('nmt-') || variables.name.contains('-nmt-')"),
		v("reservedLog", "!variables.isDelete && (string(object.?spec.?log.?value.orValue('')).startsWith('nmt:') || "+
			"object.?specs.orValue([]).exists(s, string(s.?log.?value.orValue('')).startsWith('nmt:')))"),
		v("reservedTag", "!variables.isDelete && ['kprobes', 'tracepoints', 'lsmhooks', 'uprobes', 'usdts'].exists(h, "+
			"object.?spec[?h].orValue([]).exists(k, k.?tags.orValue([]).exists(t, string(t).startsWith('nmt:'))))"),
		v("familyEnabled", "(request.resource.?group.orValue('') + '/' + request.resource.resource) in variables.enabledResources"),
		v("protectedLabel", "variables.newLabels[?'policy.nomothetes.io/protected'].orValue('') == 'true'"),
	}
}

var childrenGuardValidations = []admissionregistrationv1.Validation{
	// The operator ServiceAccount.
	check("!variables.isOperator || variables.isDelete || variables.familyEnabled",
		"the operator may write only kinds of enabled families (chart value kinds.*)"),
	check("!variables.isOperator || variables.isDelete || (variables.newManaged && variables.newCtlOK)",
		"operator writes need app.kubernetes.io/managed-by=nomothetes, the owner label and one controller ownerReference to the owning ManagedPolicy or ClusterManagedPolicy"),
	// On create and on adoption (an object still labelled adoptable).
	check("!variables.isOperator || !(variables.isCreate || (variables.isUpdate && variables.oldAdoptable != '')) || "+
		"!(variables.ns in variables.protectedNamespaces) || variables.protectedLabel",
		"in a protected namespace the operator needs the label policy.nomothetes.io/protected=true"),
	check("!variables.isOperator || !variables.isUpdate || "+
		"(variables.oldGuarded && size(variables.oldCtl) == 1 && size(variables.newCtl) == 1 && variables.oldCtl[0].uid == variables.newCtl[0].uid) || "+
		"(variables.oldAdoptable != '' && variables.oldAdoptable == variables.newOwner)",
		"the operator may update only its own children, or an object labelled policy.nomothetes.io/adoptable for the owner"),
	check("!variables.isOperator || !variables.isDelete || variables.oldManaged",
		"the operator may delete only objects labelled app.kubernetes.io/managed-by=nomothetes"),
	// Everyone else.
	check("variables.exempt || !variables.isUpdate || !variables.oldGuarded || variables.systemMetadataOnly",
		"this object is managed by Nomothetes: change its ManagedPolicy or ClusterManagedPolicy instead"),
	check("variables.exempt || variables.isSystemDeleter || !variables.isDelete || !variables.oldGuarded",
		"this object is managed by Nomothetes: delete its ManagedPolicy or ClusterManagedPolicy instead"),
	check("variables.exempt || !variables.newManaged || variables.oldManaged",
		"only the nomothetes operator may set app.kubernetes.io/managed-by=nomothetes"),
	check("variables.exempt || variables.isDelete || variables.systemMetadataOnly || "+
		"!(variables.reservedName || variables.reservedLog || variables.reservedTag)",
		"names starting nmt- or containing -nmt-, spec.log.value starting nmt: and hooks tagged nmt: are reserved for the nomothetes operator"),
	check("variables.exempt || variables.isDelete || variables.newRefs.all(r, variables.oldRefs.exists(o, o.uid == r.uid))",
		"only the nomothetes operator may add an ownerReference to a ManagedPolicy or ClusterManagedPolicy"),
}

// crdGuardSpec: design §3 "nomothetes-crd-guard". It matches every CRD DELETE,
// because resourceNames never match DeleteCollection items, and filters by
// oldObject.metadata.name.
func crdGuardSpec() admissionregistrationv1.ValidatingAdmissionPolicySpec {
	return admissionregistrationv1.ValidatingAdmissionPolicySpec{
		FailurePolicy: ptr.To(admissionregistrationv1.Fail),
		MatchConstraints: matchResources(rule("apiextensions.k8s.io",
			[]admissionregistrationv1.OperationType{admissionregistrationv1.Delete}, "customresourcedefinitions")),
		MatchConditions: []admissionregistrationv1.MatchCondition{{
			Name:       "nomothetes-crd",
			Expression: "oldObject.metadata.name in ['managedpolicies.policy.nomothetes.io', 'clustermanagedpolicies.policy.nomothetes.io']",
		}},
		Validations: []admissionregistrationv1.Validation{
			check("oldObject.metadata.?annotations[?'policy.nomothetes.io/allow-delete'].orValue('') == 'true'",
				"deleting a Nomothetes CRD deletes every policy object and child it holds; annotate it policy.nomothetes.io/allow-delete=true first (nomo uninstall --keep-enforcing does this safely)"),
		},
	}
}
```

**Step 5: Tidy, then watch the tests pass.**

```bash
go mod tidy
go test ./internal/admission/
go vet ./internal/admission/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/admission`; `go vet` prints nothing. `go mod tidy` changes nothing yet.

**Step 6: Commit.**

```bash
gofmt -l internal/admission/policies.go internal/admission/policies_test.go internal/admission/stub.go internal/admission/stub_test.go
git add internal/admission/policies.go internal/admission/policies_test.go internal/admission/stub.go internal/admission/stub_test.go
git commit -F - <<'EOF'
feat(admission): build the three ValidatingAdmissionPolicies

nomothetes-authorizer checks per-child verbs, status writes, applied-by,
adoption, the protected override and orphan-finalizer removal.
nomothetes-children-guard confines the operator to its own children and
reserves managed-by, names, log values and tags for it.
nomothetes-crd-guard protects both CRDs from deletion.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.04-T3: Compare live objects with the expected ones

`Compare` is the heart of the guard (design §3 reconcile step 1). It must report a missing object, a Warn-only or narrowed binding, an edited CEL expression and a weakened failure policy, and it must not report the API server's own defaulting. DESIGN DEVIATION (addition): it also rejects any `paramKind` or `paramRef`, because a binding whose param is missing with `parameterNotFoundAction: Allow` skips the policy.

**Files:**
- Create: `internal/admission/compare.go`
- Modify: `internal/admission/stub.go` (remove the `Compare` stub)
- Test: `internal/admission/compare_test.go`

**Step 1: Write the failing test.**

`internal/admission/compare_test.go`:

```go
package admission

import (
	"slices"
	"testing"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	"github.com/nomothetes/nomothetes/internal/opconfig"
)

func fields(ms []Mismatch) []string {
	var out []string
	for _, m := range ms {
		out = append(out, m.String())
	}
	return out
}

func TestCompareIdenticalIsClean(t *testing.T) {
	for _, w := range mustExpected(t, opconfig.Default()) {
		if ms := Compare(w, w.Policy.DeepCopy(), w.Binding.DeepCopy()); len(ms) != 0 {
			t.Fatalf("%s: %v", w.Policy.Name, fields(ms))
		}
	}
}

func TestCompareMissing(t *testing.T) {
	w := mustExpected(t, opconfig.Default())[2]
	got := fields(Compare(w, nil, nil))
	want := []string{"nomothetes-crd-guard: policy: missing", "nomothetes-crd-guard: binding: missing"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestCompareDefaultedFieldsAreEqual(t *testing.T) {
	w := mustExpected(t, opconfig.Default())[0]
	p := w.Policy.DeepCopy()
	p.Spec.MatchConstraints.MatchPolicy = nil
	p.Spec.MatchConstraints.NamespaceSelector = nil
	p.Spec.MatchConstraints.ObjectSelector = nil
	p.Spec.MatchConstraints.ResourceRules[0].Scope = nil
	b := w.Binding.DeepCopy()
	b.Spec.MatchResources = &admissionregistrationv1.MatchResources{}
	if ms := Compare(w, p, b); len(ms) != 0 {
		t.Fatalf("defaulted fields must compare equal: %v", fields(ms))
	}
}

func TestCompareFindsEachWeakening(t *testing.T) {
	w := mustExpected(t, opconfig.Default())[1]
	cases := map[string]struct {
		policy  func(*admissionregistrationv1.ValidatingAdmissionPolicy)
		binding func(*admissionregistrationv1.ValidatingAdmissionPolicyBinding)
	}{
		"nomothetes-children-guard: policy.failurePolicy: must be Fail": {policy: func(p *admissionregistrationv1.ValidatingAdmissionPolicy) {
			p.Spec.FailurePolicy = ptr.To(admissionregistrationv1.Ignore)
		}},
		"nomothetes-children-guard: policy.paramKind: must be unset": {policy: func(p *admissionregistrationv1.ValidatingAdmissionPolicy) {
			p.Spec.ParamKind = &admissionregistrationv1.ParamKind{APIVersion: "v1", Kind: "ConfigMap"}
		}},
		"nomothetes-children-guard: policy.matchConstraints: differs": {policy: func(p *admissionregistrationv1.ValidatingAdmissionPolicy) {
			p.Spec.MatchConstraints.ResourceRules[0].Resources = []string{"ciliumnetworkpolicies"}
		}},
		"nomothetes-children-guard: policy.celHash: differs": {policy: func(p *admissionregistrationv1.ValidatingAdmissionPolicy) {
			p.Spec.Validations[0].Expression = "true"
		}},
		"nomothetes-children-guard: binding.validationActions: Deny not present": {binding: func(b *admissionregistrationv1.ValidatingAdmissionPolicyBinding) {
			b.Spec.ValidationActions = []admissionregistrationv1.ValidationAction{admissionregistrationv1.Warn}
		}},
		"nomothetes-children-guard: binding.policyName: differs": {binding: func(b *admissionregistrationv1.ValidatingAdmissionPolicyBinding) {
			b.Spec.PolicyName = "other"
		}},
		"nomothetes-children-guard: binding.paramRef: must be unset": {binding: func(b *admissionregistrationv1.ValidatingAdmissionPolicyBinding) {
			b.Spec.ParamRef = &admissionregistrationv1.ParamRef{Name: "x"}
		}},
		"nomothetes-children-guard: binding.matchResources: narrowed": {binding: func(b *admissionregistrationv1.ValidatingAdmissionPolicyBinding) {
			b.Spec.MatchResources = &admissionregistrationv1.MatchResources{
				NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"guarded": "yes"}},
			}
		}},
	}
	for want, c := range cases {
		p, b := w.Policy.DeepCopy(), w.Binding.DeepCopy()
		if c.policy != nil {
			c.policy(p)
		}
		if c.binding != nil {
			c.binding(b)
		}
		if got := fields(Compare(w, p, b)); !slices.Equal(got, []string{want}) {
			t.Errorf("got %v, want [%s]", got, want)
		}
	}
}

func TestCompareAcceptsAuditBesideDeny(t *testing.T) {
	w := mustExpected(t, opconfig.Default())[0]
	b := w.Binding.DeepCopy()
	b.Spec.ValidationActions = []admissionregistrationv1.ValidationAction{admissionregistrationv1.Deny, admissionregistrationv1.Audit}
	if ms := Compare(w, w.Policy.DeepCopy(), b); len(ms) != 0 {
		t.Fatalf("Deny plus Audit must be accepted: %v", fields(ms))
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/admission/
```

Expected: `--- FAIL: TestCompareIdenticalIsClean` with `[*: guard: admission: not implemented (work package M0.04)]`, and failures in the other Compare tests.

**Step 3: Remove the `Compare` stub.** Replace `internal/admission/stub.go` with:

```go
package admission

import (
	"context"
	"errors"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/opconfig"
	"github.com/nomothetes/nomothetes/internal/render"
)

// ErrNotImplemented is returned by the stubs until M0.04 lands.
var ErrNotImplemented = errors.New("admission: not implemented (work package M0.04)")

// NewGuard is a stub until M0.04-T5.
func NewGuard(r client.Reader, cfg *opconfig.Config) Guard {
	return GuardFunc(func(context.Context) (GuardResult, error) { return GuardResult{}, ErrNotImplemented })
}

// CheckProtected is a stub until M0.04-T4.
func CheckProtected(p v1alpha1.PolicyObject, rendered *render.Result, cfg *opconfig.Config) ProtectedDecision {
	return ProtectedDecision{Protected: true, Allowed: false, Message: ErrNotImplemented.Error()}
}
```

**Step 4: Write the implementation.**

`internal/admission/compare.go`:

```go
package admission

import (
	"slices"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	"github.com/nomothetes/nomothetes/internal/canon"
)

// Compare returns every mismatch between want and the live objects. A nil
// live object is a "missing" mismatch. It compares policyName,
// validationActions (must include Deny), the full matchResources and
// matchConstraints after defaulting, failurePolicy (must be Fail), that no
// paramKind or paramRef is set, and a hash of every CEL expression, variable
// and matchCondition. Messages, labels and auditAnnotations are not compared.
func Compare(want Expected, livePolicy *admissionregistrationv1.ValidatingAdmissionPolicy, liveBinding *admissionregistrationv1.ValidatingAdmissionPolicyBinding) []Mismatch {
	name := want.Policy.Name
	var out []Mismatch
	add := func(field, detail string) { out = append(out, Mismatch{Policy: name, Field: field, Detail: detail}) }

	if livePolicy == nil {
		add("policy", "missing")
	} else {
		ls, ws := livePolicy.Spec, want.Policy.Spec
		if ls.FailurePolicy == nil || *ls.FailurePolicy != admissionregistrationv1.Fail {
			add("policy.failurePolicy", "must be Fail")
		}
		if ls.ParamKind != nil {
			add("policy.paramKind", "must be unset")
		}
		if !equality.Semantic.DeepEqual(defaulted(ls.MatchConstraints), defaulted(ws.MatchConstraints)) {
			add("policy.matchConstraints", "differs")
		}
		if celHash(ls) != celHash(ws) {
			add("policy.celHash", "differs")
		}
	}

	if liveBinding == nil {
		add("binding", "missing")
		return out
	}
	lb := liveBinding.Spec
	if lb.PolicyName != name {
		add("binding.policyName", "differs")
	}
	if !slices.Contains(lb.ValidationActions, admissionregistrationv1.Deny) {
		add("binding.validationActions", "Deny not present")
	}
	if lb.ParamRef != nil {
		add("binding.paramRef", "must be unset")
	}
	if lb.MatchResources != nil && !equality.Semantic.DeepEqual(defaulted(lb.MatchResources), defaulted(&admissionregistrationv1.MatchResources{})) {
		add("binding.matchResources", "narrowed")
	}
	return out
}

// defaulted returns a copy of m with the API server's defaults applied:
// matchPolicy Equivalent, empty namespace and object selectors, rule scope "*".
func defaulted(m *admissionregistrationv1.MatchResources) *admissionregistrationv1.MatchResources {
	if m == nil {
		m = &admissionregistrationv1.MatchResources{}
	}
	c := m.DeepCopy()
	if c.MatchPolicy == nil {
		c.MatchPolicy = ptr.To(admissionregistrationv1.Equivalent)
	}
	if c.NamespaceSelector == nil {
		c.NamespaceSelector = &metav1.LabelSelector{}
	}
	if c.ObjectSelector == nil {
		c.ObjectSelector = &metav1.LabelSelector{}
	}
	for _, rules := range [][]admissionregistrationv1.NamedRuleWithOperations{c.ResourceRules, c.ExcludeResourceRules} {
		for i := range rules {
			if rules[i].Scope == nil {
				rules[i].Scope = ptr.To(admissionregistrationv1.AllScopes)
			}
		}
	}
	return c
}

type celExpr struct {
	Name       string `json:"name,omitempty"`
	Expression string `json:"expression"`
}

// celHash is the canonical sha256 of every CEL expression in spec: match
// conditions and variables with their names, validations with their
// expression and messageExpression, in order.
func celHash(spec admissionregistrationv1.ValidatingAdmissionPolicySpec) string {
	var mc, vars, vals []celExpr
	for _, c := range spec.MatchConditions {
		mc = append(mc, celExpr{Name: c.Name, Expression: c.Expression})
	}
	for _, x := range spec.Variables {
		vars = append(vars, celExpr{Name: x.Name, Expression: x.Expression})
	}
	for _, x := range spec.Validations {
		vals = append(vals, celExpr{Expression: x.Expression}, celExpr{Name: "messageExpression", Expression: x.MessageExpression})
	}
	h, err := canon.SHA256(map[string]any{"matchConditions": mc, "variables": vars, "validations": vals})
	if err != nil {
		return "error"
	}
	return h
}
```

**Step 5: Run it and watch it pass.**

```bash
go test ./internal/admission/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/admission`.

**Step 6: Commit.**

```bash
gofmt -l internal/admission/compare.go internal/admission/compare_test.go internal/admission/stub.go
git add internal/admission/compare.go internal/admission/compare_test.go internal/admission/stub.go
git commit -F - <<'EOF'
feat(admission): compare live VAPs and bindings with the expected ones

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.04-T4: The protected-namespace decision

`CheckProtected` is called by the reconciler (M0.03) before it writes. An MP is protected when its namespace is in `cfg.ProtectedSet()`, which always includes the operator and Cilium namespaces. A CMP is protected unless every subject selector of every rendered child provably excludes every protected namespace; anything unclear counts as protected (design §3 step 2: "unknown counts as a match").

**Files:**
- Create: `internal/admission/protected.go`
- Modify: `internal/admission/stub.go` (remove the `CheckProtected` stub)
- Test: `internal/admission/protected_test.go`

**Step 1: Write the failing test.**

`internal/admission/protected_test.go`:

```go
package admission

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/opconfig"
	"github.com/nomothetes/nomothetes/internal/render"
)

func mpIn(ns string, ann map[string]string) *v1alpha1.ManagedPolicy {
	return &v1alpha1.ManagedPolicy{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: ns, Annotations: ann}}
}

func cmpWith(ann map[string]string) *v1alpha1.ClusterManagedPolicy {
	return &v1alpha1.ClusterManagedPolicy{ObjectMeta: metav1.ObjectMeta{Name: "p", Annotations: ann}}
}

func renderedCCNP(rules ...map[string]any) *render.Result {
	obj := map[string]any{"apiVersion": "cilium.io/v2", "kind": "CiliumClusterwideNetworkPolicy", "metadata": map[string]any{"name": "p"}}
	if len(rules) == 1 {
		obj["spec"] = rules[0]
	} else {
		specs := make([]any, len(rules))
		for i, r := range rules {
			specs[i] = r
		}
		obj["specs"] = specs
	}
	return &render.Result{Primary: &render.Child{Role: v1alpha1.RolePrimary, Object: &unstructured.Unstructured{Object: obj}}}
}

func selector(sel map[string]any) map[string]any {
	return map[string]any{"endpointSelector": sel, "ingress": []any{map[string]any{}}}
}

func nsLabels(ns string) map[string]any {
	return map[string]any{"matchLabels": map[string]any{"k8s:io.kubernetes.pod.namespace": ns}}
}

func expr(key, op string, values ...string) map[string]any {
	vs := make([]any, len(values))
	for i, v := range values {
		vs[i] = v
	}
	return map[string]any{"matchExpressions": []any{map[string]any{"key": key, "operator": op, "values": vs}}}
}

var allow = map[string]string{v1alpha1.AnnotationAllowProtected: "true"}

func TestCheckProtectedManagedPolicy(t *testing.T) {
	cfg := opconfig.Default()
	cases := []struct {
		name string
		p    v1alpha1.PolicyObject
		want ProtectedDecision
	}{
		{"ordinary namespace", mpIn("shop", nil), ProtectedDecision{Protected: false, Allowed: true}},
		{"kube-system", mpIn("kube-system", nil), ProtectedDecision{Protected: true, Allowed: false, Message: msgNamespaceProtected}},
		{"operator namespace", mpIn("nomothetes-system", nil), ProtectedDecision{Protected: true, Allowed: false, Message: msgNamespaceProtected}},
		{"override", mpIn("kube-system", allow), ProtectedDecision{Protected: true, Allowed: true, Message: msgOverridden}},
		{"override must be true", mpIn("kube-system", map[string]string{v1alpha1.AnnotationAllowProtected: "yes"}), ProtectedDecision{Protected: true, Allowed: false, Message: msgNamespaceProtected}},
	}
	for _, c := range cases {
		if got := CheckProtected(c.p, nil, cfg); got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}

func TestCheckProtectedCiliumNamespaceIsAlwaysProtected(t *testing.T) {
	cfg := opconfig.Default()
	cfg.Cilium.Namespace = "cilium"
	if !CheckProtected(mpIn("cilium", nil), nil, cfg).Protected {
		t.Fatal("the Cilium namespace must be protected")
	}
}

func TestCheckProtectedClusterManagedPolicy(t *testing.T) {
	cfg := opconfig.Default() // protected: kube-system, nomothetes-system
	const key = "k8s:io.kubernetes.pod.namespace"
	cases := []struct {
		name      string
		rendered  *render.Result
		protected bool
	}{
		{"nil rendered", nil, true},
		{"no children", &render.Result{}, true},
		{"empty selector", renderedCCNP(selector(map[string]any{})), true},
		{"other label only", renderedCCNP(selector(map[string]any{"matchLabels": map[string]any{"app": "web"}})), true},
		{"pinned to shop", renderedCCNP(selector(nsLabels("shop"))), false},
		{"pinned to kube-system", renderedCCNP(selector(nsLabels("kube-system"))), true},
		{"unprefixed key", renderedCCNP(selector(map[string]any{"matchLabels": map[string]any{"io.kubernetes.pod.namespace": "shop"}})), false},
		{"In without protected", renderedCCNP(selector(expr(key, "In", "shop", "web"))), false},
		{"In with protected", renderedCCNP(selector(expr(key, "In", "shop", "kube-system"))), true},
		{"NotIn every protected", renderedCCNP(selector(expr(key, "NotIn", "kube-system", "nomothetes-system"))), false},
		{"NotIn some protected", renderedCCNP(selector(expr(key, "NotIn", "kube-system"))), true},
		{"Exists", renderedCCNP(selector(expr(key, "Exists"))), true},
		{"nodeSelector", renderedCCNP(map[string]any{"nodeSelector": map[string]any{}, "ingress": []any{map[string]any{}}}), true},
		{"specs all safe", renderedCCNP(selector(nsLabels("shop")), selector(nsLabels("web"))), false},
		{"specs one unsafe", renderedCCNP(selector(nsLabels("shop")), selector(map[string]any{})), true},
	}
	for _, c := range cases {
		got := CheckProtected(cmpWith(nil), c.rendered, cfg)
		if got.Protected != c.protected || got.Allowed == c.protected {
			t.Errorf("%s: got %+v, want protected=%v", c.name, got, c.protected)
		}
		if c.protected && got.Message != msgSelectorProtected {
			t.Errorf("%s: message = %q", c.name, got.Message)
		}
	}
	if got := CheckProtected(cmpWith(allow), renderedCCNP(selector(map[string]any{})), cfg); !got.Protected || !got.Allowed {
		t.Fatalf("override on a CMP: %+v", got)
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/admission/
```

Expected: a build failure, `undefined: msgNamespaceProtected` (and `msgOverridden`, `msgSelectorProtected`).

**Step 3: Remove the `CheckProtected` stub.** Replace `internal/admission/stub.go` with:

```go
package admission

import (
	"context"
	"errors"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/nomothetes/nomothetes/internal/opconfig"
)

// ErrNotImplemented is returned by the stubs until M0.04 lands.
var ErrNotImplemented = errors.New("admission: not implemented (work package M0.04)")

// NewGuard is a stub until M0.04-T5.
func NewGuard(r client.Reader, cfg *opconfig.Config) Guard {
	return GuardFunc(func(context.Context) (GuardResult, error) { return GuardResult{}, ErrNotImplemented })
}
```

**Step 4: Write the implementation.**

`internal/admission/protected.go`:

```go
package admission

import (
	"slices"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/opconfig"
	"github.com/nomothetes/nomothetes/internal/render"
)

// Fixed ProtectedNamespace messages.
const (
	msgNamespaceProtected = "the namespace is protected (protectedNamespaces); set policy.nomothetes.io/allow-protected: \"true\", which needs the nomothetes-protected-override role"
	msgSelectorProtected  = "a selector can match a protected namespace, or cannot be proven not to; set policy.nomothetes.io/allow-protected: \"true\", which needs the nomothetes-protected-override role"
	msgOverridden         = "targets a protected namespace; allowed by policy.nomothetes.io/allow-protected"
)

// namespaceKeys are the endpoint label keys that name a pod's namespace, with
// and without a Cilium source prefix.
var namespaceKeys = []string{"k8s:io.kubernetes.pod.namespace", "io.kubernetes.pod.namespace", "any:io.kubernetes.pod.namespace"}

// CheckProtected decides ProtectedNamespace for p and its rendered children.
// An MP is protected when its namespace is in cfg.ProtectedSet(). A CMP is
// protected unless every subject selector of every rendered child provably
// excludes all protected namespaces: one requirement on the pod-namespace
// label must be an equality or In with no protected value, or a NotIn that
// lists every protected namespace. A nodeSelector, an empty selector, a nil
// rendered result or anything unparseable counts as a match.
func CheckProtected(p v1alpha1.PolicyObject, rendered *render.Result, cfg *opconfig.Config) ProtectedDecision {
	protected := cfg.ProtectedSet()
	var isProtected bool
	msg := msgNamespaceProtected
	if !p.ClusterScoped() {
		isProtected = slices.Contains(protected, p.GetNamespace())
	} else {
		msg = msgSelectorProtected
		isProtected = !clusterChildrenSafe(rendered, protected)
	}
	if !isProtected {
		return ProtectedDecision{Protected: false, Allowed: true}
	}
	if p.GetAnnotations()[v1alpha1.AnnotationAllowProtected] == "true" {
		return ProtectedDecision{Protected: true, Allowed: true, Message: msgOverridden}
	}
	return ProtectedDecision{Protected: true, Allowed: false, Message: msg}
}

func clusterChildrenSafe(rendered *render.Result, protected []string) bool {
	if rendered == nil {
		return false
	}
	children := rendered.Children()
	if len(children) == 0 {
		return false
	}
	for _, c := range children {
		if c == nil || c.Object == nil {
			return false
		}
		var rules []any
		if spec, ok := c.Object.Object["spec"]; ok {
			rules = append(rules, spec)
		}
		if specs, ok := c.Object.Object["specs"].([]any); ok {
			rules = append(rules, specs...)
		}
		if len(rules) == 0 {
			return false
		}
		for _, r := range rules {
			if !ruleSafe(r, protected) {
				return false
			}
		}
	}
	return true
}

func ruleSafe(r any, protected []string) bool {
	rule, ok := r.(map[string]any)
	if !ok {
		return false
	}
	if _, ok := rule["nodeSelector"]; ok {
		return false
	}
	sel, ok := rule["endpointSelector"].(map[string]any)
	if !ok {
		return false
	}
	if ml, ok := sel["matchLabels"].(map[string]any); ok {
		for _, k := range namespaceKeys {
			if v, ok := ml[k].(string); ok && !slices.Contains(protected, v) {
				return true
			}
		}
	}
	exprs, _ := sel["matchExpressions"].([]any)
	for _, e := range exprs {
		m, ok := e.(map[string]any)
		if !ok {
			continue
		}
		key, _ := m["key"].(string)
		if !slices.Contains(namespaceKeys, key) {
			continue
		}
		values := stringList(m["values"])
		switch m["operator"] {
		case "In":
			if len(values) > 0 && !slices.ContainsFunc(values, func(s string) bool { return slices.Contains(protected, s) }) {
				return true
			}
		case "NotIn":
			if !slices.ContainsFunc(protected, func(s string) bool { return !slices.Contains(values, s) }) {
				return true
			}
		}
	}
	return false
}

func stringList(v any) []string {
	items, _ := v.([]any)
	out := make([]string, 0, len(items))
	for _, i := range items {
		if s, ok := i.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
```

**Step 5: Run it and watch it pass.**

```bash
go test ./internal/admission/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/admission`.

**Step 6: Commit.**

```bash
gofmt -l internal/admission/protected.go internal/admission/protected_test.go internal/admission/stub.go
git add internal/admission/protected.go internal/admission/protected_test.go internal/admission/stub.go
git commit -F - <<'EOF'
feat(admission): decide the protected-namespace rule

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.04-T5: The guard, and the end of the stubs

`NewGuard` reads the three VAPs and bindings and runs `Compare`. With `admissionPolicy.required` false it returns `Unguarded` and reads nothing. `GuardResult.Info` converts the result for nomothetes-info. This task deletes `stub.go` and `stub_test.go`, as M0.01's contract requires once every stub is implemented.

The reader is the operator's cached client in production; its first `Get` of a VAP starts an informer, which needs list and watch (the chart grants them in T14).

**Files:**
- Create: `internal/admission/guard.go`
- Delete: `internal/admission/stub.go`, `internal/admission/stub_test.go`
- Test: `internal/admission/guard_test.go`

**Step 1: Write the failing test.**

`internal/admission/guard_test.go`:

```go
package admission

import (
	"context"
	"errors"
	"slices"
	"testing"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/nomothetes/nomothetes/internal/nomoinfo"
	"github.com/nomothetes/nomothetes/internal/opconfig"
)

func fakeReader(t *testing.T, objs ...client.Object) client.Reader {
	t.Helper()
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return fake.NewClientBuilder().WithScheme(s).WithObjects(objs...).Build()
}

func liveObjects(t *testing.T, cfg *opconfig.Config, skipBinding string) []client.Object {
	var out []client.Object
	for _, e := range mustExpected(t, cfg) {
		out = append(out, e.Policy.DeepCopy())
		if e.Binding.Name != skipBinding {
			out = append(out, e.Binding.DeepCopy())
		}
	}
	return out
}

type failingReader struct{ client.Reader }

func (failingReader) Get(context.Context, client.ObjectKey, client.Object, ...client.GetOption) error {
	return errors.New("boom")
}

func TestGuardUnguardedReadsNothing(t *testing.T) {
	cfg := opconfig.Default()
	cfg.AdmissionPolicy.Required = false
	r, err := NewGuard(failingReader{}, cfg).Check(context.Background())
	if err != nil || r.State != nomoinfo.GuardUnguarded || r.Blocked() {
		t.Fatalf("Check = %+v, %v", r, err)
	}
}

func TestGuardGuarded(t *testing.T) {
	cfg := opconfig.Default()
	r, err := NewGuard(fakeReader(t, liveObjects(t, cfg, "")...), cfg).Check(context.Background())
	if err != nil || r.State != nomoinfo.GuardGuarded || len(r.Mismatches) != 0 {
		t.Fatalf("Check = %+v, %v", r, err)
	}
}

func TestGuardMissingBinding(t *testing.T) {
	cfg := opconfig.Default()
	r, err := NewGuard(fakeReader(t, liveObjects(t, cfg, PolicyCRDGuard)...), cfg).Check(context.Background())
	if err != nil || !r.Blocked() {
		t.Fatalf("Check = %+v, %v", r, err)
	}
	info := r.Info()
	if info.State != nomoinfo.GuardMissing || !slices.Equal(info.Mismatches, []string{"nomothetes-crd-guard: binding: missing"}) {
		t.Fatalf("Info = %+v", info)
	}
}

func TestGuardWarnOnlyBinding(t *testing.T) {
	cfg := opconfig.Default()
	objs := liveObjects(t, cfg, "")
	for _, o := range objs {
		if b, ok := o.(*admissionregistrationv1.ValidatingAdmissionPolicyBinding); ok && b.Name == PolicyAuthorizer {
			b.Spec.ValidationActions = []admissionregistrationv1.ValidationAction{admissionregistrationv1.Warn}
		}
	}
	r, err := NewGuard(fakeReader(t, objs...), cfg).Check(context.Background())
	if err != nil || !r.Blocked() || r.Mismatches[0].String() != "nomothetes-authorizer: binding.validationActions: Deny not present" {
		t.Fatalf("Check = %+v, %v", r, err)
	}
}

func TestGuardReaderError(t *testing.T) {
	if _, err := NewGuard(failingReader{}, opconfig.Default()).Check(context.Background()); err == nil {
		t.Fatal("a read error must be returned")
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/admission/
```

Expected: a build failure, `r.Info undefined (type GuardResult has no field or method Info)`.

**Step 3: Delete the stubs and write the guard.**

```bash
git rm internal/admission/stub.go internal/admission/stub_test.go
```

`internal/admission/guard.go`:

```go
package admission

import (
	"context"
	"fmt"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/nomothetes/nomothetes/internal/nomoinfo"
	"github.com/nomothetes/nomothetes/internal/opconfig"
)

type liveGuard struct {
	r        client.Reader
	required bool
	want     []Expected
	err      error
}

// NewGuard returns a Guard that reads the live objects through r. With
// cfg.AdmissionPolicy.Required false it always returns GuardUnguarded and
// reads nothing. r needs get on validatingadmissionpolicies and
// validatingadmissionpolicybindings (list and watch too when r is a cache).
func NewGuard(r client.Reader, cfg *opconfig.Config) Guard {
	g := &liveGuard{r: r, required: cfg != nil && cfg.AdmissionPolicy.Required}
	if g.required {
		g.want, g.err = ExpectedObjects(cfg)
	}
	return g
}

func (g *liveGuard) Check(ctx context.Context) (GuardResult, error) {
	if !g.required {
		return GuardResult{State: nomoinfo.GuardUnguarded}, nil
	}
	if g.err != nil {
		return GuardResult{}, g.err
	}
	var all []Mismatch
	for _, w := range g.want {
		p := &admissionregistrationv1.ValidatingAdmissionPolicy{}
		if err := g.r.Get(ctx, client.ObjectKey{Name: w.Policy.Name}, p); apierrors.IsNotFound(err) {
			p = nil
		} else if err != nil {
			return GuardResult{}, fmt.Errorf("admission guard: get policy %s: %w", w.Policy.Name, err)
		}
		b := &admissionregistrationv1.ValidatingAdmissionPolicyBinding{}
		if err := g.r.Get(ctx, client.ObjectKey{Name: w.Binding.Name}, b); apierrors.IsNotFound(err) {
			b = nil
		} else if err != nil {
			return GuardResult{}, fmt.Errorf("admission guard: get binding %s: %w", w.Binding.Name, err)
		}
		all = append(all, Compare(w, p, b)...)
	}
	if len(all) > 0 {
		return GuardResult{State: nomoinfo.GuardMissing, Mismatches: all}, nil
	}
	return GuardResult{State: nomoinfo.GuardGuarded}, nil
}

// Info converts r to the nomothetes-info form.
func (r GuardResult) Info() nomoinfo.Guard {
	g := nomoinfo.Guard{State: r.State}
	for _, m := range r.Mismatches {
		g.Mismatches = append(g.Mismatches, m.String())
	}
	return g
}
```

**Step 4: Run it and watch it pass.**

```bash
go test ./internal/admission/
go vet ./internal/admission/
grep -rn 'ErrNotImplemented' internal/admission/ || echo "no stubs left"
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/admission`; `go vet` prints nothing; `no stubs left`. No other package references `admission.ErrNotImplemented` (M0.03 uses only `GuardFunc` in its tests), so the build below still succeeds.

```bash
go build ./...
```

Expected: no output.

**Step 5: Commit.**

```bash
gofmt -l internal/admission/guard.go internal/admission/guard_test.go
git add internal/admission/guard.go internal/admission/guard_test.go
git commit -F - <<'EOF'
feat(admission): add the admission guard and remove the stubs

NewGuard compares the live VAPs and bindings with ExpectedObjects and
reports GuardMissing on any mismatch, or Unguarded when
admissionPolicy.required is false.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.04-T6: envtest harness and the authorizer suite

Unit tests cannot tell whether CEL works; only an API server can. These suites install the real VAPs from `ExpectedObjects`, wait until each one enforces, and then act as many identities through impersonation. They pass at once if T2's CEL is right. If a case fails, fix `policies.go`, never the test, and re-run the whole package.

How the suite is built:
- `envtest` runs etcd and kube-apiserver only, with RBAC and the ValidatingAdmissionPolicy plugin active. There is no garbage collector, so an orphan delete leaves the MP terminating with the `orphan` finalizer. That is exactly what the orphan-finalizer case needs.
- The admin client is in `system:masters`, so it passes every RBAC and authorizer check. Use it to show that the **VAP** denies something; use impersonated users to show per-verb behaviour.
- `test/crds/` holds minimal CRDs for CiliumNetworkPolicy, CiliumClusterwideNetworkPolicy and TracingPolicy: the real names, scope and status subresource, with an open schema. M0.03 has its own set in `internal/controller/testdata/`; both stay for M0 (cross-plan resolution 2).
- Policies take effect asynchronously. `waitForPolicies` retries one request per VAP that must be denied, for up to 60 seconds.
- `mustDeny` checks both the policy name and the message fragment, so a runtime CEL error (whose message names the failing expression instead) never counts as a pass.
- The `consents` annotation is written in the bound form `nomo apply` writes (M0.07): `findings.FormatConsentAnnotation(findings.BindConsents(cs, render.DesiredSpecHash(spec)))`. `TestAuthorizerAppliedBy` also shows that a spec change keeping the entry is admitted, and that the kept entry then matches nothing (design §16.3 item 3).

Identities:

| Name | Rights (test RBAC) | Shows |
|---|---|---|
| `alice` | MP writes and every CNP verb in `shop` | the normal tenant |
| `bob` | MP writes in `shop`, no CNP rights | child `create` is required |
| `carol` | MP writes and CNP `create` only in `shop` | per-verb checks |
| `pam` | MP and CNP everywhere; `use` on `protectednamespaces` for `kube-system` only | the protected override |
| `system:serviceaccount:shop:flux-applier` | MP and CNP in `shop`, MP only in `payments`; listed in `gitopsAppliers` | a tenant GitOps applier |
| `system:serviceaccount:flux-system:kustomize-controller` | cluster-admin; listed in `gitopsAppliers` | an admin applier: the authorizer is inert |
| `system:serviceaccount:kube-system:generic-garbage-collector`, `...:namespace-controller` | CNP and MP verbs | system deleters |
| `system:serviceaccount:kube-system:cilium-operator` | CNP status | status writes are not guarded |
| `bree` in group `nomo-breakglass` | CNP verbs | break glass |

**Files:**
- Create: `test/crds/cilium.io_ciliumnetworkpolicies.yaml`, `test/crds/cilium.io_ciliumclusterwidenetworkpolicies.yaml`, `test/crds/cilium.io_tracingpolicies.yaml`
- Test: `internal/admission/harness_envtest_test.go`, `internal/admission/authorizer_envtest_test.go`
- Modify: `go.mod` (`go mod tidy`)

**Step 1: Create the test CRDs.**

`test/crds/cilium.io_ciliumnetworkpolicies.yaml`:

```yaml
# Test-only CRD: the real kind names, scope and status subresource, with an
# open schema. Admission envtest suites need the kinds to exist; they do not
# test Cilium or Tetragon schemas.
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: ciliumnetworkpolicies.cilium.io
spec:
  group: cilium.io
  names:
    kind: CiliumNetworkPolicy
    listKind: CiliumNetworkPolicyList
    plural: ciliumnetworkpolicies
    singular: ciliumnetworkpolicy
  scope: Namespaced
  versions:
  - name: v2
    served: true
    storage: true
    subresources:
      status: {}
    schema:
      openAPIV3Schema:
        type: object
        properties:
          spec:
            type: object
            x-kubernetes-preserve-unknown-fields: true
          specs:
            type: array
            items:
              type: object
              x-kubernetes-preserve-unknown-fields: true
          status:
            type: object
            x-kubernetes-preserve-unknown-fields: true
```

`test/crds/cilium.io_ciliumclusterwidenetworkpolicies.yaml`:

```yaml
# Test-only CRD: the real kind names, scope and status subresource, with an
# open schema. Admission envtest suites need the kinds to exist; they do not
# test Cilium or Tetragon schemas.
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: ciliumclusterwidenetworkpolicies.cilium.io
spec:
  group: cilium.io
  names:
    kind: CiliumClusterwideNetworkPolicy
    listKind: CiliumClusterwideNetworkPolicyList
    plural: ciliumclusterwidenetworkpolicies
    singular: ciliumclusterwidenetworkpolicy
  scope: Cluster
  versions:
  - name: v2
    served: true
    storage: true
    subresources:
      status: {}
    schema:
      openAPIV3Schema:
        type: object
        properties:
          spec:
            type: object
            x-kubernetes-preserve-unknown-fields: true
          specs:
            type: array
            items:
              type: object
              x-kubernetes-preserve-unknown-fields: true
          status:
            type: object
            x-kubernetes-preserve-unknown-fields: true
```

`test/crds/cilium.io_tracingpolicies.yaml`:

```yaml
# Test-only CRD: the real kind names, scope and status subresource, with an
# open schema. Admission envtest suites need the kinds to exist; they do not
# test Cilium or Tetragon schemas.
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: tracingpolicies.cilium.io
spec:
  group: cilium.io
  names:
    kind: TracingPolicy
    listKind: TracingPolicyList
    plural: tracingpolicies
    singular: tracingpolicy
  scope: Cluster
  versions:
  - name: v1alpha1
    served: true
    storage: true
    subresources:
      status: {}
    schema:
      openAPIV3Schema:
        type: object
        properties:
          spec:
            type: object
            x-kubernetes-preserve-unknown-fields: true
          specs:
            type: array
            items:
              type: object
              x-kubernetes-preserve-unknown-fields: true
          status:
            type: object
            x-kubernetes-preserve-unknown-fields: true
```

**Step 2: Write the harness.**

`internal/admission/harness_envtest_test.go`:

```go
//go:build envtest

package admission

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/opconfig"
)

// Identities used by the suites. Usernames of ServiceAccounts follow
// system:serviceaccount:<namespace>:<name>.
const (
	userAlice     = "alice" // tenant in shop: MP writes and every CNP verb
	userBob       = "bob"   // MP writes in shop, no CNP rights
	userCarol     = "carol" // MP writes in shop, CNP create only
	userPam       = "pam"   // MP and CNP everywhere, override for kube-system only
	userBree      = "bree"  // break-glass group member with CNP rights
	groupBreak    = "nomo-breakglass"
	saTenant      = "system:serviceaccount:shop:flux-applier"
	saAdmin       = "system:serviceaccount:flux-system:kustomize-controller"
	saGC          = "system:serviceaccount:kube-system:generic-garbage-collector"
	saNSCtl       = "system:serviceaccount:kube-system:namespace-controller"
	saCiliumOp    = "system:serviceaccount:kube-system:cilium-operator"
	nsShop        = "shop"
	nsPayments    = "payments"
	nsTeardown    = "teardown"
	readyDeadline = 60 * time.Second
)

var (
	testEnv  *envtest.Environment
	adminCfg *rest.Config
	admin    client.Client
	scheme   = runtime.NewScheme()
	testCfg  *opconfig.Config
)

func TestMain(m *testing.M) {
	os.Exit(runMain(m))
}

func runMain(m *testing.M) int {
	testEnv = &envtest.Environment{
		CRDDirectoryPaths: []string{
			filepath.Join("..", "..", "config", "crd", "bases"),
			filepath.Join("..", "..", "test", "crds"),
		},
		ErrorIfCRDPathMissing: true,
	}
	var err error
	adminCfg, err = testEnv.Start()
	if err != nil {
		fmt.Fprintln(os.Stderr, "envtest start:", err)
		return 1
	}
	defer func() {
		if err := testEnv.Stop(); err != nil {
			fmt.Fprintln(os.Stderr, "envtest stop:", err)
		}
	}()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	admin, err = client.New(adminCfg, client.Options{Scheme: scheme})
	if err != nil {
		fmt.Fprintln(os.Stderr, "client:", err)
		return 1
	}
	testCfg = opconfig.Default()
	testCfg.AdmissionPolicy.BreakGlassGroups = []string{groupBreak}
	testCfg.AdmissionPolicy.GitOpsAppliers = []string{saTenant, saAdmin}
	ctx := context.Background()
	if err := setup(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "setup:", err)
		return 1
	}
	return m.Run()
}

func setup(ctx context.Context) error {
	for _, ns := range []string{nsShop, nsPayments, nsTeardown, v1alpha1.DefaultNamespace, "flux-system"} {
		if err := admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil {
			return err
		}
	}
	all := []string{"get", "list", "watch", "create", "update", "patch", "delete", "deletecollection"}
	roles := []*rbacv1.ClusterRole{
		clusterRole("test-mp-edit", rbacv1.PolicyRule{APIGroups: []string{"policy.nomothetes.io"}, Resources: []string{"managedpolicies", "clustermanagedpolicies"}, Verbs: all}),
		clusterRole("test-mp-status", rbacv1.PolicyRule{APIGroups: []string{"policy.nomothetes.io"}, Resources: []string{"managedpolicies/status", "clustermanagedpolicies/status"}, Verbs: []string{"get", "update", "patch"}}),
		clusterRole("test-cnp-all", rbacv1.PolicyRule{APIGroups: []string{"cilium.io"}, Resources: []string{"ciliumnetworkpolicies", "ciliumclusterwidenetworkpolicies", "tracingpolicies"}, Verbs: all}),
		clusterRole("test-cnp-create", rbacv1.PolicyRule{APIGroups: []string{"cilium.io"}, Resources: []string{"ciliumnetworkpolicies"}, Verbs: []string{"get", "list", "watch", "create"}}),
		clusterRole("test-cnp-status", rbacv1.PolicyRule{APIGroups: []string{"cilium.io"}, Resources: []string{"ciliumnetworkpolicies/status"}, Verbs: []string{"get", "update", "patch"}}),
		clusterRole("test-protected-kube-system", rbacv1.PolicyRule{APIGroups: []string{"policy.nomothetes.io"}, Resources: []string{"protectednamespaces"}, ResourceNames: []string{"kube-system"}, Verbs: []string{"use"}}),
	}
	for _, r := range roles {
		if err := admin.Create(ctx, r); err != nil {
			return err
		}
	}
	bindings := []client.Object{
		roleBinding(nsShop, "alice-mp", "test-mp-edit", user(userAlice)),
		roleBinding(nsShop, "alice-cnp", "test-cnp-all", user(userAlice)),
		roleBinding(nsShop, "bob-mp", "test-mp-edit", user(userBob)),
		roleBinding(nsShop, "carol-mp", "test-mp-edit", user(userCarol)),
		roleBinding(nsShop, "carol-cnp", "test-cnp-create", user(userCarol)),
		roleBinding(nsShop, "tenant-mp", "test-mp-edit", sa("shop", "flux-applier")),
		roleBinding(nsShop, "tenant-cnp", "test-cnp-all", sa("shop", "flux-applier")),
		roleBinding(nsPayments, "tenant-mp", "test-mp-edit", sa("shop", "flux-applier")),
		clusterRoleBinding("pam-mp", "test-mp-edit", user(userPam)),
		clusterRoleBinding("pam-cnp", "test-cnp-all", user(userPam)),
		clusterRoleBinding("pam-protected", "test-protected-kube-system", user(userPam)),
		clusterRoleBinding("bree-cnp", "test-cnp-all", user(userBree)),
		clusterRoleBinding("operator-cnp", "test-cnp-all", sa(v1alpha1.DefaultNamespace, v1alpha1.OperatorServiceAccount)),
		clusterRoleBinding("operator-mp", "test-mp-status", sa(v1alpha1.DefaultNamespace, v1alpha1.OperatorServiceAccount)),
		clusterRoleBinding("gc-cnp", "test-cnp-all", sa("kube-system", "generic-garbage-collector"), sa("kube-system", "namespace-controller")),
		clusterRoleBinding("gc-mp", "test-mp-edit", sa("kube-system", "generic-garbage-collector"), sa("kube-system", "namespace-controller")),
		clusterRoleBinding("cilium-operator-status", "test-cnp-status", sa("kube-system", "cilium-operator")),
		clusterRoleBinding("admin-sa", "cluster-admin", sa("flux-system", "kustomize-controller")),
	}
	for _, b := range bindings {
		if err := admin.Create(ctx, b); err != nil {
			return err
		}
	}
	want, err := ExpectedObjects(testCfg)
	if err != nil {
		return err
	}
	for _, e := range want {
		if err := admin.Create(ctx, e.Policy.DeepCopy()); err != nil {
			return fmt.Errorf("create %s: %w", e.Policy.Name, err)
		}
		if err := admin.Create(ctx, e.Binding.DeepCopy()); err != nil {
			return fmt.Errorf("create binding %s: %w", e.Binding.Name, err)
		}
	}
	return waitForPolicies(ctx)
}

// waitForPolicies waits until each VAP denies a dry-run request it must deny.
// Policies take effect asynchronously after their informers sync.
func waitForPolicies(ctx context.Context) error {
	deadline := time.Now().Add(readyDeadline)
	probes := map[string]func() error{
		PolicyAuthorizer: func() error {
			mp := newMP(nsShop, "ready-probe", cnp("ready-probe"), nil, nil) // no applied-by
			return admin.Create(ctx, mp, client.DryRunAll)
		},
		PolicyChildrenGuard: func() error {
			u := cnpObject(nsShop, "nmt-ready-probe", nil)
			return admin.Create(ctx, u) // the guard skips dry runs, so this one is real
		},
		PolicyCRDGuard: func() error {
			crd := &unstructured.Unstructured{}
			crd.SetAPIVersion("apiextensions.k8s.io/v1")
			crd.SetKind("CustomResourceDefinition")
			crd.SetName("managedpolicies.policy.nomothetes.io")
			return admin.Delete(ctx, crd, client.DryRunAll)
		},
	}
	for name, probe := range probes {
		for {
			err := probe()
			if err != nil && strings.Contains(err.Error(), "ValidatingAdmissionPolicy '"+name+"'") {
				break
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("policy %s not enforced after %s (last result: %v)", name, readyDeadline, err)
			}
			if err == nil && name == PolicyChildrenGuard {
				_ = admin.Delete(ctx, cnpObject(nsShop, "nmt-ready-probe", nil))
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	return nil
}

func clusterRole(name string, rules ...rbacv1.PolicyRule) *rbacv1.ClusterRole {
	return &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: name}, Rules: rules}
}

func user(name string) rbacv1.Subject {
	return rbacv1.Subject{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: name}
}

func sa(ns, name string) rbacv1.Subject {
	return rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Namespace: ns, Name: name}
}

func roleBinding(ns, name, clusterRole string, subjects ...rbacv1.Subject) *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: clusterRole},
		Subjects:   subjects,
	}
}

func clusterRoleBinding(name, clusterRole string, subjects ...rbacv1.Subject) *rbacv1.ClusterRoleBinding {
	return &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: clusterRole},
		Subjects:   subjects,
	}
}

// as returns a client that impersonates username with groups. A
// ServiceAccount username gets its ServiceAccount groups automatically.
func as(t *testing.T, username string, groups ...string) client.Client {
	t.Helper()
	cfg := rest.CopyConfig(adminCfg)
	cfg.Impersonate = rest.ImpersonationConfig{UserName: username, Groups: groups}
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// policyMap is an embedded spec.resource or spec.candidate object.
func policyMap(apiVersion, kind, name string, port string) map[string]any {
	return map[string]any{
		"apiVersion": apiVersion,
		"kind":       kind,
		"metadata":   map[string]any{"name": name},
		"spec": map[string]any{
			"endpointSelector": map[string]any{"matchLabels": map[string]any{"app": "web"}},
			"ingress":          []any{map[string]any{"toPorts": []any{map[string]any{"ports": []any{map[string]any{"port": port, "protocol": "TCP"}}}}}},
		},
	}
}

func cnp(name string) map[string]any {
	return policyMap("cilium.io/v2", "CiliumNetworkPolicy", name, "80")
}
func ccnp(name string) map[string]any {
	return policyMap("cilium.io/v2", "CiliumClusterwideNetworkPolicy", name, "80")
}

func raw(obj map[string]any) *runtime.RawExtension {
	if obj == nil {
		return nil
	}
	b, err := json.Marshal(obj)
	if err != nil {
		panic(err)
	}
	return &runtime.RawExtension{Raw: b}
}

func newMP(ns, name string, resource, candidate map[string]any, ann map[string]string) *v1alpha1.ManagedPolicy {
	return &v1alpha1.ManagedPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, Annotations: ann},
		Spec:       v1alpha1.ManagedPolicySpec{Resource: raw(resource), Candidate: raw(candidate)},
	}
}

func newCMP(name string, resource, candidate map[string]any, ann map[string]string) *v1alpha1.ClusterManagedPolicy {
	return &v1alpha1.ClusterManagedPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: name, Annotations: ann},
		Spec:       v1alpha1.ManagedPolicySpec{Resource: raw(resource), Candidate: raw(candidate)},
	}
}

func appliedBy(username string, more ...string) map[string]string {
	m := map[string]string{v1alpha1.AnnotationAppliedBy: username}
	for i := 0; i+1 < len(more); i += 2 {
		m[more[i]] = more[i+1]
	}
	return m
}

// cnpObject is a CiliumNetworkPolicy object as a child or a hand-made object.
func cnpObject(ns, name string, labels map[string]string) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v2",
		"kind":       "CiliumNetworkPolicy",
		"metadata":   map[string]any{"name": name, "namespace": ns},
		"spec":       map[string]any{"endpointSelector": map[string]any{}, "ingress": []any{map[string]any{}}},
	}}
	if labels != nil {
		u.SetLabels(labels)
	}
	return u
}

// childOf is the object the operator renders for owner: managed-by, the owner
// label and a controller ownerReference.
func childOf(owner v1alpha1.PolicyObject, name string) *unstructured.Unstructured {
	u := cnpObject(owner.GetNamespace(), name, map[string]string{
		v1alpha1.LabelManagedBy: v1alpha1.LabelManagedByValue,
		v1alpha1.LabelOwner:     v1alpha1.OwnerValueOf(owner),
	})
	if owner.ClusterScoped() {
		u.SetKind("CiliumClusterwideNetworkPolicy")
		u.SetNamespace("")
	}
	yes := true
	u.SetOwnerReferences([]metav1.OwnerReference{{
		APIVersion: v1alpha1.GroupVersion.String(), Kind: owner.PolicyKind(), Name: owner.GetName(),
		UID: owner.GetUID(), Controller: &yes, BlockOwnerDeletion: &yes,
	}})
	return u
}

func mustAllow(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("expected the request to be admitted, got: %v", err)
	}
}

// mustDeny checks that err is a denial by policy whose message contains want.
func mustDeny(t *testing.T, err error, policy, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected %s to deny with %q, got nil", policy, want)
	}
	msg := err.Error()
	if !strings.Contains(msg, "ValidatingAdmissionPolicy '"+policy+"' with binding '"+policy+"' denied request") {
		t.Fatalf("expected a denial by %s, got: %v", policy, err)
	}
	if !strings.Contains(msg, want) {
		t.Fatalf("denial %q does not contain %q", msg, want)
	}
}

// mustForbidRBAC checks that RBAC, not a VAP, refused the request.
func mustForbidRBAC(t *testing.T, err error) {
	t.Helper()
	if !apierrors.IsForbidden(err) || strings.Contains(err.Error(), "ValidatingAdmissionPolicy") {
		t.Fatalf("expected an RBAC Forbidden error, got: %v", err)
	}
}

func get(t *testing.T, obj client.Object) {
	t.Helper()
	if err := admin.Get(context.Background(), client.ObjectKeyFromObject(obj), obj); err != nil {
		t.Fatal(err)
	}
}
```

**Step 3: Write the authorizer suite.**

`internal/admission/authorizer_envtest_test.go`:

```go
//go:build envtest

package admission

import (
	"context"
	"slices"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/render"
)

func TestAuthorizerAppliedBy(t *testing.T) {
	ctx := context.Background()
	alice := as(t, userAlice)
	mustAllow(t, alice.Create(ctx, newMP(nsShop, "ab-ok", nil, cnp("ab-ok"), appliedBy(userAlice))))
	mustDeny(t, alice.Create(ctx, newMP(nsShop, "ab-other", nil, cnp("ab-other"), appliedBy(userBob))),
		PolicyAuthorizer, "applied-by must equal your username")
	mustDeny(t, alice.Create(ctx, newMP(nsShop, "ab-none", nil, cnp("ab-none"), nil)),
		PolicyAuthorizer, "applied-by must equal your username")

	// An edit of spec or annotations must carry the editor's name. The
	// consents value is the bound form nomo apply writes (M0.07).
	mp := &v1alpha1.ManagedPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: nsShop, Name: "ab-ok"}}
	get(t, mp)
	mp.Annotations[v1alpha1.AnnotationConsents] = boundConsents(t, &mp.Spec, findings.ConsentWidening)
	mustAllow(t, alice.Update(ctx, mp.DeepCopy()))
	get(t, mp)
	mp.Annotations[v1alpha1.AnnotationAppliedBy] = userBob
	mustDeny(t, alice.Update(ctx, mp), PolicyAuthorizer, "applied-by must equal your username")

	// No VAP reads the consents value (design §16.3 item 3). A spec change
	// that keeps the entry is admitted, and the entry stops matching: verify
	// honours, and status lists, only entries bound to the current spec;
	// plan and apply take consents only from --accept.
	get(t, mp)
	entries, err := findings.ParseConsentAnnotation(mp.Annotations[v1alpha1.AnnotationConsents])
	if err != nil {
		t.Fatal(err)
	}
	if got := findings.ConsentsFor(entries, specHash(t, &mp.Spec)); !slices.Equal(got, []findings.Consent{findings.ConsentWidening}) {
		t.Fatalf("before the change the live spec's consents are %v, want [widening]", got)
	}
	mp.Spec.Candidate = raw(policyMap("cilium.io/v2", "CiliumNetworkPolicy", "ab-ok", "8443"))
	mustAllow(t, alice.Update(ctx, withAppliedBy(mp, userAlice)))
	get(t, mp)
	if got := findings.ConsentsFor(entries, specHash(t, &mp.Spec)); len(got) != 0 {
		t.Fatalf("an entry bound to the old spec still matches: %v", got)
	}

	// A label-only change is not checked.
	get(t, mp)
	mp.Labels = map[string]string{"team": "web"}
	mustAllow(t, as(t, userBob).Update(ctx, mp))
}

func TestAuthorizerCreateNeedsChildCreate(t *testing.T) {
	ctx := context.Background()
	mustDeny(t, as(t, userBob).Create(ctx, newMP(nsShop, "bob-cand", nil, cnp("bob-cand"), appliedBy(userBob))),
		PolicyAuthorizer, "a new candidate child needs create")
	mustDeny(t, as(t, userBob).Create(ctx, newMP(nsShop, "bob-res", cnp("bob-res"), nil, appliedBy(userBob))),
		PolicyAuthorizer, "creating the spec.resource child needs create")
	mustAllow(t, as(t, userCarol).Create(ctx, newMP(nsShop, "carol-cand", nil, cnp("carol-cand"), appliedBy(userCarol))))
}

func TestAuthorizerPerChildVerbs(t *testing.T) {
	ctx := context.Background()
	carol := as(t, userCarol)

	// Promotion moves candidate to resource: create the primary, delete the candidate.
	mustAllow(t, carol.Create(ctx, newMP(nsShop, "promo", nil, cnp("promo"), appliedBy(userCarol))))
	mp := &v1alpha1.ManagedPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: nsShop, Name: "promo"}}
	get(t, mp)
	mp.Spec.Resource, mp.Spec.Candidate = mp.Spec.Candidate, nil
	mustDeny(t, carol.Update(ctx, mp.DeepCopy()), PolicyAuthorizer, "removing or replacing the candidate child needs delete")
	mustAllow(t, as(t, userAlice).Update(ctx, withAppliedBy(mp, userAlice)))

	// Changing the enforced resource needs update on the child.
	get(t, mp)
	mp.Spec.Resource = raw(policyMap("cilium.io/v2", "CiliumNetworkPolicy", "promo", "8080"))
	mustDeny(t, carol.Update(ctx, withAppliedBy(mp, userCarol)), PolicyAuthorizer, "changing spec.resource needs update")
	mustAllow(t, as(t, userAlice).Update(ctx, withAppliedBy(mp, userAlice)))

	// Adding a candidate next to the resource needs create; changing it needs create and delete.
	get(t, mp)
	mp.Spec.Candidate = raw(policyMap("cilium.io/v2", "CiliumNetworkPolicy", "promo", "9090"))
	mustAllow(t, carol.Update(ctx, withAppliedBy(mp, userCarol)))
	get(t, mp)
	mp.Spec.Candidate = raw(policyMap("cilium.io/v2", "CiliumNetworkPolicy", "promo", "9091"))
	mustDeny(t, carol.Update(ctx, withAppliedBy(mp, userCarol)), PolicyAuthorizer, "removing or replacing the candidate child needs delete")
}

func withAppliedBy(mp *v1alpha1.ManagedPolicy, username string) *v1alpha1.ManagedPolicy {
	c := mp.DeepCopy()
	if c.Annotations == nil {
		c.Annotations = map[string]string{}
	}
	c.Annotations[v1alpha1.AnnotationAppliedBy] = username
	return c
}

// specHash is render.DesiredSpecHash of spec, the hash each entry of the
// consents annotation names (design §16.3 items 3 and 4).
func specHash(t *testing.T, spec *v1alpha1.ManagedPolicySpec) string {
	t.Helper()
	h, err := render.DesiredSpecHash(spec)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// boundConsents is the consents annotation nomo apply writes (M0.07): every
// consent in cs bound to the hash of spec.
func boundConsents(t *testing.T, spec *v1alpha1.ManagedPolicySpec, cs ...findings.Consent) string {
	t.Helper()
	bs, err := findings.BindConsents(cs, specHash(t, spec))
	if err != nil {
		t.Fatal(err)
	}
	return findings.FormatConsentAnnotation(bs)
}

func TestAuthorizerDeleteAndOrphan(t *testing.T) {
	ctx := context.Background()
	carol := as(t, userCarol)
	mustAllow(t, as(t, userAlice).Create(ctx, newMP(nsShop, "del-me", cnp("del-me"), nil, appliedBy(userAlice))))
	mp := &v1alpha1.ManagedPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: nsShop, Name: "del-me"}}

	mustDeny(t, carol.Delete(ctx, mp), PolicyAuthorizer, "deleting a policy deletes its children")
	mustDeny(t, carol.Delete(ctx, mp, client.PropagationPolicy(metav1.DeletePropagationBackground)),
		PolicyAuthorizer, "deleting a policy deletes its children")
	// An orphaning delete leaves the children enforcing, so MP delete is enough.
	mustAllow(t, carol.Delete(ctx, mp, client.PropagationPolicy(metav1.DeletePropagationOrphan)))

	// envtest has no garbage collector: the MP now waits with the orphan finalizer.
	get(t, mp)
	if mp.DeletionTimestamp == nil || len(mp.Finalizers) != 1 || mp.Finalizers[0] != "orphan" {
		t.Fatalf("expected a terminating MP with the orphan finalizer, got %v %v", mp.DeletionTimestamp, mp.Finalizers)
	}
	// Dropping the finalizer before the GC orphans the children would let it delete them.
	patch := client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"finalizers":null}}`))
	mustDeny(t, carol.Patch(ctx, mp.DeepCopy(), patch), PolicyAuthorizer, "removing the orphan finalizer")
	mustAllow(t, as(t, saGC).Patch(ctx, mp.DeepCopy(), patch))

	// The deprecated orphanDependents option counts too; clients still send it.
	mustAllow(t, as(t, userAlice).Create(ctx, newMP(nsShop, "del-me-2", cnp("del-me-2"), nil, appliedBy(userAlice))))
	yes := true
	orphanOpt := &metav1.DeleteOptions{OrphanDependents: &yes} //nolint:staticcheck // the deprecated field is what this case tests
	mustAllow(t, carol.Delete(ctx, &v1alpha1.ManagedPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: nsShop, Name: "del-me-2"}},
		&client.DeleteOptions{Raw: orphanOpt}))

	// A user with child delete may delete normally.
	mustAllow(t, as(t, userAlice).Create(ctx, newMP(nsShop, "del-me-3", cnp("del-me-3"), cnp("del-me-3"), appliedBy(userAlice))))
	mustAllow(t, as(t, userAlice).Delete(ctx, &v1alpha1.ManagedPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: nsShop, Name: "del-me-3"}}))
}

func TestAuthorizerStatusOnlyByOperator(t *testing.T) {
	ctx := context.Background()
	mustAllow(t, as(t, userAlice).Create(ctx, newMP(nsShop, "status-1", cnp("status-1"), nil, appliedBy(userAlice))))
	mp := &v1alpha1.ManagedPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: nsShop, Name: "status-1"}}
	get(t, mp)
	mp.Status.ObservedGeneration = 1
	// The admin passes RBAC (system:masters), so only the VAP can refuse it.
	mustDeny(t, admin.Status().Update(ctx, mp.DeepCopy()), PolicyAuthorizer, "only the nomothetes operator ServiceAccount may write status")
	mustAllow(t, as(t, v1alpha1.OperatorUsername).Status().Update(ctx, mp))
}

func TestAuthorizerProtectedOverride(t *testing.T) {
	ctx := context.Background()
	pam := as(t, userPam)
	allow := func(user string) map[string]string {
		return appliedBy(user, v1alpha1.AnnotationAllowProtected, "true")
	}
	mustAllow(t, pam.Create(ctx, newMP("kube-system", "dns-guard", cnp("dns-guard"), nil, allow(userPam))))
	// pam's override is limited to resourceName kube-system.
	mustDeny(t, pam.Create(ctx, newMP(v1alpha1.DefaultNamespace, "op-guard", cnp("op-guard"), nil, allow(userPam))),
		PolicyAuthorizer, "allow-protected needs the use verb")
	// A CMP needs the override without a resourceName.
	mustDeny(t, pam.Create(ctx, newCMP("world-guard", ccnp("world-guard"), nil, allow(userPam))),
		PolicyAuthorizer, "allow-protected needs the use verb")
	mustDeny(t, as(t, userAlice).Create(ctx, newMP(nsShop, "alice-prot", cnp("alice-prot"), nil, allow(userAlice))),
		PolicyAuthorizer, "allow-protected needs the use verb")
	// Without the annotation the authorizer does not care; the operator reports ProtectedNamespace.
	mustAllow(t, pam.Create(ctx, newMP(v1alpha1.DefaultNamespace, "op-plain", cnp("op-plain"), nil, appliedBy(userPam))))
}

func TestAuthorizerAdoption(t *testing.T) {
	ctx := context.Background()
	ref := `{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","namespace":"shop","name":"legacy-web","uid":"u-1"}`
	ann := func(user string) map[string]string { return appliedBy(user, v1alpha1.AnnotationAdopt, ref) }
	mustAllow(t, as(t, userAlice).Create(ctx, newMP(nsShop, "legacy-web", cnp("legacy-web"), nil, ann(userAlice))))
	mustDeny(t, as(t, userCarol).Create(ctx, newMP(nsShop, "legacy-api", nil, cnp("legacy-api"), ann(userCarol))),
		PolicyAuthorizer, "policy.nomothetes.io/adopt takes over an existing object")
}

func TestAuthorizerGitOpsAppliers(t *testing.T) {
	ctx := context.Background()
	tenant := as(t, saTenant)
	// Files from Git carry no applied-by; the trail is Git.
	mustAllow(t, tenant.Create(ctx, newMP(nsShop, "git-web", cnp("git-web"), nil, nil)))
	// The tenant applier may write MPs in payments but not CNPs, so its MP is refused.
	mustDeny(t, tenant.Create(ctx, newMP(nsPayments, "git-pay", cnp("git-pay"), nil, nil)),
		PolicyAuthorizer, "creating the spec.resource child needs create")
	mustForbidRBAC(t, tenant.Create(ctx, newCMP("git-cluster", ccnp("git-cluster"), nil, nil)))
	// A cluster-admin applier passes every check: the authorizer is inert for it.
	adm := as(t, saAdmin)
	mustAllow(t, adm.Create(ctx, newMP(nsPayments, "git-pay", cnp("git-pay"), nil, nil)))
	mustAllow(t, adm.Create(ctx, newCMP("git-cluster", ccnp("git-cluster"), nil, nil)))
}

// TestAuthorizerLargestChange runs the most authorizer checks one request can
// need (6 of the 10000000 budget's ~28) and must be admitted.
func TestAuthorizerLargestChange(t *testing.T) {
	ctx := context.Background()
	pam := as(t, userPam)
	ann := appliedBy(userPam, v1alpha1.AnnotationAllowProtected, "true",
		v1alpha1.AnnotationAdopt, `{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","namespace":"kube-system","name":"big","uid":"u-1"}`)
	mustAllow(t, pam.Create(ctx, newMP("kube-system", "big", cnp("big"), policyMap("cilium.io/v2", "CiliumNetworkPolicy", "big", "81"), ann)))
	mp := &v1alpha1.ManagedPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "big"}}
	get(t, mp)
	mp.Spec.Resource = raw(policyMap("cilium.io/v2", "CiliumNetworkPolicy", "big", "82"))
	mp.Spec.Candidate = raw(policyMap("cilium.io/v2", "CiliumNetworkPolicy", "big", "83"))
	mp.Annotations[v1alpha1.AnnotationAdopt] = `{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","namespace":"kube-system","name":"big","uid":"u-2"}`
	mustAllow(t, pam.Update(ctx, mp))
}
```

**Step 4: Tidy and run it on every version.**

```bash
go mod tidy
go vet -tags envtest ./internal/admission/
for v in 1.33.0 1.36.2 1.37.0; do
  KUBEBUILDER_ASSETS="$(bin/setup-envtest-v0.25.3 use $v --bin-dir "$PWD/bin/k8s" -i -p path)" \
    go test -tags envtest -count=1 -run 'Authorizer' -v ./internal/admission/ | grep -E '^(--- |ok|FAIL)'
done
```

Expected, three times: nine `--- PASS: TestAuthorizer...` lines (`AppliedBy`, `CreateNeedsChildCreate`, `PerChildVerbs`, `DeleteAndOrphan`, `StatusOnlyByOperator`, `ProtectedOverride`, `Adoption`, `GitOpsAppliers`, `LargestChange`), one `--- PASS: TestAtMostOneAuthorizerCheckPerExpression` (a T2 unit test the pattern also matches) and `ok  	github.com/nomothetes/nomothetes/internal/admission`, in about 6 seconds each. `go mod tidy` normally changes nothing here: `internal/findings` and `internal/render` are packages of this module.

**Step 5: Prove the suite bites.** Temporarily weaken one rule and watch the matching case fail. In `internal/admission/policies.go`, change the line

```go
	check("variables.isStatus || !variables.cCreated || variables.mayCreateC",
```

to

```go
	check("true || variables.isStatus || !variables.cCreated || variables.mayCreateC",
```

```bash
KUBEBUILDER_ASSETS="$(bin/setup-envtest-v0.25.3 use 1.37.0 --bin-dir "$PWD/bin/k8s" -i -p path)" \
  go test -tags envtest -count=1 -run 'TestAuthorizerCreateNeedsChildCreate' ./internal/admission/
git checkout -- internal/admission/policies.go
```

Expected: `expected nomothetes-authorizer to deny with "a new candidate child needs create", got nil` and `FAIL`. After `git checkout`, `git status --short internal/admission/policies.go` prints nothing.

**Step 6: Commit.**

```bash
gofmt -l internal/admission/harness_envtest_test.go internal/admission/authorizer_envtest_test.go
git add test/crds internal/admission/harness_envtest_test.go internal/admission/authorizer_envtest_test.go go.mod go.sum
git commit -F - <<'EOF'
test(admission): prove the authorizer VAP in envtest

Per-child verbs, status writes, applied-by, the orphan finalizer, the
protected override, adoption, tenant and admin GitOps appliers, and the
largest change, on Kubernetes 1.33.0, 1.36.2 and 1.37.0. The consents
annotation is set in its bound form; the authorizer does not read it,
and an entry kept across a spec change no longer matches.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

If `git commit` reports that `go.mod` and `go.sum` have no changes, that is fine: `git add` of unchanged files stages nothing.

### M0.04-T7: The children-guard suite

Design §11: operator allowed and denied, GC delete allowed, human edit denied, reserved names and tags. This suite also proves the deviations of T2: the protected label on create and on adoption, GC orphaning on reserved names, released orphans, DeleteCollection during namespace teardown, break glass, dry runs, and that Cilium can still write status on a managed child.

**Files:**
- Test: `internal/admission/childrenguard_envtest_test.go`

**Step 1: Write the suite.**

`internal/admission/childrenguard_envtest_test.go`:

```go
//go:build envtest

package admission

import (
	"context"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

// ownerMP creates an MP as pam and returns it with its uid.
func ownerMP(t *testing.T, ns, name string) *v1alpha1.ManagedPolicy {
	t.Helper()
	mp := newMP(ns, name, nil, cnp(name), appliedBy(userPam))
	mustAllow(t, as(t, userPam).Create(context.Background(), mp))
	return mp
}

func TestChildrenGuardOperator(t *testing.T) {
	ctx := context.Background()
	op := as(t, v1alpha1.OperatorUsername)
	owner := ownerMP(t, nsShop, "owner-a")

	mustAllow(t, op.Create(ctx, childOf(owner, "owner-a-nmt-c111111")))

	noRef := childOf(owner, "owner-a-noref")
	noRef.SetOwnerReferences(nil)
	mustDeny(t, op.Create(ctx, noRef), PolicyChildrenGuard, "operator writes need app.kubernetes.io/managed-by=nomothetes")

	wrongOwner := childOf(owner, "owner-a-wrong")
	wrongOwner.SetLabels(map[string]string{v1alpha1.LabelManagedBy: "nomothetes", v1alpha1.LabelOwner: "shop.someone-else"})
	mustDeny(t, op.Create(ctx, wrongOwner), PolicyChildrenGuard, "operator writes need")

	noManaged := childOf(owner, "owner-a-nolabel")
	noManaged.SetLabels(map[string]string{v1alpha1.LabelOwner: "shop.owner-a"})
	mustDeny(t, op.Create(ctx, noManaged), PolicyChildrenGuard, "operator writes need")

	// testCfg leaves the cluster-scoped family off.
	cmp := newCMP("owner-c", nil, ccnp("owner-c"), nil)
	mustAllow(t, as(t, saAdmin).Create(ctx, cmp)) // a GitOps applier: no applied-by needed
	mustDeny(t, op.Create(ctx, childOf(cmp, "owner-c")), PolicyChildrenGuard, "only kinds of enabled families")

	// Updates of its own children, by the same controller uid.
	live := childOf(owner, "owner-a-nmt-c111111")
	get(t, live)
	live.Object["spec"] = map[string]any{"endpointSelector": map[string]any{}, "egress": []any{map[string]any{}}}
	mustAllow(t, op.Update(ctx, live))

	// Not someone else's object, and not a re-parenting.
	stranger := cnpObject(nsShop, "stranger", nil)
	mustAllow(t, as(t, userAlice).Create(ctx, stranger))
	taken := childOf(owner, "stranger")
	taken.SetResourceVersion(stranger.GetResourceVersion())
	mustDeny(t, op.Update(ctx, taken), PolicyChildrenGuard, "may update only its own children")
	mustDeny(t, op.Delete(ctx, cnpObject(nsShop, "stranger", nil)), PolicyChildrenGuard, "may delete only objects labelled")

	mustAllow(t, op.Delete(ctx, childOf(owner, "owner-a-nmt-c111111")))
}

func TestChildrenGuardOperatorProtectedNamespace(t *testing.T) {
	ctx := context.Background()
	op := as(t, v1alpha1.OperatorUsername)
	owner := ownerMP(t, "kube-system", "ks-owner")
	mustDeny(t, op.Create(ctx, childOf(owner, "ks-owner")), PolicyChildrenGuard, "in a protected namespace")
	c := childOf(owner, "ks-owner")
	labels := c.GetLabels()
	labels[v1alpha1.LabelProtected] = "true"
	c.SetLabels(labels)
	mustAllow(t, op.Create(ctx, c))

	// Adoption is an update, and needs the label too.
	legacy := ownerMP(t, "kube-system", "ks-legacy")
	mustAllow(t, as(t, userPam).Create(ctx, cnpObject("kube-system", "ks-legacy", map[string]string{v1alpha1.LabelAdoptable: "kube-system.ks-legacy"})))
	live := cnpObject("kube-system", "ks-legacy", nil)
	get(t, live)
	adopted := childOf(legacy, "ks-legacy")
	adopted.SetResourceVersion(live.GetResourceVersion())
	mustDeny(t, op.Update(ctx, adopted.DeepCopy()), PolicyChildrenGuard, "in a protected namespace")
	labels = adopted.GetLabels()
	labels[v1alpha1.LabelProtected] = "true"
	adopted.SetLabels(labels)
	mustAllow(t, op.Update(ctx, adopted))
}

func TestChildrenGuardAdoption(t *testing.T) {
	ctx := context.Background()
	op := as(t, v1alpha1.OperatorUsername)
	owner := ownerMP(t, nsShop, "legacy-db")

	mustAllow(t, as(t, userAlice).Create(ctx, cnpObject(nsShop, "legacy-db", map[string]string{v1alpha1.LabelAdoptable: "shop.legacy-db"})))
	adopted := childOf(owner, "legacy-db")
	live := cnpObject(nsShop, "legacy-db", nil)
	get(t, live)
	adopted.SetResourceVersion(live.GetResourceVersion())
	mustAllow(t, op.Update(ctx, adopted))

	mustAllow(t, as(t, userAlice).Create(ctx, cnpObject(nsShop, "legacy-cache", map[string]string{v1alpha1.LabelAdoptable: "shop.other"})))
	wrong := childOf(owner, "legacy-cache")
	live = cnpObject(nsShop, "legacy-cache", nil)
	get(t, live)
	wrong.SetResourceVersion(live.GetResourceVersion())
	mustDeny(t, op.Update(ctx, wrong), PolicyChildrenGuard, "may update only its own children")
}

func TestChildrenGuardHumans(t *testing.T) {
	ctx := context.Background()
	alice := as(t, userAlice)
	owner := ownerMP(t, nsShop, "owner-h")
	mustAllow(t, as(t, v1alpha1.OperatorUsername).Create(ctx, childOf(owner, "owner-h")))

	// Edits and deletes of a managed child, by a tenant and by cluster-admin.
	for _, c := range []client.Client{alice, admin} {
		live := childOf(owner, "owner-h")
		get(t, live)
		live.Object["spec"] = map[string]any{"endpointSelector": map[string]any{}, "ingress": []any{}}
		mustDeny(t, c.Update(ctx, live), PolicyChildrenGuard, "change its ManagedPolicy or ClusterManagedPolicy instead")
		mustDeny(t, c.Delete(ctx, childOf(owner, "owner-h")), PolicyChildrenGuard, "delete its ManagedPolicy or ClusterManagedPolicy instead")
	}
	// Removing managed-by is an edit of a managed child.
	live := childOf(owner, "owner-h")
	get(t, live)
	live.SetLabels(nil)
	mustDeny(t, alice.Update(ctx, live), PolicyChildrenGuard, "change its ManagedPolicy")

	// Adding managed-by=nomothetes, on create or on update.
	mustDeny(t, alice.Create(ctx, cnpObject(nsShop, "fake-child", map[string]string{v1alpha1.LabelManagedBy: "nomothetes"})),
		PolicyChildrenGuard, "only the nomothetes operator may set app.kubernetes.io/managed-by=nomothetes")
	mustAllow(t, alice.Create(ctx, cnpObject(nsShop, "helm-made", map[string]string{v1alpha1.LabelManagedBy: "Helm"})))
	own := cnpObject(nsShop, "helm-made", nil)
	get(t, own)
	own.SetLabels(map[string]string{v1alpha1.LabelManagedBy: "nomothetes"})
	mustDeny(t, alice.Update(ctx, own), PolicyChildrenGuard, "only the nomothetes operator may set")

	// A reference to a ManagedPolicy is the operator's.
	ref := cnpObject(nsShop, "fake-owned", nil)
	ref.SetOwnerReferences(childOf(owner, "x").GetOwnerReferences())
	mustDeny(t, alice.Create(ctx, ref), PolicyChildrenGuard, "only the nomothetes operator may add an ownerReference")
}

func TestChildrenGuardReservedNamesAndTags(t *testing.T) {
	ctx := context.Background()
	const msg = "reserved for the nomothetes operator"
	mustDeny(t, admin.Create(ctx, cnpObject(nsShop, "nmt-visibility", nil)), PolicyChildrenGuard, msg)
	mustDeny(t, admin.Create(ctx, cnpObject(nsShop, "web-nmt-c123abc", nil)), PolicyChildrenGuard, msg)

	gen := cnpObject(nsShop, "", nil)
	gen.SetGenerateName("nmt-")
	mustDeny(t, admin.Create(ctx, gen), PolicyChildrenGuard, msg)

	logged := cnpObject(nsShop, "logged", nil)
	logged.Object["spec"].(map[string]any)["log"] = map[string]any{"value": "nmt:c:12345678"}
	mustDeny(t, admin.Create(ctx, logged), PolicyChildrenGuard, msg)

	multi := cnpObject(nsShop, "multi", nil)
	delete(multi.Object, "spec")
	multi.Object["specs"] = []any{
		map[string]any{"endpointSelector": map[string]any{}, "ingress": []any{map[string]any{}}},
		map[string]any{"endpointSelector": map[string]any{}, "egress": []any{map[string]any{}}, "log": map[string]any{"value": "nmt:x"}},
	}
	mustDeny(t, admin.Create(ctx, multi), PolicyChildrenGuard, msg)

	tp := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v1alpha1", "kind": "TracingPolicy",
		"metadata": map[string]any{"name": "file-monitor"},
		"spec": map[string]any{"kprobes": []any{
			map[string]any{"call": "fd_install", "tags": []any{"observability", "nmt:0f3c"}},
		}},
	}}
	mustDeny(t, admin.Create(ctx, tp), PolicyChildrenGuard, msg)
	tp.Object["spec"].(map[string]any)["kprobes"].([]any)[0].(map[string]any)["tags"] = []any{"observability"}
	mustAllow(t, admin.Create(ctx, tp))

	mustAllow(t, admin.Create(ctx, cnpObject(nsShop, "nmtx-is-fine", nil)))
}

func TestChildrenGuardSystemDeleters(t *testing.T) {
	ctx := context.Background()
	op := as(t, v1alpha1.OperatorUsername)
	gc := as(t, saGC)
	owner := ownerMP(t, nsShop, "owner-g")
	for _, n := range []string{"owner-g", "owner-g-nmt-cabcdef", "owner-g-del"} {
		mustAllow(t, op.Create(ctx, childOf(owner, n)))
	}

	// GC orphaning is a PATCH that removes the ownerReference, even on reserved names.
	orphan := client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"ownerReferences":null}}`))
	mustAllow(t, gc.Patch(ctx, childOf(owner, "owner-g-nmt-cabcdef"), orphan))
	mustAllow(t, gc.Patch(ctx, childOf(owner, "owner-g"), orphan))
	// The orphaned child is released: its users may change or delete it.
	mustAllow(t, as(t, userAlice).Delete(ctx, childOf(owner, "owner-g")))

	// GC may delete, but not edit the spec.
	mustAllow(t, op.Create(ctx, childOf(owner, "owner-g-spec")))
	specPatch := client.RawPatch(types.MergePatchType, []byte(`{"spec":{"ingress":[]}}`))
	mustDeny(t, gc.Patch(ctx, childOf(owner, "owner-g-spec"), specPatch), PolicyChildrenGuard, "change its ManagedPolicy")
	mustAllow(t, gc.Delete(ctx, childOf(owner, "owner-g-del")))

	// Namespace teardown: DeleteCollection items reach admission with request.name "".
	tdOwner := ownerMP(t, nsTeardown, "td-owner")
	mustAllow(t, op.Create(ctx, childOf(tdOwner, "td-owner")))
	mustDeny(t, admin.DeleteAllOf(ctx, cnpObject(nsTeardown, "", nil), client.InNamespace(nsTeardown)),
		PolicyChildrenGuard, "delete its ManagedPolicy")
	mustAllow(t, as(t, saNSCtl).DeleteAllOf(ctx, cnpObject(nsTeardown, "", nil), client.InNamespace(nsTeardown)))
}

func TestChildrenGuardBreakGlassDryRunAndStatus(t *testing.T) {
	ctx := context.Background()
	op := as(t, v1alpha1.OperatorUsername)
	owner := ownerMP(t, nsShop, "owner-b")
	mustAllow(t, op.Create(ctx, childOf(owner, "owner-b")))

	live := childOf(owner, "owner-b")
	get(t, live)
	live.Object["spec"] = map[string]any{"endpointSelector": map[string]any{}, "ingress": []any{}}
	mustAllow(t, as(t, userBree, groupBreak).Update(ctx, live))

	// A dry run persists nothing; `nomo plan` dry-runs rendered children.
	fake := childOf(owner, "owner-b-nmt-c000000")
	mustAllow(t, as(t, userAlice).Create(ctx, fake.DeepCopy(), client.DryRunAll))
	mustDeny(t, as(t, userAlice).Create(ctx, fake), PolicyChildrenGuard, "managed-by=nomothetes")

	// Status writes (Cilium's Valid condition) are a subresource, which the guard does not match.
	get(t, live)
	live.Object["status"] = map[string]any{"conditions": []any{map[string]any{"type": "Valid", "status": "True"}}}
	mustAllow(t, as(t, saCiliumOp).Status().Update(ctx, live))
}
```

**Step 2: Run it on every version.**

```bash
for v in 1.33.0 1.36.2 1.37.0; do
  KUBEBUILDER_ASSETS="$(bin/setup-envtest-v0.25.3 use $v --bin-dir "$PWD/bin/k8s" -i -p path)" \
    go test -tags envtest -count=1 -run 'ChildrenGuard' -v ./internal/admission/ | grep -E '^(--- |ok|FAIL)'
done
```

Expected, three times: seven `--- PASS: TestChildrenGuard...` lines (`Operator`, `OperatorProtectedNamespace`, `Adoption`, `Humans`, `ReservedNamesAndTags`, `SystemDeleters`, `BreakGlassDryRunAndStatus`) and `ok`.

**Step 3: Prove the suite bites.** In `internal/admission/policies.go`, change

```go
			Expression: "!request.?dryRun.orValue(false)",
```

to

```go
			Expression: "true",
```

```bash
KUBEBUILDER_ASSETS="$(bin/setup-envtest-v0.25.3 use 1.37.0 --bin-dir "$PWD/bin/k8s" -i -p path)" \
  go test -tags envtest -count=1 -run 'TestChildrenGuardBreakGlassDryRunAndStatus' ./internal/admission/
git checkout -- internal/admission/policies.go
```

Expected: `expected the request to be admitted, got: ... denied request: only the nomothetes operator may set app.kubernetes.io/managed-by=nomothetes` and `FAIL`. Then the file is restored.

**Step 4: Commit.**

```bash
gofmt -l internal/admission/childrenguard_envtest_test.go
git add internal/admission/childrenguard_envtest_test.go
git commit -F - <<'EOF'
test(admission): prove the children-guard VAP in envtest

The operator's create, update and delete rules, adoption, protected
namespaces, human edits, reserved names, log values and tags, GC orphaning
and deletes, namespace teardown, break glass, dry runs and status writes.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.04-T8: The crd-guard, and the guard against live objects

Two things remain: the crd-guard (including a DeleteCollection, whose items carry no name), and proof that `Compare` finds no mismatch between `ExpectedObjects` and what the API server stores after defaulting. The crd-guard case deletes and reinstalls the ClusterManagedPolicy CRD, so its test is named `TestZZ...` and sits in a file that sorts last: Go runs tests in file and source order, and every earlier test needs the CRD.

**Files:**
- Test: `internal/admission/zz_crdguard_envtest_test.go`
- Check: `go.mod` (`k8s.io/apiextensions-apiserver` is already a direct dependency from M0.03)

**Step 1: Write the suite.**

`internal/admission/zz_crdguard_envtest_test.go`:

```go
//go:build envtest

package admission

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/nomothetes/nomothetes/internal/nomoinfo"
)

func TestGuardMatchesLiveObjects(t *testing.T) {
	ctx := context.Background()
	want, err := ExpectedObjects(testCfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range want {
		p := &admissionregistrationv1.ValidatingAdmissionPolicy{}
		b := &admissionregistrationv1.ValidatingAdmissionPolicyBinding{}
		if err := admin.Get(ctx, client.ObjectKey{Name: w.Policy.Name}, p); err != nil {
			t.Fatal(err)
		}
		if err := admin.Get(ctx, client.ObjectKey{Name: w.Binding.Name}, b); err != nil {
			t.Fatal(err)
		}
		// The API server's defaulting must not create a mismatch.
		if ms := Compare(w, p, b); len(ms) != 0 {
			t.Fatalf("%s: live objects differ from expected: %v", w.Policy.Name, ms)
		}
	}
	r, err := NewGuard(admin, testCfg).Check(ctx)
	if err != nil || r.State != nomoinfo.GuardGuarded {
		t.Fatalf("guard = %+v, %v", r, err)
	}
	// A configuration the cluster does not run is a mismatch.
	other := *testCfg
	other.AdmissionPolicy.BreakGlassGroups = []string{"someone-else"}
	r, err = NewGuard(admin, &other).Check(ctx)
	if err != nil || r.State != nomoinfo.GuardMissing || len(r.Mismatches) != 1 || r.Mismatches[0].String() != "nomothetes-children-guard: policy.celHash: differs" {
		t.Fatalf("guard with other config = %+v, %v", r, err)
	}
}

// TestZZCRDGuard runs last: it deletes the ClusterManagedPolicy CRD and reinstalls it.
func TestZZCRDGuard(t *testing.T) {
	ctx := context.Background()
	crd := func(name string) *apiextensionsv1.CustomResourceDefinition {
		c := &apiextensionsv1.CustomResourceDefinition{}
		c.Name = name
		return c
	}
	const mpCRD, cmpCRD = "managedpolicies.policy.nomothetes.io", "clustermanagedpolicies.policy.nomothetes.io"
	if err := apiextensionsv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	c, err := client.New(adminCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	const msg = "annotate it policy.nomothetes.io/allow-delete=true first"
	mustDeny(t, c.Delete(ctx, crd(cmpCRD)), PolicyCRDGuard, msg)

	// DeleteCollection items carry request.name "", so the guard reads oldObject.
	live := crd(mpCRD)
	get(t, live)
	live.Labels = map[string]string{"nomothetes.io/test": "crd-guard"}
	mustAllow(t, c.Update(ctx, live))
	mustDeny(t, c.DeleteAllOf(ctx, &apiextensionsv1.CustomResourceDefinition{}, client.MatchingLabels{"nomothetes.io/test": "crd-guard"}),
		PolicyCRDGuard, msg)

	// Other CRDs are not guarded.
	tp := crd("tracingpolicies.cilium.io")
	mustAllow(t, c.Delete(ctx, tp, client.DryRunAll))

	// With the annotation the delete is admitted. Reinstall the CRD afterwards.
	live = crd(cmpCRD)
	get(t, live)
	live.Annotations["policy.nomothetes.io/allow-delete"] = "true"
	mustAllow(t, c.Update(ctx, live))
	mustAllow(t, c.Delete(ctx, crd(cmpCRD)))
	deadline := time.Now().Add(30 * time.Second)
	for {
		if err := c.Get(ctx, client.ObjectKey{Name: cmpCRD}, crd(cmpCRD)); err != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("CRD not deleted")
		}
		time.Sleep(200 * time.Millisecond)
	}
	if _, err := envtest.InstallCRDs(adminCfg, envtest.CRDInstallOptions{
		Paths: []string{filepath.Join("..", "..", "config", "crd", "bases", "policy.nomothetes.io_clustermanagedpolicies.yaml")},
	}); err != nil {
		t.Fatal(err)
	}
}
```

**Step 2: Tidy and run the whole package on every version.**

```bash
go mod tidy
git diff go.mod
for v in 1.33.0 1.36.2 1.37.0; do
  KUBEBUILDER_ASSETS="$(bin/setup-envtest-v0.25.3 use $v --bin-dir "$PWD/bin/k8s" -i -p path)" \
    go test -tags envtest -count=1 ./internal/admission/
done
```

Expected: `git diff go.mod` prints nothing, because M0.03 already requires `k8s.io/apiextensions-apiserver v0.37.3` directly; no new module is downloaded. Each run prints `ok  	github.com/nomothetes/nomothetes/internal/admission` in about 7 seconds.

**Step 3: Commit.**

```bash
gofmt -l internal/admission/zz_crdguard_envtest_test.go
git add internal/admission/zz_crdguard_envtest_test.go go.mod go.sum
git commit -F - <<'EOF'
test(admission): prove the crd-guard and the live guard in envtest

The crd-guard denies a delete and a DeleteCollection of either CRD
without allow-delete. Compare finds no mismatch after API server
defaulting, and a different configuration is a celHash mismatch.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.04-T9: queryApiExposure in nomothetes-info (CONTRACT CHANGE)

CONTRACT CHANGE: design §5 requires the operator to report `queryApiExposure` in nomothetes-info, and `nomoinfo.Info` (owned by M0.01) has no field for it. This task adds one field, additively, and nothing else. Old info JSON without the field still decodes. Readers keep using `FromConfigMap`. DESIGN DEVIATION: the value is decided by comparing the live CNP with the chart's copy (T10, T14), not by inspecting rules.

**Version skew (cross-plan resolution 1).** Design §10 supports `nomo` N and N−1 against operator N, and `check`, `plan` and `doctor` all read nomothetes-info. A new field is safe for an older `nomo` only because M0.01-T19's `FromConfigMap` ignores unknown fields and still requires schema `nomothetes.io/info/v1` (design §16.3 item 6, decided 2026-12-03). Step 1 checks that before the field goes in. Step 2 adds a test that `queryApiExposure` decodes next to fields this version does not know, the shape M1's recorder fields will have.

The task also adds `visibility.go`, the per-minor table M0.10 fills in, so the publisher can report `Capabilities.VisibilityTested` from day one (always false until M0.10).

**Files:**
- Modify: `internal/nomoinfo/nomoinfo.go` (one field)
- Create: `internal/nomoinfo/exposure.go`, `internal/nomoinfo/visibility.go`
- Test: `internal/nomoinfo/exposure_test.go`

**Step 1: Check that `FromConfigMap` ignores unknown fields.**

```bash
grep -c 'DisallowUnknownFields()' internal/nomoinfo/nomoinfo.go
go test ./internal/nomoinfo/ -run 'TestFromConfigMap' -v
```

Expected: `grep` prints `0`. `go test` prints `--- PASS: TestFromConfigMapRejects` and `--- PASS: TestFromConfigMapIgnoresUnknownFields`, then `ok  	github.com/nomothetes/nomothetes/internal/nomoinfo`.

If `grep` prints `1`, or `TestFromConfigMapIgnoresUnknownFields` does not run, M0.01-T19 still decodes strictly, against design §16.3 item 6. Stop and finish M0.01-T19 as that plan writes it (the foundation owns `nomoinfo.go`). Do not add the field: with strict decoding it makes every N−1 `nomo` fail to read nomothetes-info.

**Step 2: Write the failing test.** `sample()` is the helper in M0.01's `nomoinfo_test.go`.

`internal/nomoinfo/exposure_test.go`:

```go
package nomoinfo

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
)

func TestExposureRoundTrip(t *testing.T) {
	i := sample()
	i.QueryAPIExposure = ExposureRestricted
	cm, err := i.ToConfigMap("nomothetes-system")
	if err != nil {
		t.Fatal(err)
	}
	got, err := FromConfigMap(cm)
	if err != nil || got.QueryAPIExposure != ExposureRestricted {
		t.Fatalf("round trip = %+v, %v", got, err)
	}
}

// Info written before this field existed still decodes.
func TestExposureMissingIsEmpty(t *testing.T) {
	cm := &corev1.ConfigMap{Data: map[string]string{DataKey: `{"schema":"nomothetes.io/info/v1"}`}}
	got, err := FromConfigMap(cm)
	if err != nil || got.QueryAPIExposure != "" {
		t.Fatalf("FromConfigMap = %+v, %v", got, err)
	}
}

// Info from a newer operator: queryApiExposure next to fields this version
// does not know. FromConfigMap ignores those (M0.01-T19, design §10 skew), so
// the exposure still decodes.
func TestExposureNextToUnknownFields(t *testing.T) {
	raw := `{"schema":"nomothetes.io/info/v1","queryApiExposure":"Restricted","recorder":{"flows":12}}`
	got, err := FromConfigMap(&corev1.ConfigMap{Data: map[string]string{DataKey: raw}})
	if err != nil || got.QueryAPIExposure != ExposureRestricted {
		t.Fatalf("FromConfigMap = %+v, %v", got, err)
	}
}
```

**Step 3: Run it and watch it fail.**

```bash
go test ./internal/nomoinfo/
```

Expected: a build failure, `i.QueryAPIExposure undefined (type *Info has no field or method QueryAPIExposure)` and `undefined: ExposureRestricted`.

**Step 4: Add the field.** In `internal/nomoinfo/nomoinfo.go`, the `Info` struct ends with:

```go
	Cilium              Cilium       `json:"cilium"`
	Capabilities        Capabilities `json:"capabilities"`
}
```

Replace those three lines with:

```go
	Cilium              Cilium       `json:"cilium"`
	Capabilities        Capabilities `json:"capabilities"`
	// QueryAPIExposure says whether the operator's own CNP restricts the
	// query API port (design §5). Added by M0.04.
	QueryAPIExposure Exposure `json:"queryApiExposure"`
}
```

**Step 5: Create the new files.**

`internal/nomoinfo/exposure.go`:

```go
package nomoinfo

// Exposure is the query API's network exposure (design §5). The query API
// (M1) serves data only while it is ExposureRestricted.
type Exposure string

const (
	// ExposureRestricted: CNP nomothetes-operator exists in the operator
	// namespace, its spec equals the chart's copy, and Cilium reports Valid=True.
	ExposureRestricted Exposure = "Restricted"
	// ExposureUnrestricted: networkPolicy.enabled is false, or the CNP is
	// missing, invalid or differs from the chart's copy.
	ExposureUnrestricted Exposure = "Unrestricted"
	// ExposureUnknown: the operator could not read what it needs.
	ExposureUnknown Exposure = "Unknown"
)

const (
	// OperatorNetworkPolicyName is the operator's own CiliumNetworkPolicy.
	OperatorNetworkPolicyName = "nomothetes-operator"
	// OperatorNetworkPolicyKey is the nomothetes-config key that holds the
	// chart-rendered spec of that CNP. The key is absent when
	// networkPolicy.enabled is false.
	OperatorNetworkPolicyKey = "operator-networkpolicy.yaml"
)
```

`internal/nomoinfo/visibility.go`:

```go
package nomoinfo

// VisibilityTested records, per Cilium minor, whether the visibility spike
// passed (Capabilities.VisibilityTested). Work package M0.10 owns this table;
// until it lands no minor is tested.
var VisibilityTested = map[int]bool{}
```

**Step 6: Run it and watch it pass.**

```bash
go test ./internal/nomoinfo/
go build ./...
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/nomoinfo`; `go build` prints nothing.

**Step 7: Commit, alone, as the contract rules require.** `gofmt -l` must print nothing.

```bash
gofmt -l internal/nomoinfo/nomoinfo.go internal/nomoinfo/exposure.go internal/nomoinfo/visibility.go internal/nomoinfo/exposure_test.go
git add internal/nomoinfo/nomoinfo.go internal/nomoinfo/exposure.go internal/nomoinfo/visibility.go internal/nomoinfo/exposure_test.go
git commit -F - <<'EOF'
refactor(contract): add queryApiExposure to nomothetes-info

CONTRACT CHANGE (additive): Info gains QueryAPIExposure, with the
Exposure values Restricted, Unrestricted and Unknown. Info written
without the field still decodes, and an N-1 nomo reading newer info
ignores the field (M0.01-T19 ignores unknown fields). Also add the
VisibilityTested table that M0.10 fills in.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.04-T10: The nomothetes-info publisher

The publisher is a manager Runnable that runs on the leader only and writes nomothetes-info at once and then every minute (design §5: "at most once a minute"). It gathers:
- the cluster UID (namespace `kube-system`), the operator version, the guard state, the protected namespaces and enabled families;
- Cilium: the version, the raw `cilium-config` keys, the validator state and whether the cilium-operator leader Lease is held. These come from a `CiliumFunc`. `cmd/operator` builds it from M0.03's `controller.CiliumFacts` (task T18), so nomothetes-info shows exactly the facts the reconciler acts on. `nomoinfo` cannot import `internal/controller`, which imports `nomoinfo`;
- whether network-policy-api kinds are served; `VisibilityTested` for the Cilium minor;
- `queryApiExposure`.

Two rules come from the chart's RBAC, which grants get by name only:
- **Reads go through an uncached reader** (`mgr.GetAPIReader()`). A cached `Get` would start a cluster-wide informer, which needs list and watch that the operator does not have. M0.03's `CiliumFacts` reads the Cilium-namespace objects the same way.
- **The publisher never creates the ConfigMap.** RBAC cannot limit create by name, so the chart creates it and the operator may only get and update it.

A fact it cannot read becomes `unknown`, empty or false and is logged; publication never fails as a whole.

**Files:**
- Create: `internal/nomoinfo/publisher.go`
- Test: `internal/nomoinfo/publisher_test.go`
- Modify: `go.mod` (`github.com/go-logr/logr` becomes a direct dependency)

**Step 1: Write the failing test.**

`internal/nomoinfo/publisher_test.go`:

```go
package nomoinfo

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/nomothetes/nomothetes/internal/opconfig"
)

var testNow = time.Date(2026, 12, 1, 10, 0, 30, 0, time.UTC)

const cnpSpecYAML = `endpointSelector:
  matchLabels:
    app.kubernetes.io/name: nomothetes
ingress:
- fromEntities: ["kube-apiserver"]
  toPorts:
  - ports:
    - port: "8080"
      protocol: TCP
`

// testCilium is what M0.03's Cilium facts report on a shadow-safe cluster
// whose validator is switched off in the cilium-operator args.
var testCilium = Cilium{
	Version:   "1.20.5",
	Namespace: "kube-system",
	Config: CiliumConfig{
		EnableNonDefaultDenyPolicies: "true",
		EnablePolicy:                 "default",
		ClusterName:                  "kind",
		ValidateNetworkPolicy:        "false",
	},
	OperatorLeaseHeld: true,
}

func mapper(withANP bool) meta.RESTMapper {
	anp := schema.GroupVersionKind{Group: "policy.networking.k8s.io", Version: "v1alpha1", Kind: "AdminNetworkPolicy"}
	m := meta.NewDefaultRESTMapper([]schema.GroupVersion{anp.GroupVersion()})
	m.Add(cnpGVK, meta.RESTScopeNamespace)
	m.Add(schema.GroupVersionKind{Version: "v1", Kind: "ConfigMap"}, meta.RESTScopeNamespace)
	m.Add(schema.GroupVersionKind{Version: "v1", Kind: "Namespace"}, meta.RESTScopeRoot)
	if withANP {
		m.Add(anp, meta.RESTScopeRoot)
	}
	return m
}

func operatorCNP(spec map[string]any, valid string) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{
		"metadata": map[string]any{"name": OperatorNetworkPolicyName, "namespace": "nomothetes-system"},
		"spec":     spec,
		"status":   map[string]any{"conditions": []any{map[string]any{"type": "Valid", "status": valid}}},
	}}
	u.SetGroupVersionKind(cnpGVK)
	return u
}

func clusterObjects() []client.Object {
	return []client.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "ks-uid"}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: Name, Namespace: "nomothetes-system"}},
	}
}

func newTestPublisher(t *testing.T, objs []client.Object, withANP bool, cnpFile string) (*Publisher, client.Client) {
	t.Helper()
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(s).WithRESTMapper(mapper(withANP)).WithObjects(objs...).Build()
	p := NewPublisher(PublisherOptions{
		Client: c, Reader: c, Mapper: mapper(withANP), Config: opconfig.Default(),
		Guard:                     func(context.Context) (Guard, error) { return Guard{State: GuardGuarded}, nil },
		Cilium:                    func(context.Context) (Cilium, error) { return testCilium, nil },
		OperatorVersion:           "v0.0.1",
		ExpectedNetworkPolicyPath: cnpFile,
		Now:                       func() time.Time { return testNow },
	})
	return p, c
}

func writeExpected(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), OperatorNetworkPolicyKey)
	if err := os.WriteFile(p, []byte(cnpSpecYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func expectedSpec() map[string]any {
	return map[string]any{
		"endpointSelector": map[string]any{"matchLabels": map[string]any{"app.kubernetes.io/name": "nomothetes"}},
		"ingress": []any{map[string]any{
			"fromEntities": []any{"kube-apiserver"},
			"toPorts":      []any{map[string]any{"ports": []any{map[string]any{"port": "8080", "protocol": "TCP"}}}},
		}},
	}
}

func TestPublishOnceWritesInfo(t *testing.T) {
	objs := append(clusterObjects(), operatorCNP(expectedSpec(), "True"))
	p, c := newTestPublisher(t, objs, true, writeExpected(t))
	if err := p.PublishOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	cm := &corev1.ConfigMap{}
	if err := c.Get(context.Background(), client.ObjectKey{Namespace: "nomothetes-system", Name: Name}, cm); err != nil {
		t.Fatal(err)
	}
	info, err := FromConfigMap(cm)
	if err != nil {
		t.Fatal(err)
	}
	switch {
	case info.ClusterUID != "ks-uid", info.OperatorVersion != "v0.0.1", !info.UpdatedAt.Equal(testNow.Truncate(time.Second)):
		t.Fatalf("identity fields: %+v", info)
	case info.Guard.State != GuardGuarded:
		t.Fatalf("guard: %+v", info.Guard)
	case !slices.Equal(info.ProtectedNamespaces, []string{"kube-system", "nomothetes-system"}) || !slices.Equal(info.Families, []string{"ciliumNamespaced"}):
		t.Fatalf("config fields: %+v", info)
	case info.Cilium != testCilium:
		t.Fatalf("cilium = %+v, want %+v", info.Cilium, testCilium)
	case !info.Capabilities.NetworkPolicyAPIPresent || info.Capabilities.VisibilityTested:
		t.Fatalf("capabilities: %+v", info.Capabilities)
	case info.QueryAPIExposure != ExposureRestricted:
		t.Fatalf("exposure = %s", info.QueryAPIExposure)
	}
}

func TestCollectWithNothingToRead(t *testing.T) {
	objs := []client.Object{&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: Name, Namespace: "nomothetes-system"}}}
	p, _ := newTestPublisher(t, objs, false, filepath.Join(t.TempDir(), "absent"))
	p.o.Cilium = nil
	info := p.Collect(context.Background())
	if info.ClusterUID != "" || info.Cilium.Version != "unknown" || info.Cilium.Namespace != "kube-system" || info.Cilium.OperatorLeaseHeld ||
		info.Cilium.Config.ShadowSafe() || info.Capabilities.NetworkPolicyAPIPresent || info.QueryAPIExposure != ExposureUnrestricted {
		t.Fatalf("Collect on an empty cluster = %+v", info)
	}
}

// A Cilium read error is logged; the conservative facts are still published.
func TestCiliumErrorStillPublishes(t *testing.T) {
	p, _ := newTestPublisher(t, clusterObjects(), false, "")
	p.o.Cilium = func(context.Context) (Cilium, error) {
		return Cilium{Version: "unknown", Namespace: "kube-system"}, errors.New("forbidden")
	}
	if err := p.PublishOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := p.Collect(context.Background()).Cilium; got.Version != "unknown" || got.OperatorLeaseHeld {
		t.Fatalf("cilium = %+v", got)
	}
}

func TestVisibilityTestedFollowsTheCiliumMinor(t *testing.T) {
	VisibilityTested[20] = true
	t.Cleanup(func() { delete(VisibilityTested, 20) })
	p, _ := newTestPublisher(t, clusterObjects(), false, "")
	if !p.Collect(context.Background()).Capabilities.VisibilityTested {
		t.Fatal("Cilium 1.20 is marked tested")
	}
	p.o.Cilium = nil
	if p.Collect(context.Background()).Capabilities.VisibilityTested {
		t.Fatal("an unknown Cilium version is never tested")
	}
}

func TestPublishOnceNeedsTheChartConfigMap(t *testing.T) {
	p, _ := newTestPublisher(t, nil, false, "")
	if err := p.PublishOnce(context.Background()); err == nil {
		t.Fatal("PublishOnce must fail when nomothetes-info does not exist (it never creates it)")
	}
}

func TestExposure(t *testing.T) {
	changed := expectedSpec()
	changed["ingress"] = []any{map[string]any{"fromEntities": []any{"world"}}}
	cases := map[string]struct {
		cnp  client.Object
		file bool
		want Exposure
	}{
		"restricted":      {operatorCNP(expectedSpec(), "True"), true, ExposureRestricted},
		"invalid":         {operatorCNP(expectedSpec(), "False"), true, ExposureUnrestricted},
		"widened":         {operatorCNP(changed, "True"), true, ExposureUnrestricted},
		"missing CNP":     {nil, true, ExposureUnrestricted},
		"policy disabled": {operatorCNP(expectedSpec(), "True"), false, ExposureUnrestricted},
	}
	for name, c := range cases {
		objs := clusterObjects()
		if c.cnp != nil {
			objs = append(objs, c.cnp)
		}
		file := filepath.Join(t.TempDir(), "absent")
		if c.file {
			file = writeExpected(t)
		}
		p, _ := newTestPublisher(t, objs, false, file)
		if got := p.exposure(context.Background()); got != c.want {
			t.Errorf("%s: exposure = %s, want %s", name, got, c.want)
		}
	}
}

func TestGuardFailureIsMissing(t *testing.T) {
	p, _ := newTestPublisher(t, clusterObjects(), false, "")
	p.o.Guard = func(context.Context) (Guard, error) { return Guard{}, errors.New("boom") }
	if g := p.guard(context.Background()); g.State != GuardMissing {
		t.Fatalf("guard = %+v", g)
	}
}

func TestPublisherRunsOnTheLeaderOnly(t *testing.T) {
	if !NewPublisher(PublisherOptions{}).NeedLeaderElection() {
		t.Fatal("the publisher must need leader election")
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/nomoinfo/
```

Expected: a build failure, `undefined: cnpGVK`, `undefined: Publisher`, `undefined: NewPublisher`, `undefined: PublisherOptions` and similar.

**Step 3: Write the implementation.**

`internal/nomoinfo/publisher.go`:

```go
package nomoinfo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	"github.com/nomothetes/nomothetes/internal/canon"
	"github.com/nomothetes/nomothetes/internal/opconfig"
)

// PublishInterval is the publication period: at most once a minute (design §5).
const PublishInterval = time.Minute

// GuardFunc reports the admission guard. cmd/operator adapts admission.Guard
// to it (nomoinfo cannot import admission, which imports nomoinfo).
type GuardFunc func(ctx context.Context) (Guard, error)

// CiliumFunc reports the cluster's Cilium facts. cmd/operator adapts M0.03's
// controller.CiliumFacts to it, so nomothetes-info shows exactly the facts
// the reconciler acts on (nomoinfo cannot import controller, which imports
// nomoinfo). On an error it still returns usable, conservative facts.
type CiliumFunc func(ctx context.Context) (Cilium, error)

// PublisherOptions are the publisher's dependencies.
type PublisherOptions struct {
	// Client writes nomothetes-info.
	Client client.Client
	// Reader reads single named objects without a cache (mgr.GetAPIReader()).
	// RBAC grants get by name only, so a cached reader would fail to list.
	Reader client.Reader
	// Mapper finds served kinds (network-policy-api).
	Mapper meta.RESTMapper
	Config *opconfig.Config
	Guard  GuardFunc
	// Cilium reports the Cilium facts. Nil means version "unknown" and
	// nothing else known.
	Cilium CiliumFunc
	// OperatorVersion is version.Get().Version.
	OperatorVersion string
	// ExpectedNetworkPolicyPath is the mounted nomothetes-config key
	// OperatorNetworkPolicyKey. A missing file means networkPolicy.enabled=false.
	ExpectedNetworkPolicyPath string
	// Now defaults to time.Now.
	Now func() time.Time
	// Log defaults to a logger that discards.
	Log logr.Logger
}

// Publisher writes nomothetes-info. It runs on the leader only.
type Publisher struct{ o PublisherOptions }

// NewPublisher returns a Publisher. Add it to the manager with mgr.Add.
func NewPublisher(o PublisherOptions) *Publisher {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log.GetSink() == nil {
		o.Log = logr.Discard()
	}
	return &Publisher{o: o}
}

// NeedLeaderElection makes the manager run the publisher on the leader only.
func (p *Publisher) NeedLeaderElection() bool { return true }

// Start publishes at once and then every PublishInterval until ctx ends.
// Failures are logged and retried on the next tick.
func (p *Publisher) Start(ctx context.Context) error {
	t := time.NewTicker(PublishInterval)
	defer t.Stop()
	for {
		if err := p.PublishOnce(ctx); err != nil {
			p.o.Log.Error(err, "publish nomothetes-info")
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// PublishOnce collects Info and writes it into the existing nomothetes-info
// ConfigMap (the chart creates it; the operator may only get and update it).
func (p *Publisher) PublishOnce(ctx context.Context) error {
	info := p.Collect(ctx)
	b, err := json.Marshal(info)
	if err != nil {
		return err
	}
	cm := &corev1.ConfigMap{}
	if err := p.o.Reader.Get(ctx, client.ObjectKey{Namespace: p.o.Config.Namespace, Name: Name}, cm); err != nil {
		return fmt.Errorf("get %s: %w", Name, err)
	}
	if cm.Data == nil {
		cm.Data = map[string]string{}
	}
	cm.Data[DataKey] = string(b)
	if err := p.o.Client.Update(ctx, cm); err != nil {
		return fmt.Errorf("update %s: %w", Name, err)
	}
	return nil
}

// Collect gathers Info. A fact it cannot read becomes "unknown" or false and
// is logged; it never fails as a whole.
func (p *Publisher) Collect(ctx context.Context) *Info {
	cfg := p.o.Config
	families := []string{}
	for _, f := range cfg.Kinds.EnabledFamilies() {
		families = append(families, string(f))
	}
	info := &Info{
		Schema:              Schema,
		UpdatedAt:           p.o.Now().UTC().Truncate(time.Second),
		OperatorVersion:     p.o.OperatorVersion,
		ClusterUID:          p.clusterUID(ctx),
		Guard:               p.guard(ctx),
		ProtectedNamespaces: cfg.ProtectedSet(),
		Families:            families,
		Cilium:              p.cilium(ctx),
	}
	info.Capabilities = Capabilities{
		NetworkPolicyAPIPresent: p.networkPolicyAPIPresent(),
		VisibilityTested:        VisibilityTested[CiliumMinor(info.Cilium.Version)],
	}
	info.QueryAPIExposure = p.exposure(ctx)
	return info
}

func (p *Publisher) clusterUID(ctx context.Context) string {
	ns := &corev1.Namespace{}
	err := p.o.Reader.Get(ctx, client.ObjectKey{Name: "kube-system"}, ns)
	if err != nil {
		if !apierrors.IsNotFound(err) {
			p.o.Log.Error(err, "read namespace kube-system")
		}
		return ""
	}
	return string(ns.UID)
}

func (p *Publisher) guard(ctx context.Context) Guard {
	if p.o.Guard == nil {
		return Guard{State: GuardMissing, Mismatches: []string{"guard: not configured"}}
	}
	g, err := p.o.Guard(ctx)
	if err != nil {
		p.o.Log.Error(err, "admission guard check")
		return Guard{State: GuardMissing, Mismatches: []string{"guard: check failed"}}
	}
	return g
}

func (p *Publisher) cilium(ctx context.Context) Cilium {
	unknown := Cilium{Version: "unknown", Namespace: p.o.Config.Cilium.Namespace}
	if p.o.Cilium == nil {
		return unknown
	}
	c, err := p.o.Cilium(ctx)
	if err != nil {
		p.o.Log.Error(err, "read Cilium facts")
	}
	if c.Version == "" {
		c.Version = unknown.Version
	}
	if c.Namespace == "" {
		c.Namespace = unknown.Namespace
	}
	return c
}

func (p *Publisher) networkPolicyAPIPresent() bool {
	if p.o.Mapper == nil {
		return false
	}
	for _, kind := range []string{"ClusterNetworkPolicy", "AdminNetworkPolicy", "BaselineAdminNetworkPolicy"} {
		ms, err := p.o.Mapper.RESTMappings(schema.GroupKind{Group: "policy.networking.k8s.io", Kind: kind})
		if err == nil && len(ms) > 0 {
			return true
		}
		if err != nil && !meta.IsNoMatchError(err) {
			p.o.Log.Error(err, "discover network-policy-api", "kind", kind)
		}
	}
	return false
}

var cnpGVK = schema.GroupVersionKind{Group: "cilium.io", Version: "v2", Kind: "CiliumNetworkPolicy"}

func (p *Publisher) exposure(ctx context.Context) Exposure {
	data, err := os.ReadFile(p.o.ExpectedNetworkPolicyPath)
	if errors.Is(err, os.ErrNotExist) || p.o.ExpectedNetworkPolicyPath == "" {
		return ExposureUnrestricted
	}
	if err != nil {
		p.o.Log.Error(err, "read expected operator network policy")
		return ExposureUnknown
	}
	var want map[string]any
	if err := yaml.Unmarshal(data, &want); err != nil {
		p.o.Log.Error(err, "parse expected operator network policy")
		return ExposureUnknown
	}
	live := &unstructured.Unstructured{}
	live.SetGroupVersionKind(cnpGVK)
	err = p.o.Reader.Get(ctx, client.ObjectKey{Namespace: p.o.Config.Namespace, Name: OperatorNetworkPolicyName}, live)
	switch {
	case apierrors.IsNotFound(err) || meta.IsNoMatchError(err):
		return ExposureUnrestricted
	case err != nil:
		p.o.Log.Error(err, "read operator network policy")
		return ExposureUnknown
	}
	liveSpec, _, _ := unstructured.NestedMap(live.Object, "spec")
	wantHash, err1 := canon.SHA256(want)
	liveHash, err2 := canon.SHA256(liveSpec)
	if err1 != nil || err2 != nil || wantHash != liveHash || !validTrue(live) {
		return ExposureUnrestricted
	}
	return ExposureRestricted
}

// validTrue reports whether Cilium's Valid condition is True.
func validTrue(u *unstructured.Unstructured) bool {
	conds, _, _ := unstructured.NestedSlice(u.Object, "status", "conditions")
	for _, c := range conds {
		m, ok := c.(map[string]any)
		if ok && m["type"] == "Valid" && m["status"] == "True" {
			return true
		}
	}
	return false
}
```

**Step 4: Tidy and watch it pass.**

```bash
go mod tidy
git diff go.mod
go test ./internal/nomoinfo/
go vet ./internal/nomoinfo/
```

Expected: `git diff go.mod` moves `github.com/go-logr/logr v1.4.3` from the indirect block to the direct block (M0.03 uses it only through controller-runtime); `ok  	github.com/nomothetes/nomothetes/internal/nomoinfo`; `go vet` prints nothing.

**Step 5: Commit.**

```bash
gofmt -l internal/nomoinfo/publisher.go internal/nomoinfo/publisher_test.go
git add internal/nomoinfo/publisher.go internal/nomoinfo/publisher_test.go go.mod go.sum
git commit -F - <<'EOF'
feat(nomoinfo): publish nomothetes-info from the leader

The publisher writes cluster facts once a minute: guard state, Cilium
facts, network-policy-api presence and queryApiExposure. It reads named
objects through an uncached reader and never creates the ConfigMap.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.04-T11: The chart's admission template

`ChartTemplate` builds the three VAPs and bindings with the same `build` function as `ExpectedObjects`, but with placeholder literals. It marshals them to YAML and replaces each placeholder line with a call to a `nomothetes.cel.*` Helm helper. Each helper renders the same bytes `literalsFor` produces for the rendered `nomothetes-config`. Only six variable expressions are templated; everything else in the CEL is fixed text. T13 proves the equivalence with `helm template`.

The generated YAML folds long CEL expressions over several lines as plain scalars. YAML joins them with single spaces, so the API server receives the exact expression.

**Files:**
- Create: `internal/admission/chart.go`
- Test: `internal/admission/chart_test.go`

**Step 1: Write the failing test.**

`internal/admission/chart_test.go`:

```go
package admission

import (
	"strings"
	"testing"
)

func TestChartTemplate(t *testing.T) {
	b, err := ChartTemplate()
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.HasPrefix(s, "# Code generated by hack/genchart") || strings.Contains(s, "NOMOHELM_") {
		t.Fatalf("bad header or leftover placeholder:\n%s", s[:200])
	}
	if !strings.Contains(s, "{{- if .Values.admissionPolicy.enabled }}") {
		t.Fatal("the VAPs must be conditional on admissionPolicy.enabled")
	}
	// operatorUser and systemDeleters appear in two policies.
	if n := strings.Count(s, `expression: {{ include "nomothetes.cel.`); n != 8 {
		t.Fatalf("templated expressions = %d, want 8", n)
	}
	for _, name := range PolicyNames {
		if strings.Count(s, "name: "+name+"\n") != 2 || !strings.Contains(s, "policyName: "+name+"\n") {
			t.Errorf("%s: policy or binding missing", name)
		}
	}
	for _, f := range []string{"ciliumNamespaced", "ciliumClusterwide", "tetragonNamespaced", "tetragonClusterwide", "gatewayRoutes"} {
		if !strings.Contains(s, "{{- if .Values.kinds."+f+" }}") {
			t.Errorf("enabledResources helper does not read kinds.%s", f)
		}
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/admission/
```

Expected: a build failure, `undefined: ChartTemplate`.

**Step 3: Write the implementation.**

`internal/admission/chart.go`:

```go
package admission

import (
	"bytes"
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/yaml"

	"github.com/nomothetes/nomothetes/internal/kinds"
	"github.com/nomothetes/nomothetes/internal/opconfig"
)

// helmPlaceholders stand in for the configuration literals while the
// template is generated. Each becomes a call to a nomothetes.cel.* helper.
var helmPlaceholders = literals{
	OperatorUser:        "NOMOHELM_operatorUser",
	SystemDeleters:      "NOMOHELM_systemDeleters",
	GitOpsAppliers:      "NOMOHELM_gitopsAppliers",
	BreakGlassGroups:    "NOMOHELM_breakGlassGroups",
	ProtectedNamespaces: "NOMOHELM_protectedNamespaces",
	EnabledResources:    "NOMOHELM_enabledResources",
}

// ChartTemplate returns charts/nomothetes/templates/admission.yaml: the
// nomothetes.cel.* helpers and the three VAPs and bindings, built by the same
// code as ExpectedObjects. Only the configuration variables are templated.
// internal/chartgen writes it; a chart test proves that `helm template`
// renders objects Compare accepts.
func ChartTemplate() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString("# Code generated by hack/genchart from internal/admission. DO NOT EDIT.\n")
	buf.WriteString(celHelpers())
	buf.WriteString("{{- if .Values.admissionPolicy.enabled }}\n")
	for _, e := range build(helmPlaceholders) {
		for _, obj := range []runtime.Object{e.Policy, e.Binding} {
			m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
			if err != nil {
				return nil, err
			}
			delete(m, "status")
			if md, ok := m["metadata"].(map[string]any); ok {
				delete(md, "creationTimestamp")
			}
			b, err := yaml.Marshal(m)
			if err != nil {
				return nil, err
			}
			if bytes.Contains(b, []byte("{{")) {
				return nil, fmt.Errorf("admission: %s contains {{, which Helm would parse", e.Policy.Name)
			}
			buf.WriteString("---\n")
			buf.Write(b)
		}
	}
	buf.WriteString("{{- end }}\n")
	out := buf.String()
	for name, ph := range map[string]string{
		"operatorUser": helmPlaceholders.OperatorUser, "systemDeleters": helmPlaceholders.SystemDeleters,
		"gitopsAppliers": helmPlaceholders.GitOpsAppliers, "breakGlassGroups": helmPlaceholders.BreakGlassGroups,
		"protectedNamespaces": helmPlaceholders.ProtectedNamespaces, "enabledResources": helmPlaceholders.EnabledResources,
	} {
		line := "expression: " + ph + "\n"
		if !strings.Contains(out, line) {
			return nil, fmt.Errorf("admission: placeholder %s not found", ph)
		}
		out = strings.ReplaceAll(out, line, `expression: {{ include "nomothetes.cel.`+name+`" . | toJson }}`+"\n")
	}
	if strings.Contains(out, "NOMOHELM_") {
		return nil, fmt.Errorf("admission: a placeholder was not replaced")
	}
	return []byte(out), nil
}

// celHelpers returns the Helm definitions of the configuration literals.
// Each renders the same bytes as literalsFor does for the rendered
// nomothetes-config: Helm's toJson and Go's json.Marshal agree on strings
// and lists of strings.
func celHelpers() string {
	var b strings.Builder
	b.WriteString(`{{- define "nomothetes.cel.operatorUser" -}}
{{- printf "system:serviceaccount:%s:nomothetes-operator" .Release.Namespace | toJson -}}
{{- end -}}
{{- define "nomothetes.cel.systemDeleters" -}}
{{- .Values.admissionPolicy.systemDeleters | toJson -}}
{{- end -}}
{{- define "nomothetes.cel.gitopsAppliers" -}}
{{- .Values.admissionPolicy.gitopsAppliers | toJson -}}
{{- end -}}
{{- define "nomothetes.cel.breakGlassGroups" -}}
{{- .Values.admissionPolicy.breakGlassGroups | toJson -}}
{{- end -}}
{{- define "nomothetes.cel.protectedNamespaces" -}}
{{- concat .Values.protectedNamespaces (list .Release.Namespace .Values.cilium.namespace) | uniq | sortAlpha | toJson -}}
{{- end -}}
{{- define "nomothetes.cel.enabledResources" -}}
{{- $r := list -}}
`)
	all := opconfig.Kinds{CiliumNamespaced: true, CiliumClusterwide: true, TetragonNamespaced: true, TetragonClusterwide: true, GatewayRoutes: true}
	for _, f := range all.EnabledFamilies() {
		for _, k := range kinds.All {
			if k.Family == f {
				fmt.Fprintf(&b, "{{- if .Values.kinds.%s }}{{ $r = append $r %q }}{{ end -}}\n", f, k.Group+"/"+k.Resource)
			}
		}
	}
	b.WriteString("{{- $r | toJson -}}\n{{- end -}}\n")
	return b.String()
}
```

**Step 4: Run it and watch it pass.**

```bash
go test ./internal/admission/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/admission`.

**Step 5: Commit.**

```bash
gofmt -l internal/admission/chart.go internal/admission/chart_test.go
git add internal/admission/chart.go internal/admission/chart_test.go
git commit -F - <<'EOF'
feat(admission): generate the chart's admission template

ChartTemplate renders the VAPs from the same builders as ExpectedObjects
and templates only the six configuration variables.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.04-T12: The chart generator

`internal/chartgen` produces the four chart files that must never drift from Go code:
- `crd-managedpolicies.yaml` and `crd-clustermanagedpolicies.yaml`: the controller-gen CRDs from `config/crd/bases` with `helm.sh/resource-policy: keep`, `argocd.argoproj.io/sync-options: Prune=false,Delete=false` and `kustomize.toolkit.fluxcd.io/prune: disabled` (design §3 "Cleanup", §12);
- `rbac-operator-families.yaml`: one ClusterRole and ClusterRoleBinding per kind family from `internal/kinds`, each rendered only when `kinds.<family>` is true, with get, list, watch, create, update and delete only;
- `admission.yaml`: `admission.ChartTemplate()`.

`hack/genchart` writes them and `make chart` runs it after `make manifests`. `TestGeneratedFilesAreCurrent` fails whenever someone changes the API, the kind registry or the CEL without regenerating, so CI catches stale templates.

**Files:**
- Create: `internal/chartgen/chartgen.go`, `hack/genchart/main.go`
- Generate: `charts/nomothetes/templates/crd-managedpolicies.yaml`, `charts/nomothetes/templates/crd-clustermanagedpolicies.yaml`, `charts/nomothetes/templates/rbac-operator-families.yaml`, `charts/nomothetes/templates/admission.yaml`
- Modify: `Makefile` (append the `chart` target)
- Test: `internal/chartgen/chartgen_test.go`

**Step 1: Write the failing test.**

`internal/chartgen/chartgen_test.go`:

```go
package chartgen

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const root = "../.."

func TestGeneratedFilesAreCurrent(t *testing.T) {
	files, err := Generate(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 4 {
		t.Fatalf("Generate returned %d files, want 4", len(files))
	}
	for path, want := range files {
		got, err := os.ReadFile(filepath.Join(root, path))
		if err != nil {
			t.Fatalf("%s: %v (run `make chart`)", path, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s is stale: run `make chart` and commit the result", path)
		}
	}
}

func TestCRDTemplatesCarryKeepAnnotations(t *testing.T) {
	files, err := Generate(root)
	if err != nil {
		t.Fatal(err)
	}
	b := string(files[filepath.Join(TemplatesDir, "crd-managedpolicies.yaml")])
	for _, want := range []string{
		"helm.sh/resource-policy: keep",
		"argocd.argoproj.io/sync-options: Prune=false,Delete=false",
		"kustomize.toolkit.fluxcd.io/prune: disabled",
		"name: managedpolicies.policy.nomothetes.io",
	} {
		if !strings.Contains(b, want) {
			t.Errorf("CRD template lacks %q", want)
		}
	}
}

func TestFamilyRBACGrantsOnlyFamilyKinds(t *testing.T) {
	b := string(familyRBAC())
	for _, want := range []string{
		"{{- if .Values.kinds.ciliumNamespaced }}",
		`resources: ["ciliumnetworkpolicies"]`,
		"name: nomothetes-operator-ciliumclusterwide",
		`resources: ["httproutes", "grpcroutes", "tcproutes", "tlsroutes"]`,
	} {
		if !strings.Contains(b, want) {
			t.Errorf("family RBAC lacks %q", want)
		}
	}
	for _, banned := range []string{"secrets", `"*"`, "patch", "escalate", "bind"} {
		if strings.Contains(b, banned) {
			t.Errorf("family RBAC contains %q", banned)
		}
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/chartgen/
```

Expected: a build failure, `undefined: Generate` (and `TemplatesDir`, `familyRBAC`).

**Step 3: Write the generator.**

`internal/chartgen/chartgen.go`:

```go
// Package chartgen generates the parts of charts/nomothetes that must not
// drift from Go code: the CRD templates (from config/crd/bases), the operator's
// per-family RBAC (from internal/kinds) and the admission template (from
// internal/admission). hack/genchart writes the files; a test fails when the
// committed files are stale.
package chartgen

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/nomothetes/nomothetes/internal/admission"
	"github.com/nomothetes/nomothetes/internal/kinds"
	"github.com/nomothetes/nomothetes/internal/opconfig"
)

// TemplatesDir is the chart's template directory, relative to the repository root.
const TemplatesDir = "charts/nomothetes/templates"

// CRDAnnotations keep the CRDs when Helm, Argo CD or Flux would delete them.
// Deleting a CRD deletes every policy object and child at once (design §3).
var CRDAnnotations = map[string]string{
	"helm.sh/resource-policy":           "keep",
	"argocd.argoproj.io/sync-options":   "Prune=false,Delete=false",
	"kustomize.toolkit.fluxcd.io/prune": "disabled",
}

var crdFiles = map[string]string{
	"crd-managedpolicies.yaml":        "config/crd/bases/policy.nomothetes.io_managedpolicies.yaml",
	"crd-clustermanagedpolicies.yaml": "config/crd/bases/policy.nomothetes.io_clustermanagedpolicies.yaml",
}

// Generate returns the generated files, keyed by path relative to root.
func Generate(root string) (map[string][]byte, error) {
	out := map[string][]byte{}
	for name, src := range crdFiles {
		b, err := crdTemplate(root, src)
		if err != nil {
			return nil, err
		}
		out[filepath.Join(TemplatesDir, name)] = b
	}
	out[filepath.Join(TemplatesDir, "rbac-operator-families.yaml")] = familyRBAC()
	adm, err := admission.ChartTemplate()
	if err != nil {
		return nil, err
	}
	out[filepath.Join(TemplatesDir, "admission.yaml")] = adm
	return out, nil
}

func crdTemplate(root, src string) ([]byte, error) {
	path := filepath.Join(root, src)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var crd map[string]any
	if err := yaml.Unmarshal(data, &crd); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	md, _ := crd["metadata"].(map[string]any)
	if md == nil {
		return nil, fmt.Errorf("%s: no metadata", path)
	}
	ann, _ := md["annotations"].(map[string]any)
	if ann == nil {
		ann = map[string]any{}
	}
	for k, v := range CRDAnnotations {
		ann[k] = v
	}
	md["annotations"] = ann
	md["labels"] = map[string]any{"app.kubernetes.io/part-of": "nomothetes"}
	b, err := yaml.Marshal(crd)
	if err != nil {
		return nil, err
	}
	if bytes.Contains(b, []byte("{{")) {
		return nil, fmt.Errorf("%s contains {{, which Helm would parse", path)
	}
	return append([]byte("# Code generated by hack/genchart from "+src+". DO NOT EDIT.\n"), b...), nil
}

// familyRBAC returns one ClusterRole and ClusterRoleBinding per kind family,
// each rendered only when its kinds.<family> value is true.
func familyRBAC() []byte {
	var b strings.Builder
	b.WriteString("# Code generated by hack/genchart from internal/kinds. DO NOT EDIT.\n")
	all := opconfig.Kinds{CiliumNamespaced: true, CiliumClusterwide: true, TetragonNamespaced: true, TetragonClusterwide: true, GatewayRoutes: true}
	for _, f := range all.EnabledFamilies() {
		name := "nomothetes-operator-" + strings.ToLower(string(f))
		fmt.Fprintf(&b, "{{- if .Values.kinds.%s }}\n", f)
		fmt.Fprintf(&b, `---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: %s
  labels:
    {{- include "nomothetes.labels" . | nindent 4 }}
rules:
`, name)
		var groups []string
		res := map[string][]string{}
		for _, k := range kinds.All {
			if k.Family != f {
				continue
			}
			if _, ok := res[k.Group]; !ok {
				groups = append(groups, k.Group)
			}
			res[k.Group] = append(res[k.Group], fmt.Sprintf("%q", k.Resource))
		}
		for _, g := range groups {
			fmt.Fprintf(&b, "- apiGroups: [%q]\n  resources: [%s]\n  verbs: [\"get\", \"list\", \"watch\", \"create\", \"update\", \"delete\"]\n",
				g, strings.Join(res[g], ", "))
		}
		fmt.Fprintf(&b, `---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: %s
  labels:
    {{- include "nomothetes.labels" . | nindent 4 }}
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: %s
subjects:
- kind: ServiceAccount
  name: nomothetes-operator
  namespace: {{ .Release.Namespace }}
{{- end }}
`, name, name)
	}
	return []byte(b.String())
}
```

**Step 4: Run it and watch the staleness test fail.**

```bash
go test ./internal/chartgen/
```

Expected: `TestCRDTemplatesCarryKeepAnnotations` and `TestFamilyRBACGrantsOnlyFamilyKinds` pass, and `TestGeneratedFilesAreCurrent` fails with `charts/nomothetes/templates/<file>.yaml: open ...: no such file or directory (run `make chart`)`.

**Step 5: Write the command and the Make target.**

`hack/genchart/main.go`:

```go
// Command genchart writes the generated chart templates (see internal/chartgen).
// Run it from the repository root: go run ./hack/genchart
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/nomothetes/nomothetes/internal/chartgen"
)

func main() {
	files, err := chartgen.Generate(".")
	if err != nil {
		fmt.Fprintln(os.Stderr, "genchart:", err)
		os.Exit(1)
	}
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			fmt.Fprintln(os.Stderr, "genchart:", err)
			os.Exit(1)
		}
		if err := os.WriteFile(p, files[p], 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "genchart:", err)
			os.Exit(1)
		}
		fmt.Println("wrote", p)
	}
}
```

Append to the end of `Makefile` (recipe lines start with a tab):

```makefile

## Chart and image (M0.04).
IMG ?= ghcr.io/nomothetes/nomothetes-operator:dev

.PHONY: chart
chart: manifests ## Regenerate the chart's CRD, admission and family RBAC templates.
	go run ./hack/genchart
```

**Step 6: Generate and watch the test pass.**

```bash
make chart
go test ./internal/chartgen/
```

Expected: `make chart` prints the controller-gen line, then four `wrote charts/nomothetes/templates/...` lines (`admission.yaml`, `crd-clustermanagedpolicies.yaml`, `crd-managedpolicies.yaml`, `rbac-operator-families.yaml`); the test prints `ok  	github.com/nomothetes/nomothetes/internal/chartgen`. Look at the result:

```bash
grep -n 'include "nomothetes.cel' charts/nomothetes/templates/admission.yaml
```

Expected: 8 lines, `expression: {{ include "nomothetes.cel.<name>" . | toJson }}` for `operatorUser`, `systemDeleters` and `gitopsAppliers` in the authorizer, and `operatorUser`, `systemDeleters`, `breakGlassGroups`, `protectedNamespaces` and `enabledResources` in the children-guard.

**Step 7: Commit.**

```bash
gofmt -l internal/chartgen/chartgen.go internal/chartgen/chartgen_test.go hack/genchart/main.go
git add internal/chartgen hack/genchart Makefile charts/nomothetes/templates
git commit -F - <<'EOF'
feat(chartgen): generate CRD, admission and family RBAC chart templates

The CRD templates carry Helm keep and Argo CD and Flux prune-disabled
annotations. A test fails when the committed templates are stale; run
`make chart` to regenerate them.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.04-T13: Chart skeleton, values schema and operator configuration

This task creates the chart's metadata, values, schema and the two ConfigMaps, plus the test harness. Its key test, `TestRenderedVAPsMatchTheOperator`, renders the chart with three values files, parses `config.yaml` out of the rendered `nomothetes-config` with `opconfig.Parse`, computes `admission.ExpectedObjects` from it, and requires `admission.Compare` to find no mismatch against the rendered VAPs and bindings. That single test is what keeps the chart and the operator's guard from ever disagreeing.

Chart decisions:
- DESIGN DEVIATION: values cover only what M0 reads (design §15 #27: unread values fail CI). Recorder, retention, persistence and Tetragon values arrive in M1 and M4. Added: `image.*`, `cilium.namespace`, `rbac.protectedOverrideNamespaces`. The schema forces `kinds.tetragon*` and `kinds.gatewayRoutes` to false and needs at least one Cilium family.
- DESIGN DEVIATION: the chart fails unless the release namespace is `nomothetes-system`, which the CLI, the user roles and nomothetes-info assume.
- `networkPolicy.apiSources` items are `{entity: kube-apiserver|host|remote-node}` or `{namespace: <ns>, matchLabels: {...}}` with at least one label. Any other entity, including `cluster`, `all`, `world`, `world-ipv4` and `world-ipv6`, fails the schema (design §5). `metricsSources` also allows `cluster`.
- `nomothetes-info` is created with **no** `data`. A data key in the template would be reset by every `helm upgrade`, wiping what the operator wrote.
- `nomothetes-config` carries `config.yaml` (parsed strictly by `opconfig`) and, when `networkPolicy.enabled`, `operator-networkpolicy.yaml`: the exact spec of the operator's CNP, rendered by the same helper as the CNP itself. The publisher compares the live CNP with it (T10).
- The ServiceAccount sets `automountServiceAccountToken: false`; the Deployment (T14) opts back in for the operator pod only.
- The test harness decodes every rendered document strictly, so a duplicate YAML key (for example a label emitted by two helpers) fails the tests.
- `Chart.yaml` sets `kubeVersion: ">=1.33.0-0"`, which is M0.01-T29's `version.ChartKubeVersion`: Kubernetes 1.33 is the floor (design §16.3 item 1). The `-0` admits provider builds that semver reads as pre-releases (EKS `v1.33.5-eks-3025e55`), and build metadata is ignored, so a k3s build such as the k3s floor host's `v1.33.13+k3s2` installs. `TestChartKubeVersionIsTheFloor` keeps the file equal to the constant. `TestChartRefusesClustersBelowTheFloor` runs `helm template --kube-version` to show Helm refuses the minor below the floor and renders the floor, k3s, EKS and newest builds. If the floor moves, change T29, `Chart.yaml` and the two literal 1.33 builds in that test together.
- `values.yaml` says in its header that the chart needs Kubernetes 1.33 or later and Cilium 1.18 or later (design §12 and §16.3 item 1).

Tests skip when `helm` is not on PATH, unless `NOMO_REQUIRE_HELM=1` (CI and `make chart-test` set it). `TestChartKubeVersionIsTheFloor` reads only `Chart.yaml` and runs without helm.

**Files:**
- Create: `charts/nomothetes/Chart.yaml`, `charts/nomothetes/.helmignore`, `charts/nomothetes/values.yaml`, `charts/nomothetes/values.schema.json`, `charts/nomothetes/templates/_helpers.tpl`, `charts/nomothetes/templates/serviceaccount.yaml`, `charts/nomothetes/templates/configmap-config.yaml`, `charts/nomothetes/templates/configmap-info.yaml`, `charts/nomothetes/templates/NOTES.txt`
- Test: `test/chart/helm_test.go`, `test/chart/values_test.go`, `test/chart/admission_test.go`, `test/chart/testdata/full.yaml`, `test/chart/testdata/minimal.yaml`

**Step 1: Write the test harness and values files.**

`test/chart/helm_test.go`:

```go
// Package chart tests charts/nomothetes with the helm binary: lint, schema,
// rendered objects, and that the rendered VAPs equal what the operator
// compiles in. Tests skip when helm is not on PATH, unless
// NOMO_REQUIRE_HELM=1 (CI and `make chart-test` set it).
package chart

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/yaml"
)

const (
	chartDir  = "../../charts/nomothetes"
	namespace = "nomothetes-system"
)

func requireHelm(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("helm"); err != nil {
		if os.Getenv("NOMO_REQUIRE_HELM") != "" {
			t.Fatal("helm is not on PATH and NOMO_REQUIRE_HELM is set")
		}
		t.Skip("helm is not on PATH")
	}
}

// helm runs the helm binary and returns stdout, or an error with stderr.
func helm(t *testing.T, args ...string) ([]byte, error) {
	t.Helper()
	requireHelm(t)
	var stdout, stderr bytes.Buffer
	cmd := exec.Command("helm", args...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, errors.New(stderr.String())
	}
	return stdout.Bytes(), nil
}

// render runs helm template in namespace nomothetes-system with extra
// arguments, for example "-f", "testdata/full.yaml".
func render(t *testing.T, args ...string) ([]*unstructured.Unstructured, error) {
	t.Helper()
	out, err := helm(t, append([]string{"template", "nomothetes", chartDir, "--namespace", namespace}, args...)...)
	if err != nil {
		return nil, err
	}
	return decode(t, out), nil
}

func mustRender(t *testing.T, args ...string) []*unstructured.Unstructured {
	t.Helper()
	objs, err := render(t, args...)
	if err != nil {
		t.Fatalf("helm template %v: %v", args, err)
	}
	return objs
}

func decode(t *testing.T, out []byte) []*unstructured.Unstructured {
	t.Helper()
	var objs []*unstructured.Unstructured
	r := utilyaml.NewYAMLReader(bufio.NewReader(bytes.NewReader(out)))
	for {
		doc, err := r.Read()
		if errors.Is(err, io.EOF) {
			return objs
		}
		if err != nil {
			t.Fatal(err)
		}
		// Strict: a duplicate key is an error. kubectl and Helm would keep
		// one of the values silently; kustomize refuses the document.
		var m map[string]any
		if err := yaml.UnmarshalStrict(doc, &m); err != nil {
			t.Fatalf("decode: %v\n%s", err, doc)
		}
		if len(m) == 0 {
			continue
		}
		objs = append(objs, &unstructured.Unstructured{Object: m})
	}
}

// find returns the rendered object of kind and name, or nil.
func find(objs []*unstructured.Unstructured, kind, name string) *unstructured.Unstructured {
	for _, o := range objs {
		if o.GetKind() == kind && o.GetName() == name {
			return o
		}
	}
	return nil
}

func mustFind(t *testing.T, objs []*unstructured.Unstructured, kind, name string) *unstructured.Unstructured {
	t.Helper()
	o := find(objs, kind, name)
	if o == nil {
		t.Fatalf("%s %s not rendered", kind, name)
	}
	return o
}

func ofKind(objs []*unstructured.Unstructured, kind string) []*unstructured.Unstructured {
	var out []*unstructured.Unstructured
	for _, o := range objs {
		if o.GetKind() == kind {
			out = append(out, o)
		}
	}
	return out
}

func valuesFiles() map[string][]string {
	return map[string][]string{
		"default": nil,
		"full":    {"-f", filepath.Join("testdata", "full.yaml")},
		"minimal": {"-f", filepath.Join("testdata", "minimal.yaml")},
	}
}
```

`test/chart/testdata/full.yaml`:

```yaml
# Every value away from its default, for the chart tests.
image:
  digest: sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
kinds:
  ciliumClusterwide: true
protectedNamespaces: [kube-system, nomothetes-system, payments]
admissionPolicy:
  gitopsAppliers: ["system:serviceaccount:shop:flux-applier"]
  breakGlassGroups: ["platform-breakglass"]
cilium:
  namespace: cilium
networkPolicy:
  apiSources:
    - entity: kube-apiserver
    - namespace: kube-system
      matchLabels:
        k8s-app: konnectivity-agent
  metricsSources:
    - namespace: monitoring
      matchLabels:
        app.kubernetes.io/name: prometheus
  relayPort: 4246
rbac:
  protectedOverrideNamespaces: [kube-system]
```

`test/chart/testdata/minimal.yaml`:

```yaml
# Admission policies and the operator CNP turned off.
admissionPolicy:
  enabled: false
  required: false
networkPolicy:
  enabled: false
```

**Step 2: Write the failing tests.**

`test/chart/values_test.go`:

```go
package chart

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/nomothetes/nomothetes/internal/version"
)

func TestHelmLint(t *testing.T) {
	for name, args := range valuesFiles() {
		if _, err := helm(t, append([]string{"lint", "--strict", chartDir, "--namespace", namespace}, args...)...); err != nil {
			t.Errorf("%s: helm lint --strict: %v", name, err)
		}
	}
}

func TestReleaseNamespaceMustBeNomothetesSystem(t *testing.T) {
	_, err := helm(t, "template", "nomothetes", chartDir, "--namespace", "other")
	if err == nil || !strings.Contains(err.Error(), "install the nomothetes chart in namespace nomothetes-system") {
		t.Fatalf("expected a namespace failure, got %v", err)
	}
}

func TestSchemaRejectsBadValues(t *testing.T) {
	cases := map[string][]string{
		"apiSources cluster":    {"--set", "networkPolicy.apiSources[0].entity=cluster"},
		"apiSources all":        {"--set", "networkPolicy.apiSources[0].entity=all"},
		"apiSources world":      {"--set", "networkPolicy.apiSources[0].entity=world"},
		"apiSources world-ipv4": {"--set", "networkPolicy.apiSources[0].entity=world-ipv4"},
		"apiSources world-ipv6": {"--set", "networkPolicy.apiSources[0].entity=world-ipv6"},
		"apiSources empty":      {"--set-json", "networkPolicy.apiSources=[]"},
		"pod source no labels":  {"--set-json", `networkPolicy.apiSources=[{"namespace":"kube-system"}]`},
		"metrics world":         {"--set", "networkPolicy.metricsSources[0].entity=world"},
		"tetragon in M0":        {"--set", "kinds.tetragonNamespaced=true"},
		"routes in M0":          {"--set", "kinds.gatewayRoutes=true"},
		"no family":             {"--set", "kinds.ciliumNamespaced=false"},
		"required without VAPs": {"--set", "admissionPolicy.enabled=false"},
		"bad namespace":         {"--set", "protectedNamespaces[0]=Kube_System"},
		"bad digest":            {"--set", "image.digest=sha256:abc"},
		"unknown value":         {"--set", "replicas=2"},
		"relay port":            {"--set", "networkPolicy.relayPort=0"},
	}
	for name, args := range cases {
		if _, err := render(t, args...); err == nil || !strings.Contains(err.Error(), "schema") {
			t.Errorf("%s: expected a schema error, got %v", name, err)
		}
	}
}

// The chart refuses clusters below the Kubernetes floor (design §12 and
// §16.3 item 1). Its constraint is the one M0.01-T29 names.
func TestChartKubeVersionIsTheFloor(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(chartDir, "Chart.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var meta struct {
		KubeVersion string `json:"kubeVersion"`
	}
	if err := yaml.Unmarshal(data, &meta); err != nil {
		t.Fatal(err)
	}
	if meta.KubeVersion != version.ChartKubeVersion {
		t.Fatalf("Chart.yaml kubeVersion is %q, want version.ChartKubeVersion %q", meta.KubeVersion, version.ChartKubeVersion)
	}
}

// Helm applies the constraint. The minor below the floor is refused; the
// floor, a k3s build (the k3s floor host's version), an EKS build (a semver
// pre-release) and the newest envtest version render.
func TestChartRefusesClustersBelowTheFloor(t *testing.T) {
	below := fmt.Sprintf("v%d.%d.9", version.KubernetesFloorMajor, version.KubernetesFloorMinor-1)
	_, err := render(t, "--kube-version", below)
	if err == nil || !strings.Contains(err.Error(), "chart requires kubeVersion: "+version.ChartKubeVersion) {
		t.Errorf("%s: expected the kubeVersion refusal, got %v", below, err)
	}
	for _, v := range []string{"v" + version.EnvtestFloorVersion, "v1.33.13+k3s2", "v1.33.5-eks-3025e55", "v1.37.0"} {
		if _, err := render(t, "--kube-version", v); err != nil {
			t.Errorf("%s: %v", v, err)
		}
	}
}
```

`test/chart/admission_test.go`:

```go
package chart

import (
	"reflect"
	"testing"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/nomothetes/nomothetes/internal/admission"
	"github.com/nomothetes/nomothetes/internal/opconfig"
)

// renderedConfig parses config.yaml from the rendered nomothetes-config.
func renderedConfig(t *testing.T, objs []*unstructured.Unstructured) *opconfig.Config {
	t.Helper()
	cm := mustFind(t, objs, "ConfigMap", opconfig.ConfigMapName)
	data, _, _ := unstructured.NestedString(cm.Object, "data", opconfig.ConfigMapKey)
	cfg, err := opconfig.Parse([]byte(data))
	if err != nil {
		t.Fatalf("rendered config.yaml does not parse: %v\n%s", err, data)
	}
	return cfg
}

func TestDefaultConfigIsTheOperatorDefault(t *testing.T) {
	if got := renderedConfig(t, mustRender(t)); !reflect.DeepEqual(got, opconfig.Default()) {
		t.Fatalf("default values render %+v, want opconfig.Default() %+v", got, opconfig.Default())
	}
}

func TestFullConfig(t *testing.T) {
	cfg := renderedConfig(t, mustRender(t, valuesFiles()["full"]...))
	if !cfg.Kinds.CiliumClusterwide || cfg.Cilium.Namespace != "cilium" ||
		cfg.AdmissionPolicy.BreakGlassGroups[0] != "platform-breakglass" || len(cfg.ProtectedNamespaces) != 3 {
		t.Fatalf("full values render %+v", cfg)
	}
}

// The chart renders exactly the VAPs the operator's guard expects for the
// configuration the chart renders. This is what keeps them from drifting.
func TestRenderedVAPsMatchTheOperator(t *testing.T) {
	for name, args := range valuesFiles() {
		objs := mustRender(t, args...)
		cfg := renderedConfig(t, objs)
		policies := ofKind(objs, "ValidatingAdmissionPolicy")
		bindings := ofKind(objs, "ValidatingAdmissionPolicyBinding")
		if !cfg.AdmissionPolicy.Enabled {
			if len(policies)+len(bindings) != 0 {
				t.Errorf("%s: admissionPolicy.enabled=false still renders VAPs", name)
			}
			continue
		}
		want, err := admission.ExpectedObjects(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if len(policies) != len(want) || len(bindings) != len(want) {
			t.Fatalf("%s: rendered %d policies and %d bindings, want %d each", name, len(policies), len(bindings), len(want))
		}
		for _, w := range want {
			p := &admissionregistrationv1.ValidatingAdmissionPolicy{}
			b := &admissionregistrationv1.ValidatingAdmissionPolicyBinding{}
			fromU(t, mustFind(t, objs, "ValidatingAdmissionPolicy", w.Policy.Name), p)
			fromU(t, mustFind(t, objs, "ValidatingAdmissionPolicyBinding", w.Binding.Name), b)
			if ms := admission.Compare(w, p, b); len(ms) != 0 {
				t.Errorf("%s: %s differs from the operator's expectation: %v", name, w.Policy.Name, ms)
			}
		}
	}
}

func fromU(t *testing.T, u *unstructured.Unstructured, into any) {
	t.Helper()
	if err := runtime.DefaultUnstructuredConverter.FromUnstructuredWithValidation(u.Object, into, true); err != nil {
		t.Fatalf("%s %s: %v", u.GetKind(), u.GetName(), err)
	}
}
```

**Step 3: Run them and watch them fail.**

```bash
NOMO_REQUIRE_HELM=1 go test -count=1 ./test/chart/
```

Expected: `FAIL`, with `--- FAIL: TestHelmLint` (`1 chart(s) linted, 1 chart(s) failed`) and every rendering test failing with `helm template [...]: Error: Chart.yaml file is missing`. `TestChartKubeVersionIsTheFloor` fails with `open ../../charts/nomothetes/Chart.yaml: no such file or directory`, and `TestChartRefusesClustersBelowTheFloor` with `v1.32.9: expected the kubeVersion refusal, got Error: Chart.yaml file is missing` and one `Error: Chart.yaml file is missing` line for each of `v1.33.0`, `v1.33.13+k3s2`, `v1.33.5-eks-3025e55` and `v1.37.0`.

**Step 4: Write the chart metadata and values.**

`charts/nomothetes/Chart.yaml`:

```yaml
apiVersion: v2
name: nomothetes
description: Declarative Cilium network policy with real status and admission-enforced ownership.
type: application
version: 0.0.0-dev
appVersion: "dev"
kubeVersion: ">=1.33.0-0"
home: https://github.com/nomothetes/nomothetes
sources:
  - https://github.com/nomothetes/nomothetes
annotations:
  licenses: Apache-2.0
```

`charts/nomothetes/.helmignore`:

```text
# Files Helm leaves out of the packaged chart.
.DS_Store
*.tmp
*.orig
*~
```

`charts/nomothetes/values.yaml`:

```yaml
# Nomothetes chart values (milestone M0). Install into namespace
# nomothetes-system: the CLI and the user roles expect it there. The chart
# needs Kubernetes 1.33 or later (Chart.yaml kubeVersion) and Cilium 1.18 or
# later.

image:
  # -- Operator image repository.
  repository: ghcr.io/nomothetes/nomothetes-operator
  # -- Image tag. Empty means the chart's appVersion.
  tag: ""
  # -- Image digest (sha256:<64 hex>). When set, the image is pulled by
  # digest and the tag is ignored. Release charts set it.
  digest: ""
  pullPolicy: IfNotPresent

# Kind families the operator may write. Cluster-scoped families are opt-in.
# Tetragon and Gateway route families are served from M4 and M3.
kinds:
  ciliumNamespaced: true
  ciliumClusterwide: false
  tetragonNamespaced: false
  tetragonClusterwide: false
  gatewayRoutes: false

# Namespaces no policy may target without the allow-protected override. The
# release namespace and cilium.namespace are always protected as well.
protectedNamespaces:
  - kube-system
  - nomothetes-system

admissionPolicy:
  # -- Install the three ValidatingAdmissionPolicies and bindings.
  enabled: true
  # -- The operator writes nothing unless the VAPs match (GuardMissing).
  required: true
  # -- Usernames exempt from the applied-by check (GitOps appliers).
  gitopsAppliers: []
  # -- Usernames the children-guard admits for deletes and for metadata-only
  # updates (garbage collector and namespace controller). These are the
  # identities when kube-controller-manager runs with
  # --use-service-account-credentials=true (kubeadm, kind, k3s).
  systemDeleters:
    - system:serviceaccount:kube-system:generic-garbage-collector
    - system:serviceaccount:kube-system:namespace-controller
  # -- Groups the children-guard exempts (break glass).
  breakGlassGroups: []

cilium:
  # -- Namespace of the Cilium agent, operator and cilium-config.
  namespace: kube-system

# The operator's own CiliumNetworkPolicy (design section 5).
networkPolicy:
  enabled: true
  # -- Who may reach the query API port (M1). Each item is {entity: <name>}
  # or {namespace: <ns>, matchLabels: {...}}. The schema rejects the
  # cluster, all and world entities.
  apiSources:
    - entity: kube-apiserver
  # -- Who may reach the metrics port.
  metricsSources:
    - entity: cluster
  # -- Hubble Relay's backend port (M1 recorder egress).
  relayPort: 4245

rbac:
  # -- Limit ClusterRole nomothetes-protected-override to these namespaces
  # (resourceNames). Empty grants it everywhere, which a ClusterManagedPolicy
  # override needs.
  protectedOverrideNamespaces: []

resources:
  requests:
    cpu: 50m
    memory: 128Mi
  limits:
    memory: 512Mi
```

`charts/nomothetes/values.schema.json`:

```json
{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "title": "Nomothetes chart values (M0)",
  "type": "object",
  "additionalProperties": false,
  "required": ["image", "kinds", "protectedNamespaces", "admissionPolicy", "cilium", "networkPolicy", "rbac", "resources"],
  "definitions": {
    "dnsLabel": {"type": "string", "pattern": "^[a-z0-9]([-a-z0-9]*[a-z0-9])?$", "maxLength": 63},
    "username": {"type": "string", "minLength": 1, "maxLength": 253},
    "podSource": {
      "type": "object",
      "additionalProperties": false,
      "required": ["namespace", "matchLabels"],
      "properties": {
        "namespace": {"$ref": "#/definitions/dnsLabel"},
        "matchLabels": {
          "type": "object",
          "minProperties": 1,
          "additionalProperties": {"type": "string", "maxLength": 63}
        }
      }
    },
    "apiSource": {
      "oneOf": [
        {
          "type": "object",
          "additionalProperties": false,
          "required": ["entity"],
          "properties": {"entity": {"enum": ["kube-apiserver", "host", "remote-node"]}}
        },
        {"$ref": "#/definitions/podSource"}
      ]
    },
    "metricsSource": {
      "oneOf": [
        {
          "type": "object",
          "additionalProperties": false,
          "required": ["entity"],
          "properties": {"entity": {"enum": ["cluster", "kube-apiserver", "host", "remote-node"]}}
        },
        {"$ref": "#/definitions/podSource"}
      ]
    }
  },
  "properties": {
    "image": {
      "type": "object",
      "additionalProperties": false,
      "required": ["repository", "tag", "digest", "pullPolicy"],
      "properties": {
        "repository": {"type": "string", "minLength": 1},
        "tag": {"type": "string"},
        "digest": {"type": "string", "pattern": "^(sha256:[a-f0-9]{64})?$"},
        "pullPolicy": {"enum": ["Always", "IfNotPresent", "Never"]}
      }
    },
    "kinds": {
      "type": "object",
      "additionalProperties": false,
      "required": ["ciliumNamespaced", "ciliumClusterwide", "tetragonNamespaced", "tetragonClusterwide", "gatewayRoutes"],
      "properties": {
        "ciliumNamespaced": {"type": "boolean"},
        "ciliumClusterwide": {"type": "boolean"},
        "tetragonNamespaced": {"const": false, "description": "Served from milestone M4."},
        "tetragonClusterwide": {"const": false, "description": "Served from milestone M4."},
        "gatewayRoutes": {"const": false, "description": "Served from milestone M3."}
      },
      "anyOf": [
        {"properties": {"ciliumNamespaced": {"const": true}}},
        {"properties": {"ciliumClusterwide": {"const": true}}}
      ]
    },
    "protectedNamespaces": {"type": "array", "items": {"$ref": "#/definitions/dnsLabel"}, "uniqueItems": true},
    "admissionPolicy": {
      "type": "object",
      "additionalProperties": false,
      "required": ["enabled", "required", "gitopsAppliers", "systemDeleters", "breakGlassGroups"],
      "properties": {
        "enabled": {"type": "boolean"},
        "required": {"type": "boolean"},
        "gitopsAppliers": {"type": "array", "items": {"$ref": "#/definitions/username"}},
        "systemDeleters": {"type": "array", "items": {"$ref": "#/definitions/username"}},
        "breakGlassGroups": {"type": "array", "items": {"$ref": "#/definitions/username"}}
      },
      "if": {"properties": {"enabled": {"const": false}}},
      "then": {"properties": {"required": {"const": false}}}
    },
    "cilium": {
      "type": "object",
      "additionalProperties": false,
      "required": ["namespace"],
      "properties": {"namespace": {"$ref": "#/definitions/dnsLabel"}}
    },
    "networkPolicy": {
      "type": "object",
      "additionalProperties": false,
      "required": ["enabled", "apiSources", "metricsSources", "relayPort"],
      "properties": {
        "enabled": {"type": "boolean"},
        "apiSources": {"type": "array", "minItems": 1, "items": {"$ref": "#/definitions/apiSource"}},
        "metricsSources": {"type": "array", "minItems": 1, "items": {"$ref": "#/definitions/metricsSource"}},
        "relayPort": {"type": "integer", "minimum": 1, "maximum": 65535}
      }
    },
    "rbac": {
      "type": "object",
      "additionalProperties": false,
      "required": ["protectedOverrideNamespaces"],
      "properties": {
        "protectedOverrideNamespaces": {"type": "array", "items": {"$ref": "#/definitions/dnsLabel"}, "uniqueItems": true}
      }
    },
    "resources": {"type": "object"}
  }
}
```

**Step 5: Write the helpers and the first templates.** `_helpers.tpl` also defines the operator CNP spec and its ingress rules, which T14's CNP template and this task's ConfigMap both include.

`charts/nomothetes/templates/_helpers.tpl`:

```yaml
{{/*
Hand-written helpers. _generated helpers live in admission.yaml and
rbac-operator-families.yaml (hack/genchart).
*/}}

{{/* The CLI, the user roles and nomothetes-info assume this namespace. */}}
{{- define "nomothetes.validate" -}}
{{- if ne .Release.Namespace "nomothetes-system" -}}
{{- fail "install the nomothetes chart in namespace nomothetes-system (helm install -n nomothetes-system)" -}}
{{- end -}}
{{- end -}}

{{- define "nomothetes.labels" -}}
app.kubernetes.io/name: nomothetes
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/part-of: nomothetes
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 }}
{{- end -}}

{{/* The operator pod's selector. The operator CNP selects the same labels. */}}
{{- define "nomothetes.selectorLabels" -}}
app.kubernetes.io/name: nomothetes
app.kubernetes.io/component: operator
{{- end -}}

{{- define "nomothetes.image" -}}
{{- if .Values.image.digest -}}
{{ .Values.image.repository }}@{{ .Values.image.digest }}
{{- else -}}
{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}
{{- end -}}
{{- end -}}

{{/*
Ingress rules for one port from a list of sources: one fromEntities rule for
the entity items, one fromEndpoints rule for the pod items.
Call with (dict "sources" LIST "port" "8080").
*/}}
{{- define "nomothetes.ingressFrom" -}}
{{- $entities := list -}}
{{- $pods := list -}}
{{- range .sources -}}
{{- if .entity }}{{ $entities = append $entities .entity }}{{ else }}{{ $pods = append $pods . }}{{ end -}}
{{- end -}}
{{- if $entities }}
- fromEntities: {{ toJson $entities }}
  toPorts:
  - ports:
    - port: {{ .port | quote }}
      protocol: TCP
{{- end }}
{{- if $pods }}
- fromEndpoints:
  {{- range $pods }}
  - matchLabels:
      k8s:io.kubernetes.pod.namespace: {{ .namespace | quote }}
      {{- range $k, $v := .matchLabels }}
      {{ $k | quote }}: {{ $v | quote }}
      {{- end }}
  {{- end }}
  toPorts:
  - ports:
    - port: {{ .port | quote }}
      protocol: TCP
{{- end }}
{{- end -}}

{{/*
The spec of the operator's own CiliumNetworkPolicy (design section 5). The
CNP and the copy in nomothetes-config both render it, so the operator can
check that the live CNP is exactly this (queryApiExposure).
Ports: 8080 query API (M1), 8081 health, 8082 metrics.
*/}}
{{- define "nomothetes.operatorNetworkPolicySpec" -}}
endpointSelector:
  matchLabels:
    {{- include "nomothetes.selectorLabels" . | nindent 4 }}
ingress:
{{- include "nomothetes.ingressFrom" (dict "sources" .Values.networkPolicy.apiSources "port" "8080") }}
{{- include "nomothetes.ingressFrom" (dict "sources" .Values.networkPolicy.metricsSources "port" "8082") }}
- fromEntities: ["host"]
  toPorts:
  - ports:
    - port: "8081"
      protocol: TCP
egress:
- toEntities: ["kube-apiserver"]
- toEndpoints:
  - matchLabels:
      k8s:io.kubernetes.pod.namespace: kube-system
      k8s:k8s-app: kube-dns
  toPorts:
  - ports:
    - port: "53"
      protocol: UDP
    - port: "53"
      protocol: TCP
- toEndpoints:
  - matchLabels:
      k8s:io.kubernetes.pod.namespace: {{ .Values.cilium.namespace | quote }}
      k8s:k8s-app: hubble-relay
  toPorts:
  - ports:
    - port: {{ .Values.networkPolicy.relayPort | quote }}
      protocol: TCP
{{- end -}}
```

`charts/nomothetes/templates/serviceaccount.yaml`:

```yaml
{{- include "nomothetes.validate" . }}
apiVersion: v1
kind: ServiceAccount
metadata:
  name: nomothetes-operator
  namespace: {{ .Release.Namespace }}
  labels:
    {{- include "nomothetes.labels" . | nindent 4 }}
automountServiceAccountToken: false
```

`charts/nomothetes/templates/configmap-config.yaml`:

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: nomothetes-config
  namespace: {{ .Release.Namespace }}
  labels:
    {{- include "nomothetes.labels" . | nindent 4 }}
data:
  # internal/opconfig parses this strictly: every key must be a known field.
  config.yaml: |
    namespace: {{ .Release.Namespace }}
    kinds:
      ciliumNamespaced: {{ .Values.kinds.ciliumNamespaced }}
      ciliumClusterwide: {{ .Values.kinds.ciliumClusterwide }}
      tetragonNamespaced: {{ .Values.kinds.tetragonNamespaced }}
      tetragonClusterwide: {{ .Values.kinds.tetragonClusterwide }}
      gatewayRoutes: {{ .Values.kinds.gatewayRoutes }}
    protectedNamespaces: {{ toJson .Values.protectedNamespaces }}
    admissionPolicy:
      enabled: {{ .Values.admissionPolicy.enabled }}
      required: {{ .Values.admissionPolicy.required }}
      gitopsAppliers: {{ toJson .Values.admissionPolicy.gitopsAppliers }}
      systemDeleters: {{ toJson .Values.admissionPolicy.systemDeleters }}
      breakGlassGroups: {{ toJson .Values.admissionPolicy.breakGlassGroups }}
    cilium:
      namespace: {{ .Values.cilium.namespace }}
  {{- if .Values.networkPolicy.enabled }}
  # The expected spec of CNP nomothetes-operator (nomoinfo queryApiExposure).
  operator-networkpolicy.yaml: |
    {{- include "nomothetes.operatorNetworkPolicySpec" . | nindent 4 }}
  {{- end }}
```

`charts/nomothetes/templates/configmap-info.yaml`:

```yaml
# The operator leader writes key info.json at most once a minute. The chart
# creates the object because RBAC cannot limit create by name. It carries no
# data: a data key here would be reset by every helm upgrade.
apiVersion: v1
kind: ConfigMap
metadata:
  name: nomothetes-info
  namespace: {{ .Release.Namespace }}
  labels:
    {{- include "nomothetes.labels" . | nindent 4 }}
```

`charts/nomothetes/templates/NOTES.txt`:

```text
Nomothetes {{ .Chart.AppVersion }} is installed in {{ .Release.Namespace }}.

Next steps:
1. Run `nomo doctor --context <context>`.
2. Grant roles. None is aggregated into admin, edit or view:
   - nomothetes-view (ClusterRole) and nomothetes-view-info (Role in {{ .Release.Namespace }}): read-only, for people, CI and Claude Code.
   - nomothetes-edit (ClusterRole, bind per namespace) or nomothetes-cluster-edit: write ManagedPolicy or ClusterManagedPolicy.
     The authorizer VAP also requires create, update or delete on the child kind
     (for example ciliumnetworkpolicies) in the same namespace.
   - nomothetes-protected-override: the allow-protected annotation.
{{- if not .Values.admissionPolicy.required }}

WARNING: admissionPolicy.required is false. The operator does not check the
VAPs, and status shows Ready reason Unguarded.
{{- end }}
```

**Step 6: Run the tests and watch them pass.**

```bash
helm lint --strict charts/nomothetes --namespace nomothetes-system
NOMO_REQUIRE_HELM=1 go test -count=1 -v ./test/chart/ | grep -E '^(--- |ok|FAIL)'
```

Expected: `helm lint` prints `[INFO] Chart.yaml: icon is recommended` and `1 chart(s) linted, 0 chart(s) failed`. The tests print `--- PASS` for `TestHelmLint`, `TestReleaseNamespaceMustBeNomothetesSystem`, `TestSchemaRejectsBadValues`, `TestChartKubeVersionIsTheFloor`, `TestChartRefusesClustersBelowTheFloor`, `TestDefaultConfigIsTheOperatorDefault`, `TestFullConfig` and `TestRenderedVAPsMatchTheOperator`, then `ok  	github.com/nomothetes/nomothetes/test/chart`.

**Step 7: Prove the floor tests bite.** Put the old 1.30 floor back for one run. `Chart.yaml` is not committed yet, so restore it from the `.bak` copy, not with `git checkout`:

```bash
sed -i.bak 's/^kubeVersion: .*/kubeVersion: ">=1.30.0-0"/' charts/nomothetes/Chart.yaml
NOMO_REQUIRE_HELM=1 go test -count=1 -run 'TestChartKubeVersionIsTheFloor|TestChartRefusesClustersBelowTheFloor' ./test/chart/
mv charts/nomothetes/Chart.yaml.bak charts/nomothetes/Chart.yaml
grep '^kubeVersion' charts/nomothetes/Chart.yaml
```

Expected: `Chart.yaml kubeVersion is ">=1.30.0-0", want version.ChartKubeVersion ">=1.33.0-0"`, `v1.32.9: expected the kubeVersion refusal, got <nil>` and `FAIL`. After the `mv`, `grep` prints `kubeVersion: ">=1.33.0-0"`.

**Step 8: Commit.**

```bash
gofmt -l test/chart/helm_test.go test/chart/values_test.go test/chart/admission_test.go
git add charts/nomothetes test/chart
git commit -F - <<'EOF'
feat(chart): add the chart skeleton, values schema and operator config

The values schema rejects the cluster, all and world entities in
apiSources, unserved families and malformed names. A test proves that
the rendered VAPs equal what the operator's guard expects for the
rendered nomothetes-config. The chart requires Kubernetes 1.33 or
later (kubeVersion equals version.ChartKubeVersion), and Helm refuses
older clusters.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.04-T14: Deployment, RBAC, user roles and the operator CNP

**Deployment** (design §4 "HA", §9): one replica, `strategy: Recreate`, distroless and non-root (UID 65532, the distroless `nonroot` user), read-only root filesystem, all capabilities dropped, `seccompProfile: RuntimeDefault`, no host namespaces or hostPath, a `checksum/config` annotation so a config change restarts the pod. The image is pulled by digest when `image.digest` is set (design §9: the release chart pins the image by digest). Ports: health 8081 (`/healthz`, `/readyz`), metrics 8082; the query API (8080) arrives in M1, so M0 serves health only. **Contract with M0.03:** M0.03-T14's operator accepts `--config`, `--health-probe-bind-address` and `--metrics-bind-address`, with these defaults.

**Operator RBAC** (design §3 "RBAC"):
- Core ClusterRole: MP and CMP read; `status` get/update/patch and `finalizers` update; read CNP, CCNP, CiliumEndpoints, NetworkPolicy and network-policy-api kinds; nodes; get namespace `kube-system`; get, list and watch VAPs **and** bindings (DESIGN DEVIATION: design says get; the guard's cache and M0.03's watch need list and watch); events; SelfSubjectAccessReviews.
- Family ClusterRoles: generated in T12, bound only for enabled families; the cluster-scoped family is opt-in.
- Role in the release namespace: the leader Lease and get/update on `nomothetes-info` only.
- Role in the Cilium namespace: get on `cilium-config`, DaemonSet `cilium`, Deployment `cilium-operator` and Lease `cilium-operator-resource-lock`, all by name. DESIGN DEVIATION: the Lease is added because M0.03 holds Cilium updates while no cilium-operator leader writes `Valid`, and nomothetes-info reports it; Services and EndpointSlices wait for M1's recorder.
- Never Secrets, exec, `pods/proxy` or wildcards. `TestOperatorRBACIsNarrow` enforces it.

**User roles**: `nomothetes-view`, `nomothetes-view-info`, `nomothetes-telemetry`, `nomothetes-edit`, `nomothetes-cluster-edit`, `nomothetes-protected-override`; none aggregated, none grants Pods, Secrets or `*/status`. `nomothetes-telemetry` names exactly `nomothetes:http`, the name `ProxyGet("", "nomothetes", "http", ...)` requests. `nomothetes-protected-override` is a ClusterRole with `use` on the virtual resource `protectednamespaces`; `rbac.protectedOverrideNamespaces` limits it by resourceName, which works for MPs only (a CMP override is checked without a name). DESIGN DEVIATION: `nomothetes-view` also reads `policy.networking.k8s.io` kinds, which `check` must see to refuse when they exist.

**Operator CNP** (design §5), named `nomothetes-operator`:
- ingress: the API port 8080 from `apiSources`, the metrics port 8082 from `metricsSources`, and (DESIGN DEVIATION) the health port 8081 from the `host` entity, so kubelet probes work where Cilium runs with `allow-localhost: policy`;
- egress: the `kube-apiserver` entity, kube-dns on 53/UDP and 53/TCP, and hubble-relay on `relayPort` in the Cilium namespace. DESIGN DEVIATION: the Tetragon gRPC rule waits for M4.

**Files:**
- Create: `charts/nomothetes/templates/deployment.yaml`, `charts/nomothetes/templates/rbac-operator.yaml`, `charts/nomothetes/templates/rbac-users.yaml`, `charts/nomothetes/templates/networkpolicy.yaml`
- Test: `test/chart/objects_test.go`

**Step 1: Write the failing test.**

`test/chart/objects_test.go`:

```go
package chart

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"

	"github.com/nomothetes/nomothetes/internal/chartgen"
	"github.com/nomothetes/nomothetes/internal/nomoinfo"
)

func deployment(t *testing.T, objs []*unstructured.Unstructured) *appsv1.Deployment {
	t.Helper()
	d := &appsv1.Deployment{}
	fromU(t, mustFind(t, objs, "Deployment", "nomothetes-operator"), d)
	return d
}

func TestDeploymentIsHardened(t *testing.T) {
	d := deployment(t, mustRender(t))
	if *d.Spec.Replicas != 1 || d.Spec.Strategy.Type != appsv1.RecreateDeploymentStrategyType {
		t.Fatalf("replicas %d, strategy %s", *d.Spec.Replicas, d.Spec.Strategy.Type)
	}
	pod := d.Spec.Template.Spec
	if pod.ServiceAccountName != "nomothetes-operator" || pod.HostNetwork || pod.HostPID || pod.HostIPC {
		t.Fatalf("pod spec: %+v", pod)
	}
	psc := pod.SecurityContext
	if psc == nil || !*psc.RunAsNonRoot || *psc.RunAsUser != 65532 || psc.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
		t.Fatalf("pod securityContext: %+v", psc)
	}
	if len(pod.Containers) != 1 {
		t.Fatalf("containers: %d", len(pod.Containers))
	}
	c := pod.Containers[0]
	sc := c.SecurityContext
	if sc == nil || *sc.AllowPrivilegeEscalation || !*sc.ReadOnlyRootFilesystem || !*sc.RunAsNonRoot ||
		!slices.Equal(sc.Capabilities.Drop, []corev1.Capability{"ALL"}) || len(sc.Capabilities.Add) != 0 {
		t.Fatalf("container securityContext: %+v", sc)
	}
	for _, v := range pod.Volumes {
		if v.HostPath != nil {
			t.Fatalf("volume %s is a hostPath", v.Name)
		}
	}
	wantArgs := []string{"--config=/etc/nomothetes/config.yaml", "--health-probe-bind-address=:8081", "--metrics-bind-address=:8082"}
	if !slices.Equal(c.Args, wantArgs) {
		t.Fatalf("args = %v, want %v", c.Args, wantArgs)
	}
	if c.Image != "ghcr.io/nomothetes/nomothetes-operator:dev" {
		t.Fatalf("image = %s", c.Image)
	}
	for k, v := range d.Spec.Selector.MatchLabels {
		if d.Spec.Template.Labels[k] != v {
			t.Fatalf("selector %s=%s does not match the pod labels %v", k, v, d.Spec.Template.Labels)
		}
	}
	if d.Spec.Template.Annotations["checksum/config"] == "" {
		t.Fatal("the pod must restart when nomothetes-config changes")
	}
}

func TestImageByDigest(t *testing.T) {
	c := deployment(t, mustRender(t, valuesFiles()["full"]...)).Spec.Template.Spec.Containers[0]
	want := "ghcr.io/nomothetes/nomothetes-operator@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if c.Image != want {
		t.Fatalf("image = %s, want %s", c.Image, want)
	}
}

func TestCRDsAreKept(t *testing.T) {
	objs := mustRender(t)
	for _, name := range []string{"managedpolicies.policy.nomothetes.io", "clustermanagedpolicies.policy.nomothetes.io"} {
		crd := mustFind(t, objs, "CustomResourceDefinition", name)
		for k, v := range chartgen.CRDAnnotations {
			if crd.GetAnnotations()[k] != v {
				t.Errorf("%s: annotation %s = %q, want %q", name, k, crd.GetAnnotations()[k], v)
			}
		}
	}
}

func TestInfoConfigMapHasNoData(t *testing.T) {
	cm := mustFind(t, mustRender(t), "ConfigMap", nomoinfo.Name)
	if _, ok := cm.Object["data"]; ok {
		t.Fatal("nomothetes-info must carry no data, or helm upgrade resets it")
	}
}

func rules(t *testing.T, o *unstructured.Unstructured) []rbacv1.PolicyRule {
	t.Helper()
	var r struct {
		Rules []rbacv1.PolicyRule `json:"rules"`
	}
	b, _ := yaml.Marshal(o.Object)
	if err := yaml.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	return r.Rules
}

func roles(objs []*unstructured.Unstructured) []*unstructured.Unstructured {
	return append(ofKind(objs, "ClusterRole"), ofKind(objs, "Role")...)
}

// Design §3: never the Secrets API, exec, pods/proxy or wildcards.
func TestOperatorRBACIsNarrow(t *testing.T) {
	banned := []string{"secrets", "pods", "pods/exec", "pods/attach", "pods/proxy", "services/proxy", "serviceaccounts/token", "*"}
	for name, args := range valuesFiles() {
		for _, o := range roles(mustRender(t, args...)) {
			if !strings.HasPrefix(o.GetName(), "nomothetes-operator") {
				continue
			}
			for _, r := range rules(t, o) {
				for _, res := range r.Resources {
					if slices.Contains(banned, res) {
						t.Errorf("%s: %s grants %s", name, o.GetName(), res)
					}
				}
				for _, v := range r.Verbs {
					if slices.Contains([]string{"*", "escalate", "bind", "impersonate", "patch"}, v) && !(v == "patch" && slices.ContainsFunc(r.Resources, func(s string) bool { return strings.HasSuffix(s, "/status") || s == "events" })) {
						t.Errorf("%s: %s grants verb %s on %v", name, o.GetName(), v, r.Resources)
					}
				}
				if slices.Contains(r.APIGroups, "*") {
					t.Errorf("%s: %s uses a wildcard API group", name, o.GetName())
				}
				if o.GetName() == "nomothetes-operator-cilium" && len(r.ResourceNames) == 0 {
					t.Errorf("%s: the Cilium namespace role must name every object", name)
				}
			}
		}
	}
}

func TestFamilyRolesAreOptIn(t *testing.T) {
	names := func(objs []*unstructured.Unstructured) []string {
		var out []string
		for _, o := range ofKind(objs, "ClusterRoleBinding") {
			if strings.HasPrefix(o.GetName(), "nomothetes-operator-") {
				out = append(out, o.GetName())
			}
		}
		slices.Sort(out)
		return out
	}
	if got := names(mustRender(t)); !slices.Equal(got, []string{"nomothetes-operator-ciliumnamespaced"}) {
		t.Fatalf("default family bindings = %v", got)
	}
	if got := names(mustRender(t, valuesFiles()["full"]...)); !slices.Equal(got, []string{"nomothetes-operator-ciliumclusterwide", "nomothetes-operator-ciliumnamespaced"}) {
		t.Fatalf("full family bindings = %v", got)
	}
}

func TestUserRoles(t *testing.T) {
	objs := mustRender(t, valuesFiles()["full"]...)
	for _, want := range []struct{ kind, name string }{
		{"ClusterRole", "nomothetes-view"}, {"Role", "nomothetes-view-info"}, {"Role", "nomothetes-telemetry"},
		{"ClusterRole", "nomothetes-edit"}, {"ClusterRole", "nomothetes-cluster-edit"}, {"ClusterRole", "nomothetes-protected-override"},
	} {
		o := mustFind(t, objs, want.kind, want.name)
		for k := range o.GetLabels() {
			if strings.HasPrefix(k, "rbac.authorization.k8s.io/aggregate-to-") {
				t.Errorf("%s must not be aggregated (%s)", want.name, k)
			}
		}
		for _, r := range rules(t, o) {
			for _, res := range r.Resources {
				if res == "secrets" || res == "pods" || res == "*" || (strings.HasSuffix(want.name, "edit") && strings.Contains(res, "/")) {
					t.Errorf("%s grants %s", want.name, res)
				}
			}
		}
	}
	tel := rules(t, mustFind(t, objs, "Role", "nomothetes-telemetry"))
	if len(tel) != 1 || !reflect.DeepEqual(tel[0].ResourceNames, []string{"nomothetes:http"}) || !slices.Equal(tel[0].Verbs, []string{"get"}) {
		t.Fatalf("telemetry rules = %+v", tel)
	}
	po := rules(t, mustFind(t, objs, "ClusterRole", "nomothetes-protected-override"))
	if len(po) != 1 || !slices.Equal(po[0].ResourceNames, []string{"kube-system"}) || !slices.Equal(po[0].Verbs, []string{"use"}) {
		t.Fatalf("protected-override rules = %+v", po)
	}
	po = rules(t, mustFind(t, mustRender(t), "ClusterRole", "nomothetes-protected-override"))
	if len(po[0].ResourceNames) != 0 {
		t.Fatalf("default protected-override must not name namespaces: %+v", po)
	}
}

func cnpSpec(t *testing.T, objs []*unstructured.Unstructured) map[string]any {
	t.Helper()
	spec, _, _ := unstructured.NestedMap(mustFind(t, objs, "CiliumNetworkPolicy", "nomothetes-operator").Object, "spec")
	return spec
}

func TestOperatorNetworkPolicy(t *testing.T) {
	objs := mustRender(t)
	spec := cnpSpec(t, objs)
	sel, _, _ := unstructured.NestedStringMap(spec, "endpointSelector", "matchLabels")
	podLabels := deployment(t, objs).Spec.Template.Labels
	for k, v := range sel {
		if podLabels[k] != v {
			t.Fatalf("CNP selector %s=%s does not match the operator pod labels %v", k, v, podLabels)
		}
	}
	ingress, _, _ := unstructured.NestedSlice(spec, "ingress")
	want := []string{`fromEntities:[kube-apiserver]` + "|8080", `fromEntities:[cluster]` + "|8082", `fromEntities:[host]` + "|8081"}
	var got []string
	for _, r := range ingress {
		m := r.(map[string]any)
		ents, _, _ := unstructured.NestedStringSlice(m, "fromEntities")
		ports, _, _ := unstructured.NestedSlice(m, "toPorts")
		port := ports[0].(map[string]any)["ports"].([]any)[0].(map[string]any)["port"]
		got = append(got, "fromEntities:["+strings.Join(ents, ",")+"]|"+port.(string))
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ingress = %v, want %v", got, want)
	}
	egress, _, _ := unstructured.NestedSlice(spec, "egress")
	if len(egress) != 3 {
		t.Fatalf("egress rules = %d, want 3 (apiserver, DNS, relay)", len(egress))
	}
}

func TestOperatorNetworkPolicyPodSources(t *testing.T) {
	spec := cnpSpec(t, mustRender(t, valuesFiles()["full"]...))
	peers := func(dir, field string) []map[string]any {
		var out []map[string]any
		rs, _, _ := unstructured.NestedSlice(spec, dir)
		for _, r := range rs {
			eps, _, _ := unstructured.NestedSlice(r.(map[string]any), field)
			for _, e := range eps {
				ml, _, _ := unstructured.NestedMap(e.(map[string]any), "matchLabels")
				out = append(out, ml)
			}
		}
		return out
	}
	want := []map[string]any{
		{"k8s:io.kubernetes.pod.namespace": "kube-system", "k8s-app": "konnectivity-agent"},
		{"k8s:io.kubernetes.pod.namespace": "monitoring", "app.kubernetes.io/name": "prometheus"},
	}
	if got := peers("ingress", "fromEndpoints"); !reflect.DeepEqual(got, want) {
		t.Fatalf("ingress pod sources = %v, want %v", got, want)
	}
	relay := map[string]any{"k8s:io.kubernetes.pod.namespace": "cilium", "k8s:k8s-app": "hubble-relay"}
	if got := peers("egress", "toEndpoints"); len(got) != 2 || !reflect.DeepEqual(got[1], relay) {
		t.Fatalf("egress peers = %v, want the relay in namespace cilium last", got)
	}
	b, _ := yaml.Marshal(spec)
	if !strings.Contains(string(b), `port: "4246"`) {
		t.Fatalf("relayPort 4246 not rendered:\n%s", b)
	}
}

// The operator compares the live CNP with this copy (queryApiExposure).
func TestNetworkPolicyCopyMatchesTheCNP(t *testing.T) {
	for name, args := range valuesFiles() {
		objs := mustRender(t, args...)
		cm := mustFind(t, objs, "ConfigMap", "nomothetes-config")
		data, found, _ := unstructured.NestedString(cm.Object, "data", nomoinfo.OperatorNetworkPolicyKey)
		cnp := find(objs, "CiliumNetworkPolicy", nomoinfo.OperatorNetworkPolicyName)
		if name == "minimal" {
			if found || cnp != nil {
				t.Errorf("minimal: networkPolicy.enabled=false must render neither the CNP nor its copy")
			}
			continue
		}
		var copySpec map[string]any
		if err := yaml.Unmarshal([]byte(data), &copySpec); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(copySpec, cnpSpec(t, objs)) {
			t.Errorf("%s: the copy in nomothetes-config differs from the CNP spec", name)
		}
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
NOMO_REQUIRE_HELM=1 go test -count=1 ./test/chart/
```

Expected: `FAIL`, with messages such as `Deployment nomothetes-operator not rendered`, `ClusterRole nomothetes-view not rendered` and `CiliumNetworkPolicy nomothetes-operator not rendered`.

**Step 3: Write the templates.**

`charts/nomothetes/templates/deployment.yaml`:

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: nomothetes-operator
  namespace: {{ .Release.Namespace }}
  labels:
    {{- include "nomothetes.labels" . | nindent 4 }}
spec:
  # One replica with a Recreate rollout: leader election plus, from M1, an RWO volume.
  replicas: 1
  strategy:
    type: Recreate
  selector:
    matchLabels:
      {{- include "nomothetes.selectorLabels" . | nindent 6 }}
  template:
    metadata:
      labels:
        {{- include "nomothetes.labels" . | nindent 8 }}
        app.kubernetes.io/component: operator
      annotations:
        checksum/config: {{ include (print $.Template.BasePath "/configmap-config.yaml") . | sha256sum }}
    spec:
      serviceAccountName: nomothetes-operator
      automountServiceAccountToken: true
      enableServiceLinks: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: operator
          image: {{ include "nomothetes.image" . | quote }}
          imagePullPolicy: {{ .Values.image.pullPolicy }}
          args:
            - --config=/etc/nomothetes/config.yaml
            - --health-probe-bind-address=:8081
            - --metrics-bind-address=:8082
          ports:
            - name: health
              containerPort: 8081
              protocol: TCP
            - name: metrics
              containerPort: 8082
              protocol: TCP
          livenessProbe:
            httpGet:
              path: /healthz
              port: health
            initialDelaySeconds: 15
            periodSeconds: 20
          readinessProbe:
            httpGet:
              path: /readyz
              port: health
            periodSeconds: 10
          resources:
            {{- toYaml .Values.resources | nindent 12 }}
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            runAsNonRoot: true
            capabilities:
              drop: ["ALL"]
            seccompProfile:
              type: RuntimeDefault
          volumeMounts:
            - name: config
              mountPath: /etc/nomothetes
              readOnly: true
            - name: tmp
              mountPath: /tmp
      volumes:
        - name: config
          configMap:
            name: nomothetes-config
        - name: tmp
          emptyDir:
            sizeLimit: 16Mi
```

`charts/nomothetes/templates/rbac-operator.yaml`:

```yaml
# The operator's own permissions (design section 3 "RBAC"). Never Secrets,
# exec, pods/proxy or wildcards. Kind-family write roles are in
# rbac-operator-families.yaml.
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: nomothetes-operator
  labels:
    {{- include "nomothetes.labels" . | nindent 4 }}
rules:
  - apiGroups: ["policy.nomothetes.io"]
    resources: ["managedpolicies", "clustermanagedpolicies"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["policy.nomothetes.io"]
    resources: ["managedpolicies/status", "clustermanagedpolicies/status"]
    verbs: ["get", "update", "patch"]
  - apiGroups: ["policy.nomothetes.io"]
    resources: ["managedpolicies/finalizers", "clustermanagedpolicies/finalizers"]
    verbs: ["update"]
  - apiGroups: ["cilium.io"]
    resources: ["ciliumnetworkpolicies", "ciliumclusterwidenetworkpolicies", "ciliumendpoints"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["networking.k8s.io"]
    resources: ["networkpolicies"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["policy.networking.k8s.io"]
    resources: ["clusternetworkpolicies", "adminnetworkpolicies", "baselineadminnetworkpolicies"]
    verbs: ["get", "list", "watch"]
  - apiGroups: [""]
    resources: ["nodes"]
    verbs: ["get", "list", "watch"]
  - apiGroups: [""]
    resources: ["namespaces"]
    resourceNames: ["kube-system"]
    verbs: ["get"]
  - apiGroups: ["admissionregistration.k8s.io"]
    resources: ["validatingadmissionpolicies", "validatingadmissionpolicybindings"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["", "events.k8s.io"]
    resources: ["events"]
    verbs: ["create", "patch"]
  - apiGroups: ["authorization.k8s.io"]
    resources: ["selfsubjectaccessreviews"]
    verbs: ["create"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: nomothetes-operator
  labels:
    {{- include "nomothetes.labels" . | nindent 4 }}
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: nomothetes-operator
subjects:
  - kind: ServiceAccount
    name: nomothetes-operator
    namespace: {{ .Release.Namespace }}
---
# In the operator namespace: the leader Lease and nomothetes-info.
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: nomothetes-operator
  namespace: {{ .Release.Namespace }}
  labels:
    {{- include "nomothetes.labels" . | nindent 4 }}
rules:
  - apiGroups: ["coordination.k8s.io"]
    resources: ["leases"]
    verbs: ["create"]
  - apiGroups: ["coordination.k8s.io"]
    resources: ["leases"]
    resourceNames: ["nomothetes-operator-leader"]
    verbs: ["get", "update"]
  - apiGroups: [""]
    resources: ["configmaps"]
    resourceNames: ["nomothetes-info"]
    verbs: ["get", "update"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: nomothetes-operator
  namespace: {{ .Release.Namespace }}
  labels:
    {{- include "nomothetes.labels" . | nindent 4 }}
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: nomothetes-operator
subjects:
  - kind: ServiceAccount
    name: nomothetes-operator
    namespace: {{ .Release.Namespace }}
---
# In the Cilium namespace: named objects only, read with an uncached client.
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: nomothetes-operator-cilium
  namespace: {{ .Values.cilium.namespace }}
  labels:
    {{- include "nomothetes.labels" . | nindent 4 }}
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    resourceNames: ["cilium-config"]
    verbs: ["get"]
  - apiGroups: ["apps"]
    resources: ["daemonsets"]
    resourceNames: ["cilium"]
    verbs: ["get"]
  - apiGroups: ["apps"]
    resources: ["deployments"]
    resourceNames: ["cilium-operator"]
    verbs: ["get"]
  - apiGroups: ["coordination.k8s.io"]
    resources: ["leases"]
    resourceNames: ["cilium-operator-resource-lock"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: nomothetes-operator-cilium
  namespace: {{ .Values.cilium.namespace }}
  labels:
    {{- include "nomothetes.labels" . | nindent 4 }}
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: nomothetes-operator-cilium
subjects:
  - kind: ServiceAccount
    name: nomothetes-operator
    namespace: {{ .Release.Namespace }}
```

`charts/nomothetes/templates/rbac-users.yaml`:

```yaml
# User roles (design section 3). None is aggregated into admin, edit or view.
# Bind them yourself; see NOTES.txt.
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: nomothetes-view
  labels:
    {{- include "nomothetes.labels" . | nindent 4 }}
rules:
  - apiGroups: ["policy.nomothetes.io"]
    resources: ["managedpolicies", "clustermanagedpolicies"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["cilium.io"]
    resources: ["ciliumendpoints", "ciliumnetworkpolicies", "ciliumclusterwidenetworkpolicies"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["networking.k8s.io"]
    resources: ["networkpolicies"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["policy.networking.k8s.io"]
    resources: ["clusternetworkpolicies", "adminnetworkpolicies", "baselineadminnetworkpolicies"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["gateway.networking.k8s.io"]
    resources: ["gatewayclasses", "gateways", "httproutes", "grpcroutes", "tcproutes", "tlsroutes", "referencegrants"]
    verbs: ["get", "list", "watch"]
  - apiGroups: [""]
    resources: ["namespaces"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["kustomize.toolkit.fluxcd.io"]
    resources: ["kustomizations"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["argoproj.io"]
    resources: ["applications"]
    verbs: ["get", "list", "watch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: nomothetes-view-info
  namespace: {{ .Release.Namespace }}
  labels:
    {{- include "nomothetes.labels" . | nindent 4 }}
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    resourceNames: ["nomothetes-info"]
    verbs: ["get"]
  - apiGroups: ["coordination.k8s.io"]
    resources: ["leases"]
    resourceNames: ["nomothetes-operator-leader"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: nomothetes-telemetry
  namespace: {{ .Release.Namespace }}
  labels:
    {{- include "nomothetes.labels" . | nindent 4 }}
rules:
  # ProxyGet("", "nomothetes", "http", ...) asks for exactly this name.
  - apiGroups: [""]
    resources: ["services/proxy"]
    resourceNames: ["nomothetes:http"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: nomothetes-edit
  labels:
    {{- include "nomothetes.labels" . | nindent 4 }}
rules:
  - apiGroups: ["policy.nomothetes.io"]
    resources: ["managedpolicies"]
    verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: nomothetes-cluster-edit
  labels:
    {{- include "nomothetes.labels" . | nindent 4 }}
rules:
  - apiGroups: ["policy.nomothetes.io"]
    resources: ["clustermanagedpolicies"]
    verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: nomothetes-protected-override
  labels:
    {{- include "nomothetes.labels" . | nindent 4 }}
rules:
  # A virtual resource: the authorizer VAP checks `use` on it, by namespace
  # name for a ManagedPolicy and without a name for a ClusterManagedPolicy.
  - apiGroups: ["policy.nomothetes.io"]
    resources: ["protectednamespaces"]
    verbs: ["use"]
    {{- with .Values.rbac.protectedOverrideNamespaces }}
    resourceNames: {{ toJson . }}
    {{- end }}
```

`charts/nomothetes/templates/networkpolicy.yaml`:

```yaml
{{- if .Values.networkPolicy.enabled }}
# The operator's own policy (design section 5). Its name and spec must match
# the copy in nomothetes-config, or nomothetes-info reports
# queryApiExposure: Unrestricted.
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: nomothetes-operator
  namespace: {{ .Release.Namespace }}
  labels:
    {{- include "nomothetes.labels" . | nindent 4 }}
spec:
  {{- include "nomothetes.operatorNetworkPolicySpec" . | nindent 2 }}
{{- end }}
```

**Step 4: Run the tests and watch them pass.**

```bash
helm lint --strict charts/nomothetes --namespace nomothetes-system
NOMO_REQUIRE_HELM=1 go test -count=1 ./test/chart/
helm template nomothetes charts/nomothetes --namespace nomothetes-system | grep -E '^kind:' | sort | uniq -c
```

Expected: lint passes as before; `ok  	github.com/nomothetes/nomothetes/test/chart`; the kind counts are:

```text
   1 kind: CiliumNetworkPolicy
   6 kind: ClusterRole
   2 kind: ClusterRoleBinding
   2 kind: ConfigMap
   2 kind: CustomResourceDefinition
   1 kind: Deployment
   4 kind: Role
   2 kind: RoleBinding
   1 kind: ServiceAccount
   3 kind: ValidatingAdmissionPolicy
   3 kind: ValidatingAdmissionPolicyBinding
```

**Step 5: Commit.**

```bash
gofmt -l test/chart/objects_test.go
git add charts/nomothetes/templates/deployment.yaml charts/nomothetes/templates/rbac-operator.yaml charts/nomothetes/templates/rbac-users.yaml charts/nomothetes/templates/networkpolicy.yaml test/chart/objects_test.go
git commit -F - <<'EOF'
feat(chart): add the operator Deployment, RBAC, user roles and CNP

A hardened single-replica Recreate Deployment; operator roles without
Secrets, exec, pods/proxy or wildcards; six user roles, none aggregated;
and the operator's own CiliumNetworkPolicy with a copy in
nomothetes-config for the queryApiExposure check.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.04-T15: Every chart value is read and described

Design §11 and §15 #27: a check that every chart value is read; unread values fail CI. Three tests:
- `TestEveryValueIsRead`: every leaf of `values.yaml` (a list is a leaf; `resources` is passed whole) appears as `.Values.<path>` in some template.
- `TestEveryReadValueExists`: every `.Values.<path>` in a template exists in `values.yaml`, so a typo cannot silently read nothing.
- `TestSchemaDescribesEveryValue`: every leaf is a property in `values.schema.json`, whose objects reject unknown keys.

**Files:**
- Test: `test/chart/values_read_test.go`
- Modify: `Makefile` (append the `chart-test` target)

**Step 1: Write the tests.**

`test/chart/values_read_test.go`:

```go
package chart

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// valueLeaves returns the dotted path of every leaf in values.yaml. A list is
// a leaf, and so is every key under an opaque map (resources is passed to
// the Deployment whole).
func valueLeaves(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(chartDir, "values.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var values map[string]any
	if err := yaml.Unmarshal(data, &values); err != nil {
		t.Fatal(err)
	}
	opaque := map[string]bool{"resources": true}
	var out []string
	var walk func(prefix string, m map[string]any)
	walk = func(prefix string, m map[string]any) {
		for k, v := range m {
			p := k
			if prefix != "" {
				p = prefix + "." + k
			}
			if sub, ok := v.(map[string]any); ok && !opaque[p] {
				walk(p, sub)
				continue
			}
			out = append(out, p)
		}
	}
	walk("", values)
	sort.Strings(out)
	return out
}

func templateText(t *testing.T) string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(chartDir, "templates", "*"))
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(data)
	}
	return b.String()
}

// Design §15 #27: every chart value is read; unread ones fail CI.
func TestEveryValueIsRead(t *testing.T) {
	text := templateText(t)
	for _, leaf := range valueLeaves(t) {
		re := regexp.MustCompile(`\.Values\.` + regexp.QuoteMeta(leaf) + `\b`)
		if !re.MatchString(text) {
			t.Errorf("value %s is not read by any template", leaf)
		}
	}
}

func TestEveryReadValueExists(t *testing.T) {
	leaves := valueLeaves(t)
	refs := regexp.MustCompile(`\.Values\.([A-Za-z0-9_.]+)`).FindAllStringSubmatch(templateText(t), -1)
	for _, r := range refs {
		path := strings.TrimSuffix(r[1], ".")
		ok := slices.ContainsFunc(leaves, func(l string) bool { return l == path || strings.HasPrefix(l, path+".") })
		if !ok {
			t.Errorf("templates read .Values.%s, which values.yaml does not define", path)
		}
	}
}

// Every value is described by the schema, which rejects unknown keys.
func TestSchemaDescribesEveryValue(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(chartDir, "values.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := yaml.Unmarshal(data, &schema); err != nil {
		t.Fatal(err)
	}
	for _, leaf := range valueLeaves(t) {
		node := schema
		for _, part := range strings.Split(leaf, ".") {
			props, _ := node["properties"].(map[string]any)
			next, ok := props[part].(map[string]any)
			if !ok {
				t.Errorf("values.schema.json does not describe %s", leaf)
				break
			}
			node = next
		}
	}
}
```

**Step 2: Run them.** All templates exist now, so they pass.

```bash
NOMO_REQUIRE_HELM=1 go test -count=1 -run 'Value' -v ./test/chart/ | grep -E '^(--- |ok|FAIL)'
```

Expected: `--- PASS` for `TestEveryValueIsRead`, `TestEveryReadValueExists` and `TestSchemaDescribesEveryValue`, then `ok`.

**Step 3: Prove they bite.** Add an unread value and watch two tests fail:

```bash
printf '\ndebug: false\n' >> charts/nomothetes/values.yaml
NOMO_REQUIRE_HELM=1 go test -count=1 -run 'TestEveryValueIsRead|TestSchemaDescribesEveryValue' ./test/chart/
git checkout -- charts/nomothetes/values.yaml
```

Expected: `value debug is not read by any template`, `values.schema.json does not describe debug` and `FAIL`. After `git checkout` the file is restored.

**Step 4: Add the Make target.** Append to the end of `Makefile`:

```makefile

.PHONY: chart-test
chart-test: ## helm lint plus the chart tests (needs helm 3.19+ on PATH).
	helm lint --strict charts/nomothetes --namespace nomothetes-system
	NOMO_REQUIRE_HELM=1 go test -count=1 ./test/chart/ ./internal/chartgen/
```

```bash
make chart-test
```

Expected: the lint lines, then `ok  	github.com/nomothetes/nomothetes/test/chart` and `ok  	github.com/nomothetes/nomothetes/internal/chartgen`.

**Step 5: Commit.**

```bash
gofmt -l test/chart/values_read_test.go
git add test/chart/values_read_test.go Makefile
git commit -F - <<'EOF'
test(chart): fail when a chart value is unread or undescribed

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.04-T16: Rendered RBAC and Pod Security in envtest

Static checks cannot prove what RBAC actually grants. This suite applies the rendered ServiceAccount, Roles, ClusterRoles and bindings to an envtest API server and asks it with SubjectAccessReviews: the operator can write CNPs but not patch them, can update `nomothetes-info` but no other ConfigMap, can read `cilium-config` by name but not list ConfigMaps, and can never read Secrets, exec or proxy to pods; the telemetry user can proxy only to `nomothetes:http`. It then creates the rendered pod in a namespace that enforces the restricted Pod Security Standard. envtest runs the PodSecurity admission plugin, and a control case (privilege escalation allowed) proves it enforces.

Tests share one API server, so `applyRBAC` overwrites objects an earlier render created. Without that, the default render's unrestricted override role would survive into the full-values case.

**Files:**
- Test: `test/chart/chart_envtest_test.go`

**Step 1: Write the suite.**

`test/chart/chart_envtest_test.go`:

```go
//go:build envtest

package chart

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

var k8s client.Client

func TestMain(m *testing.M) {
	env := &envtest.Environment{}
	cfg, err := env.Start()
	if err != nil {
		fmt.Fprintln(os.Stderr, "envtest start:", err)
		os.Exit(1)
	}
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	k8s, err = client.New(cfg, client.Options{Scheme: s})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	code := m.Run()
	_ = env.Stop()
	os.Exit(code)
}

// applyRBAC creates or replaces the rendered ServiceAccount and RBAC
// objects. Tests share one API server, so an earlier render's objects must
// be overwritten, not kept.
func applyRBAC(t *testing.T, objs []*unstructured.Unstructured) {
	t.Helper()
	ctx := context.Background()
	for _, ns := range []string{namespace, "cilium", "shop"} {
		err := k8s.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})
		if err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatal(err)
		}
	}
	for _, o := range objs {
		switch o.GetKind() {
		case "ServiceAccount", "ClusterRole", "ClusterRoleBinding", "Role", "RoleBinding":
		default:
			continue
		}
		obj := o.DeepCopy()
		err := k8s.Create(ctx, obj)
		if apierrors.IsAlreadyExists(err) {
			live := &unstructured.Unstructured{}
			live.SetGroupVersionKind(obj.GroupVersionKind())
			if err = k8s.Get(ctx, client.ObjectKeyFromObject(obj), live); err == nil {
				obj.SetResourceVersion(live.GetResourceVersion())
				err = k8s.Update(ctx, obj)
			}
		}
		if err != nil {
			t.Fatalf("%s %s: %v", o.GetKind(), o.GetName(), err)
		}
	}
}

type sarCase struct {
	user                                 string
	verb, group, resource, sub, ns, name string
	want                                 bool
}

func checkSAR(t *testing.T, c sarCase) {
	t.Helper()
	sar := &authorizationv1.SubjectAccessReview{Spec: authorizationv1.SubjectAccessReviewSpec{
		User: c.user,
		ResourceAttributes: &authorizationv1.ResourceAttributes{
			Verb: c.verb, Group: c.group, Resource: c.resource, Subresource: c.sub, Namespace: c.ns, Name: c.name,
		},
	}}
	if strings.HasPrefix(c.user, "system:serviceaccount:") {
		parts := strings.Split(c.user, ":")
		sar.Spec.Groups = []string{"system:serviceaccounts", "system:serviceaccounts:" + parts[2], "system:authenticated"}
	}
	if err := k8s.Create(context.Background(), sar); err != nil {
		t.Fatal(err)
	}
	if sar.Status.Allowed != c.want {
		t.Errorf("%s %s %s/%s/%s ns=%q name=%q: allowed=%v, want %v", c.user, c.verb, c.group, c.resource, c.sub, c.ns, c.name, sar.Status.Allowed, c.want)
	}
}

const operatorSA = "system:serviceaccount:nomothetes-system:nomothetes-operator"

func TestRenderedOperatorRBAC(t *testing.T) {
	applyRBAC(t, mustRender(t))
	for _, c := range []sarCase{
		{operatorSA, "create", "cilium.io", "ciliumnetworkpolicies", "", "shop", "", true},
		{operatorSA, "update", "cilium.io", "ciliumnetworkpolicies", "", "shop", "web", true},
		{operatorSA, "patch", "cilium.io", "ciliumnetworkpolicies", "", "shop", "web", false},
		{operatorSA, "create", "cilium.io", "ciliumclusterwidenetworkpolicies", "", "", "", false}, // opt-in family
		{operatorSA, "update", "policy.nomothetes.io", "managedpolicies", "status", "shop", "web", true},
		{operatorSA, "update", "policy.nomothetes.io", "managedpolicies", "", "shop", "web", false},
		{operatorSA, "watch", "admissionregistration.k8s.io", "validatingadmissionpolicies", "", "", "", true},
		{operatorSA, "watch", "admissionregistration.k8s.io", "validatingadmissionpolicybindings", "", "", "", true},
		{operatorSA, "update", "", "configmaps", "", namespace, "nomothetes-info", true},
		{operatorSA, "update", "", "configmaps", "", namespace, "nomothetes-config", false},
		{operatorSA, "get", "", "configmaps", "", "kube-system", "cilium-config", true},
		{operatorSA, "list", "", "configmaps", "", "kube-system", "", false},
		{operatorSA, "get", "coordination.k8s.io", "leases", "", "kube-system", "cilium-operator-resource-lock", true},
		{operatorSA, "update", "coordination.k8s.io", "leases", "", namespace, "nomothetes-operator-leader", true},
		{operatorSA, "get", "", "namespaces", "", "", "kube-system", true},
		{operatorSA, "get", "", "secrets", "", namespace, "", false},
		{operatorSA, "create", "", "pods", "exec", "kube-system", "cilium-x", false},
		{operatorSA, "get", "", "pods", "proxy", "kube-system", "cilium-x", false},
		{operatorSA, "list", "", "pods", "", "", "", false},
	} {
		checkSAR(t, c)
	}
}

func TestRenderedOptInFamilyRBAC(t *testing.T) {
	applyRBAC(t, mustRender(t, valuesFiles()["full"]...))
	checkSAR(t, sarCase{operatorSA, "create", "cilium.io", "ciliumclusterwidenetworkpolicies", "", "", "", true})
	checkSAR(t, sarCase{operatorSA, "get", "", "configmaps", "", "cilium", "cilium-config", true})
}

func TestRenderedUserRoles(t *testing.T) {
	objs := mustRender(t, valuesFiles()["full"]...)
	applyRBAC(t, objs)
	ctx := context.Background()
	bind := []client.Object{
		&unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
			"metadata": map[string]any{"name": "tel", "namespace": namespace},
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "nomothetes-telemetry"},
			"subjects": []any{map[string]any{"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "tess"}},
		}},
		&unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
			"metadata": map[string]any{"name": "view"},
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "nomothetes-view"},
			"subjects": []any{map[string]any{"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "vic"}},
		}},
		&unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
			"metadata": map[string]any{"name": "override"},
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "nomothetes-protected-override"},
			"subjects": []any{map[string]any{"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "pam"}},
		}},
	}
	for _, b := range bind {
		if err := k8s.Create(ctx, b); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []sarCase{
		// ProxyGet("", "nomothetes", "http", ...) requests exactly this name.
		{"tess", "get", "", "services", "proxy", namespace, "nomothetes:http", true},
		{"tess", "get", "", "services", "proxy", namespace, "http:nomothetes:http", false},
		{"tess", "create", "", "services", "proxy", namespace, "nomothetes:http", false},
		{"vic", "list", "cilium.io", "ciliumendpoints", "", "", "", true},
		{"vic", "list", "policy.nomothetes.io", "managedpolicies", "", "", "", true},
		{"vic", "list", "", "pods", "", "", "", false},
		{"vic", "get", "", "secrets", "", namespace, "", false},
		{"pam", "use", "policy.nomothetes.io", "protectednamespaces", "", "", "kube-system", true},
		{"pam", "use", "policy.nomothetes.io", "protectednamespaces", "", "", "payments", false},
		{"pam", "use", "policy.nomothetes.io", "protectednamespaces", "", "", "", false},
	} {
		checkSAR(t, c)
	}
}

// The rendered pod passes the restricted Pod Security Standard, which
// envtest's API server enforces through the PodSecurity admission plugin.
func TestDeploymentPassesRestrictedPodSecurity(t *testing.T) {
	ctx := context.Background()
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "pss-restricted", Labels: map[string]string{
		"pod-security.kubernetes.io/enforce":         "restricted",
		"pod-security.kubernetes.io/enforce-version": "latest",
	}}}
	if err := k8s.Create(ctx, ns); err != nil {
		t.Fatal(err)
	}
	tmpl := deployment(t, mustRender(t)).Spec.Template
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "operator", Namespace: ns.Name, Labels: tmpl.Labels}, Spec: tmpl.Spec}
	if err := k8s.Create(ctx, pod.DeepCopy()); err != nil {
		t.Fatalf("the operator pod must pass restricted Pod Security: %v", err)
	}
	// Control: the same pod with privilege escalation allowed is refused,
	// which proves the plugin is enforcing.
	bad := pod.DeepCopy()
	bad.Name = "operator-bad"
	yes := true
	bad.Spec.Containers[0].SecurityContext.AllowPrivilegeEscalation = &yes
	if err := k8s.Create(ctx, bad); err == nil || !strings.Contains(err.Error(), "violates PodSecurity") {
		t.Fatalf("expected a PodSecurity violation, got %v", err)
	}
}
```

**Step 2: Run it on every version.**

```bash
for v in 1.33.0 1.36.2 1.37.0; do
  NOMO_REQUIRE_HELM=1 KUBEBUILDER_ASSETS="$(bin/setup-envtest-v0.25.3 use $v --bin-dir "$PWD/bin/k8s" -i -p path)" \
    go test -tags envtest -count=1 ./test/chart/
done
```

Expected: three times `ok  	github.com/nomothetes/nomothetes/test/chart`. The envtest build also runs the plain chart tests of T13 to T15. The 1.33.0 run is the floor: the rendered RBAC and the restricted Pod Security check hold on the oldest supported API server.

**Step 3: Commit.**

```bash
gofmt -l test/chart/chart_envtest_test.go
git add test/chart/chart_envtest_test.go
git commit -F - <<'EOF'
test(chart): check rendered RBAC and Pod Security in envtest

SubjectAccessReviews prove the operator's grants and refusals and the
user roles; the operator pod passes the restricted Pod Security Standard.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.04-T17: The operator image

DESIGN DEVIATION (addition): the work-package table has no task for an image, but the chart runs one and the kind e2e (M0.09) loads one. This is the minimal distroless image the Deployment's security context expects: a static binary, run as UID 65532 (the distroless `nonroot` user), with no shell. Release images (M2, goreleaser, cosign) replace the build, not the shape. Base images are pinned by digest (read from the registries on 2026-12-01); bump them in a dedicated commit.

`.dockerignore` sends only `go.mod`, `go.sum`, `api/`, `cmd/` and `internal/` to the builder, so `bin/` (several hundred MB of envtest binaries) and anything private never enter the build context.

The image was **not** built while writing the plan (no Docker daemon). The build stage's Go command was checked outside Docker: with only `go.mod`, `go.sum`, `api/`, `cmd/` and `internal/` present, `CGO_ENABLED=0 GOOS=linux GOARCH=amd64` (and `arm64`) `go build -trimpath ./cmd/operator` with the ldflags below gives a static binary. The `arm64` build was checked again on 2026-12-03 against the patched foundation. If the image build fails, fix the Dockerfile, not the chart.

The image is built for the daemon's own platform: the build stage runs on `$BUILDPLATFORM` and cross-compiles to `$TARGETARCH`. On an arm64 Docker host, such as an Apple Silicon workstation (the k3s floor host is arm64; design §16.3 item 1), `make docker-build` therefore gives an arm64 image without Go on the host. Elsewhere, `docker buildx build --platform linux/arm64` gives one. Loading it into the floor host's k3s, whose containerd is not Docker's, is M0.09's job. The Makefile target stays single-platform; release images are multi-arch from M2.

**Files:**
- Create: `Dockerfile`, `.dockerignore`
- Modify: `Makefile` (append the `docker-build` target)

**Step 1: Write the files.**

`Dockerfile`:

```dockerfile
# syntax=docker/dockerfile:1
# The operator image: one static binary on distroless, run as UID 65532.
# Base images are pinned by digest; bump them in a dedicated commit.
FROM --platform=$BUILDPLATFORM golang:1.27.4-trixie@sha256:0265811751813d84b20ece57dc7af6c2f9832595c5e8dc3d138f05aca9f9bf28 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY api/ api/
COPY cmd/ cmd/
COPY internal/ internal/
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=unknown
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
    -ldflags "-s -w -X github.com/nomothetes/nomothetes/internal/version.version=${VERSION} -X github.com/nomothetes/nomothetes/internal/version.commit=${COMMIT}" \
    -o /out/nomothetes-operator ./cmd/operator

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/nomothetes-operator /nomothetes-operator
USER 65532:65532
ENTRYPOINT ["/nomothetes-operator"]
```

`.dockerignore`:

```text
# Only go.mod, go.sum, api/, cmd/ and internal/ are needed to build the operator.
*
!go.mod
!go.sum
!api/
!cmd/
!internal/
```

**Step 2: Add the Make target.** Append to the end of `Makefile`:

```makefile

.PHONY: docker-build
docker-build: ## Build the operator image as $(IMG).
	docker build -t $(IMG) --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) .
```

**Step 3: Build and inspect the image.**

```bash
make docker-build
docker image inspect ghcr.io/nomothetes/nomothetes-operator:dev --format '{{.Config.User}} {{json .Config.Entrypoint}}'
```

Expected: the build ends with `naming to ghcr.io/nomothetes/nomothetes-operator:dev`; the inspect prints `65532:65532 ["/nomothetes-operator"]`.

**Step 4: Commit.**

```bash
git add Dockerfile .dockerignore Makefile
git commit -F - <<'EOF'
build: add the distroless operator image

A static nomothetes-operator on distroless static-debian13:nonroot,
UID 65532, with base images pinned by digest.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.04-T18: Register the publisher in the operator

M0.03 owns `cmd/operator/main.go` (M0.03-T14). To keep the edit to its file to one call, the wiring lives in a new file, `cmd/operator/info.go`. It adapts two things to the publisher: the admission guard, and M0.03's `controller.CiliumFacts` (M0.03-T3), the same Cilium facts the reconciler acts on. A disabled validator is reported as `validateNetworkPolicy: "false"`, because `--validate-network-policy=false` in the cilium-operator args has no cilium-config key. Building a manager with `ctrl.NewManager` contacts no API server, so the test runs offline. M0.03's `controller.NewManager` runs discovery, so the test does not use it.

**Files:**
- Create: `cmd/operator/info.go`
- Modify: `cmd/operator/main.go` (one call, owned by M0.03)
- Test: `cmd/operator/info_test.go`

**Step 1: Write the failing test.**

`cmd/operator/info_test.go`:

```go
package main

import (
	"context"
	"errors"
	"testing"

	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/nomothetes/nomothetes/internal/admission"
	"github.com/nomothetes/nomothetes/internal/controller"
	"github.com/nomothetes/nomothetes/internal/nomoinfo"
	"github.com/nomothetes/nomothetes/internal/opconfig"
)

// Building a manager with ctrl.NewManager does not contact the API server,
// so this runs offline. (controller.NewManager runs discovery, so it is not
// used here.)
func TestAddInfoPublisher(t *testing.T) {
	mgr, err := ctrl.NewManager(&rest.Config{Host: "https://127.0.0.1:1"}, ctrl.Options{
		Metrics:                metricsserver.Options{BindAddress: "0"},
		HealthProbeBindAddress: "0",
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := opconfig.Default()
	if err := addInfoPublisher(mgr, cfg, opconfig.DefaultPath, admission.NewGuard(mgr.GetClient(), cfg)); err != nil {
		t.Fatal(err)
	}
}

func TestCiliumInfo(t *testing.T) {
	ctx := context.Background()
	facts := controller.Facts{
		Cilium:            nomoinfo.Cilium{Version: "1.20.5", Namespace: "kube-system", OperatorLeaseHeld: true},
		ValidatorDisabled: true, // from the cilium-operator args; cilium-config has no key
	}
	got, err := ciliumInfo(controller.FactsFunc(func(context.Context) (controller.Facts, error) { return facts, nil }))(ctx)
	if err != nil || got.Version != "1.20.5" || !got.OperatorLeaseHeld || got.Config.ValidateNetworkPolicy != "false" {
		t.Fatalf("ciliumInfo = %+v, %v", got, err)
	}

	// A read error is passed on together with the conservative facts.
	boom := errors.New("boom")
	conservative := controller.Facts{Cilium: nomoinfo.Cilium{Version: "unknown", Namespace: "kube-system"}}
	got, err = ciliumInfo(controller.FactsFunc(func(context.Context) (controller.Facts, error) { return conservative, boom }))(ctx)
	if !errors.Is(err, boom) || got.Version != "unknown" || got.Config.ValidateNetworkPolicy != "" {
		t.Fatalf("ciliumInfo on error = %+v, %v", got, err)
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./cmd/operator/
```

Expected: a build failure, `undefined: addInfoPublisher` and `undefined: ciliumInfo`.

**Step 3: Write the helper.**

`cmd/operator/info.go`:

```go
package main

import (
	"context"
	"path/filepath"
	"time"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	"github.com/nomothetes/nomothetes/internal/admission"
	"github.com/nomothetes/nomothetes/internal/controller"
	"github.com/nomothetes/nomothetes/internal/nomoinfo"
	"github.com/nomothetes/nomothetes/internal/opconfig"
	"github.com/nomothetes/nomothetes/internal/version"
)

// ciliumFactsTTL matches the reconciler's own cache of the same facts
// (controller.Setup), so both see the cluster the same way.
const ciliumFactsTTL = 15 * time.Second

// addInfoPublisher registers the nomothetes-info publisher (M0.04) with mgr.
// It runs on the leader only and writes at most once a minute. configPath is
// the --config value; the chart mounts the whole nomothetes-config ConfigMap
// in that directory, including nomoinfo.OperatorNetworkPolicyKey.
func addInfoPublisher(mgr manager.Manager, cfg *opconfig.Config, configPath string, guard admission.Guard) error {
	facts := controller.NewCiliumFacts(mgr.GetAPIReader(), cfg.Cilium.Namespace, ciliumFactsTTL)
	return mgr.Add(nomoinfo.NewPublisher(nomoinfo.PublisherOptions{
		Client:                    mgr.GetClient(),
		Reader:                    mgr.GetAPIReader(),
		Mapper:                    mgr.GetRESTMapper(),
		Config:                    cfg,
		Guard:                     guardInfo(guard),
		Cilium:                    ciliumInfo(facts),
		OperatorVersion:           version.Get().Version,
		ExpectedNetworkPolicyPath: filepath.Join(filepath.Dir(configPath), nomoinfo.OperatorNetworkPolicyKey),
		Log:                       ctrl.Log.WithName("nomothetes-info"),
	}))
}

// guardInfo adapts the admission guard to the publisher.
func guardInfo(g admission.Guard) nomoinfo.GuardFunc {
	return func(ctx context.Context) (nomoinfo.Guard, error) {
		r, err := g.Check(ctx)
		if err != nil {
			return nomoinfo.Guard{}, err
		}
		return r.Info(), nil
	}
}

// ciliumInfo adapts M0.03's Cilium facts, the ones the reconciler acts on,
// to the publisher. --validate-network-policy=false in the cilium-operator
// args has no cilium-config key, so a disabled validator is reported as
// validateNetworkPolicy "false" whatever cilium-config says.
func ciliumInfo(src controller.FactsSource) nomoinfo.CiliumFunc {
	return func(ctx context.Context) (nomoinfo.Cilium, error) {
		f, err := src.Facts(ctx)
		c := f.Cilium
		if f.ValidatorDisabled {
			c.Config.ValidateNetworkPolicy = "false"
		}
		return c, err
	}
}
```

**Step 4: Run it and watch it pass.**

```bash
go mod tidy
go test ./cmd/operator/
```

Expected: `ok  	github.com/nomothetes/nomothetes/cmd/operator` (M0.03's `main_test.go` runs too). `go mod tidy` changes nothing, because M0.03 already builds a manager.

**Step 5: Call it from `main.go`.** Open `cmd/operator/main.go`. M0.03-T14's `run` function names the manager `mgr`, the configuration `cfg`, the guard `guard`, the `--config` flag `configPath` (a `*string`) and the setup logger `logger`, and returns 1 on every setup error. Insert this block after the `mgr.AddReadyzCheck` block and before the `logger.Info("starting", ...)` line:

```go
	if err := addInfoPublisher(mgr, cfg, *configPath, guard); err != nil {
		logger.Error(err, "adding the nomothetes-info publisher failed")
		return 1
	}
```

`configPath` is a pointer, so it is dereferenced; passing it as is does not compile.

**Step 6: Build.**

```bash
go build ./cmd/operator
go vet ./cmd/operator
go test ./cmd/operator/
make build
```

Expected: no output from the first two; `ok  	github.com/nomothetes/nomothetes/cmd/operator`; `make build` writes `bin/nomo` and `bin/nomothetes-operator`.

**Step 7: Commit.**

```bash
gofmt -l cmd/operator/info.go cmd/operator/info_test.go cmd/operator/main.go
git add cmd/operator/info.go cmd/operator/info_test.go cmd/operator/main.go go.mod go.sum
git commit -F - <<'EOF'
feat(operator): register the nomothetes-info publisher

The publisher reuses the reconciler's Cilium facts and admission guard.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.04-T19: Final verification

Nothing new is written unless a check fails. Fix a failure in the task that owns the file and commit it as `fix(<scope>): ...`.

**Step 1: Formatting and lint.**

```bash
make fmt-check
make lint
```

Expected: `fmt-check` prints nothing; `lint` ends with `0 issues.` (One `//nolint:staticcheck` comment in `authorizer_envtest_test.go` marks the deliberate use of the deprecated `OrphanDependents` field.)

**Step 2: Unit and chart tests.**

```bash
NOMO_REQUIRE_HELM=1 make test
```

Expected: every package `ok`, including `internal/admission`, `internal/chartgen`, `internal/nomoinfo`, `cmd/operator` and `test/chart`.

**Step 3: envtest on the whole matrix.**

```bash
NOMO_REQUIRE_HELM=1 make envtest-matrix
```

Expected: three passes, on 1.33.0, 1.36.2 and 1.37.0 (the Makefile's `ENVTEST_K8S_VERSIONS`); each includes `ok` for `api/v1alpha1`, `internal/admission`, `internal/render` (M0.01's desired-hash suite) and `test/chart`, plus M0.03's operator suites. Checked on 2026-12-03 with the patched foundation, this plan's code and M0.03's suites: every package `ok` on all three.

**Step 4: Generated files are current.**

```bash
make verify-generated
make chart
git status --short charts config api
```

Expected: `verify-generated` exits 0; after `make chart`, `git status` prints nothing.

**Step 5: Dependency versions.**

```bash
go list -m k8s.io/api k8s.io/apimachinery k8s.io/client-go k8s.io/apiextensions-apiserver sigs.k8s.io/controller-runtime github.com/go-logr/logr
```

Expected:

```text
k8s.io/api v0.37.3
k8s.io/apimachinery v0.37.3
k8s.io/client-go v0.37.3
k8s.io/apiextensions-apiserver v0.37.3
sigs.k8s.io/controller-runtime v0.25.3
github.com/go-logr/logr v1.4.3
```

**Step 6: The stubs are gone, and the chart installs nowhere else and on nothing older than the floor.**

```bash
ls internal/admission/stub.go 2>&1
helm template nomothetes charts/nomothetes --namespace default 2>&1 | grep -o 'install the nomothetes chart in namespace nomothetes-system'
helm template nomothetes charts/nomothetes --namespace nomothetes-system --kube-version v1.32.9 2>&1 | grep -o 'chart requires kubeVersion: >=1.33.0-0'
```

Expected: `ls` reports that `internal/admission/stub.go` does not exist (`No such file or directory`); the second and third commands each print their quoted message once.

## Done when

- [ ] `make fmt-check` prints nothing and `make lint` reports `0 issues.`
- [ ] `NOMO_REQUIRE_HELM=1 make test` passes for every package; `make chart-test` passes.
- [ ] `NOMO_REQUIRE_HELM=1 make envtest-matrix` passes on 1.33.0 (the floor), 1.36.2 and 1.37.0, including every case of `internal/admission` (authorizer, children-guard, crd-guard, live guard) and `test/chart` (RBAC SubjectAccessReviews, restricted Pod Security).
- [ ] The chart requires Kubernetes 1.33: `kubeVersion` is `>=1.33.0-0` and equals `version.ChartKubeVersion` (`TestChartKubeVersionIsTheFloor`), and Helm refuses v1.32 while rendering v1.33.0, `v1.33.13+k3s2` and `v1.33.5-eks-3025e55` (`TestChartRefusesClustersBelowTheFloor`). `grep -rn '1\.30' charts Makefile` prints nothing.
- [ ] The authorizer suite writes `policy.nomothetes.io/consents` only in the bound form (`findings.FormatConsentAnnotation`), and no VAP expression mentions `consents` (`grep -c consents internal/admission/policies.go` prints `0`).
- [ ] The two "prove the suite bites" mutations (T6, T7), the floor mutation (T13) and the unread-value mutation (T15) failed as described, and the files were restored.
- [ ] `TestRenderedVAPsMatchTheOperator` passes for the default, full and minimal values: the chart and the guard agree.
- [ ] `make chart` leaves no diff; `internal/admission/stub.go` and `stub_test.go` are deleted.
- [ ] `helm lint --strict` passes; every rendered document decodes strictly (no duplicate keys); the schema rejects `cluster`, `all`, `world`, `world-ipv4` and `world-ipv6` in `apiSources`; every value is read and described.
- [ ] No operator role grants Secrets, `pods`, `pods/exec`, `pods/proxy`, `services/proxy` or a wildcard; the cluster-scoped family is bound only when enabled; no user role is aggregated.
- [ ] `nomothetes-info` is published by the leader with `queryApiExposure` and M0.03's Cilium facts, and the chart creates it without data.
- [ ] `make docker-build` produces an image whose user is `65532:65532`.
- [ ] `cmd/operator/main.go` calls `addInfoPublisher`; `make build` succeeds.
- [ ] The CONTRACT CHANGE of T9 is its own `refactor(contract): ...` commit.
- [ ] N−1 skew holds: `grep -c 'DisallowUnknownFields()' internal/nomoinfo/nomoinfo.go` prints `0`, and M0.01's `TestFromConfigMapIgnoresUnknownFields` and T9's `TestExposureNextToUnknownFields` pass.
- [ ] Every commit message ends with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Notes for other work packages

- **M0.03 (operator, already written):** its plan meets every expectation of this one, and a change there must keep them: the flags `--config`, `--health-probe-bind-address` and `--metrics-bind-address`; `/healthz` and `/readyz`; writes only to the status subresource of MPs and CMPs (the authorizer applies `applied-by` to any main-resource write); reads of `cilium-config`, the DaemonSet, the Deployment and the cilium-operator Lease with `mgr.GetAPIReader()` (the Role grants get by name only); adoption of the primary child's identity only (the VAP checks rights on that identity only), with the protected label copied when the namespace is protected; the protected label on children in protected namespaces; watches on VAPs and bindings; updates that keep one controller ownerReference with the same uid. `controller.CiliumFacts` is also what nomothetes-info publishes (T18), so it must keep reading only those named objects.
- **M0.07 (CLI):** `plan` may dry-run rendered children with a human credential, because the children-guard skips dry runs; the MP dry-run must still carry `applied-by` equal to the planner's SelfSubjectReview username, because the authorizer runs on dry runs. `doctor` should report `queryApiExposure`, `Guard`, `operatorLeaseHeld` and `validateNetworkPolicy` from nomothetes-info, list non-admin subjects that can write VAPs or bindings (no VAP protects them), and flag RoleBindings in `nomothetes-system` that grant edit, admin or Secret read. `uninstall --keep-enforcing` must orphan-delete with `propagationPolicy: Orphan` and annotate the CRDs `allow-delete` before deleting them.
- **M0.09 (CI and kind):** run `make chart-test` and `make envtest-matrix` with `NOMO_REQUIRE_HELM=1`; the envtest jobs are 1.33.0, 1.36.2 and 1.37.0. Build the image with `make docker-build` and `kind load docker-image`. Lint the rendered operator CNP with `nomo lint` once M0.05 lands (design §5). Verify on kind (the 1.33 floor profile included) that the default `systemDeleters` match the controller-manager identities.
- **M0.09 (the floor run on the k3s floor host; it never gates CI):** single-node k3s v1.33.13+k3s2 with Cilium 1.18.17 in `kube-system` on arm64 (design §16.3 item 1), by default a local Lima VM on the workstation (the DGX Spark until 2026-12-11). What this plan expects there: the chart installs with default values (`kubeVersion` admits `v1.33.13+k3s2`; `cilium.namespace` is already `kube-system`); the image is arm64, built on the workstation (`make docker-build` on an arm64 Docker host, or `docker buildx build --platform linux/arm64`), and must reach k3s's containerd (Docker's image store is separate); the default `systemDeleters` match k3s, whose controller-manager runs with `use-service-account-credentials` (read from k3s source, not yet run); and `nomothetes-info` reports Cilium 1.18 facts with the validator on. The operator CNP's `kube-apiserver` egress on a single node with kube-proxy replacement and `k8sServiceHost=127.0.0.1` has not been tried; the floor-host run is the first place it is.
- **M0.03, M0.05, M0.07 (consents):** no VAP checks the consents annotation (see "VAP rules in one table"). Only M0.05's `verify` honours an entry: it parses the annotation (`findings.ParseConsentAnnotation`) and counts only entries bound to `render.DesiredSpecHash` of the changed spec (`findings.ConsentsFor`). M0.07's `plan` and `apply` take consents only from `--accept`; `apply` writes the bound annotation as a record, replacing any existing value, and `gitops write` keeps an existing value, prints the line in PR.md and never writes one. M0.03's `appliedByFrom` lists the bound entries in `status.appliedBy.consents` and decides nothing from them. Nothing in admission backs any of this up.
- **M0.07 (doctor):** the chart already refuses clusters below the floor at install. `doctor` still needs its own check (`version.KubernetesSupported`) for clusters upgraded, or downgraded, after install, and for charts installed with a forced `--kube-version`.
- **M0.10 (visibility spike):** record results in `internal/nomoinfo/visibility.go` (`VisibilityTested[minor] = true`).
- **M0.01 (foundation):** T9 depends on M0.01-T19's `FromConfigMap` ignoring unknown fields, which design §16.3 item 6 makes the design. If T19 is found still decoding strictly, T9 Step 1 stops until T19 is finished. T13 depends on M0.01-T29's `version.ChartKubeVersion`, `KubernetesFloorMajor`, `KubernetesFloorMinor` and `EnvtestFloorVersion`; when the floor moves, change T29 and the chart's `kubeVersion` together, and `TestChartKubeVersionIsTheFloor` fails until both agree. T6 uses M0.01-T13's bound consents functions and M0.01-T21's `render.DesiredSpecHash`.
- **M0.06, M0.07, M0.09 (readers of nomothetes-info):** `FromConfigMap` ignores unknown fields (M0.01-T19; design §16.3 item 6). Read nomothetes-info only through it, never with a strict decoder of your own, or N−1 skew breaks again.
- **M1:** add the query API listener on 8080, the `nomothetes` Service with port name `http`, the recorder values and their RBAC (Services and EndpointSlices in the Cilium namespace), and serve data only while `queryApiExposure` is `Restricted`. Recorder fields in nomothetes-info are additive and keep schema `nomothetes.io/info/v1`; only a breaking change needs a new schema.
- **After M0 (owner M0.04):** merge M0.03's `internal/controller/testdata/{crds,crds-later}/` and this plan's `test/crds/` into `test/crds/`, or load M0.05's `internal/bundles` CRDs in both suites (cross-plan resolution 2). Re-run `make envtest-matrix` after the merge.
