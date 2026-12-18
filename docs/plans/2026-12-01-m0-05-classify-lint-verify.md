# Nomothetes M0.05 Classify, Lint and Verify Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Implement the change classifier, offline `nomo lint` (with `--changed BASE`), the `nomo verify --changed BASE` CI gate and the composite GitHub Action, so a pull request that changes a ManagedPolicy is labelled, linted against the API server's own schema code and gated on live, operator-written status.

**Architecture:** `internal/bundles` embeds the Cilium CNP and CCNP CRDs of Cilium 1.18, 1.19 and 1.20 plus our two CRDs, and validates objects with `k8s.io/apiextensions-apiserver` (schema, unknown fields, metadata and CEL), exactly as a Strict create would. `internal/classify` labels a change to `spec.resource` syntactically; `internal/lint` runs parse, schema, render, static Cilium and layout checks and, with a Git base, classifies every changed policy using the workspace and ignore file read from BASE; an entry of the `policy.nomothetes.io/consents` annotation clears CLS-002 or CLS-003 only when it is bound to the changed file's `render.DesiredSpecHash`. `internal/verify` re-checks labels that need measured evidence against each cluster through a read-only kubeconfig and, in M0, honours only an `accepted` annotation approved on the pull request by `gates.bypassApprovers`, read from the GitHub REST API.

**Tech Stack:** Go toolchain go1.27.4 (go.mod `go 1.26.0`); k8s.io/apiextensions-apiserver v0.37.3 and k8s.io/apiserver v0.37.3 (new direct dependencies, for structural schemas, pruning, defaulting, ObjectMeta checks and CRD CEL); k8s.io/apimachinery and client-go v0.37.3; sigs.k8s.io/controller-runtime v0.25.3; sigs.k8s.io/yaml v1.6.0; github.com/spf13/cobra v1.10.2; Cilium CRDs from v1.18.17, v1.19.11 and v1.20.5; `git` 2.30 or later on the PATH (`git rev-parse` learned `--end-of-options` in 2.30; 2.24 added it only to the shared option parser); GitHub REST API version 2022-11-28; actions/setup-go v7.0.0 pinned by commit SHA; golangci-lint v2.15.0.

**Depends on:** `2026-12-01-m0-01-foundation.md` (all tasks; especially M0.01-T13 findings and the bound consents annotation, T14 ignore file, T16 policy-file reader, T18 workspace, T21 render contract and `render.DesiredSpecHash`, T22 classify and lint contracts, T25 kubeconfig clients, T26 output layer, T27 command tree) and `2026-12-01-m0-02-render.md` (a working `render.Render` that returns `*render.InvalidSpecError` for embedded finalizers).

**Design refs:** `2026-12-01-nomothetes-design.md` §6 (change classifier, findings catalogue, `.nomo/ignore.yaml`, `lint`, `verify`, JSON contract, exit codes, CI), §1 principles 3 and 6, §3 (CRD rules and reserved names), §7 (credentials), §9 (supply chain), §12 (maintenance of bundles), §14 (M0 scope: "syntactic classifier, layout lint, `lint --changed`, `verify` and the Action"), §16.3 (owner decisions of 2026-12-03).

**Owner decisions of 2026-12-03 (design §16.3), applied here:** consents in GitOps are added by hand and bound to content (item 3). `lint --changed` and `verify` honour a `policy.nomothetes.io/consents` entry only when its hash equals `render.DesiredSpecHash` of the changed file's spec (T9 `lint.HonouredConsents`, T13), so a kept entry never approves a later change. SPEC-002 rejects the old unbound list (T6), and an unconsented CLS-002 or CLS-003 names the exact line a human adds (T9). `inconclusive` clears only the EVAL-* codes, never VER-001 (item 4; T10, T13, T18). The index's open question 3 and this plan's residual risk are resolved (Open question 2). The other decisions need nothing here. No text in this plan names a Kubernetes version, envtest, kind or a floor cluster (item 1: the 1.33 floor needs no change here). It never reads probe results, nomothetes-info or `ShadowUnsafe` (items 2, 6 and 8). The renderer's first-policy L7 reduction is M0.02's (item 7). The classifier already labels a rollback Revert from Git history (item 5; T3, T9).

**Owner decision of 2026-12-11:** the DGX Spark left M0, and a local Lima VM (the k3s floor host, M0.09) takes its arm64 floor role. Nothing in this plan changes; only the sentence above, which named the Spark, was reworded.

---

## Read this first

### What this plan produces

| Path | What |
|---|---|
| `internal/bundles/` | Embedded CRDs (`crds/cilium/v1.18.17`, `v1.19.11`, `v1.20.5`, `crds/nomothetes`) and an offline validator built from the API server's code |
| `internal/classify/` | `Classify`: the label set of design §6 for a change to `spec.resource` |
| `internal/lint/` | `Documents`, `Paths`, `Changed`, plus `ReadBase` |
| `internal/findings/catalogue_verify.go` | New finding `VER-001` (inconclusive) |
| `internal/verify/` | `Run`, the trust check on live status, the bypass check, the GitHub client |
| `internal/cli/cmd_lint.go`, `cmd_verify.go`, `changes.go` | `nomo lint` and `nomo verify` |
| `action/` | The composite Action, its install and run scripts, tests and README |
| `Makefile` | A new `bundles` target |

At the end, `make test` and `make lint` pass, and every commit in between passes them too.

### How the pieces fit

```
nomo lint FILE|DIR            nomo lint --changed BASE          nomo verify --changed BASE
      |                              |                                  |
      v                              v                                  v
 lint.Paths ----> lint.Documents <-- lint.Changed <------------------- verify.Run
                    |   |   |            |   (git: BASE workspace,          |  for each change whose labels
          bundles --+   |   |            |    ignore file, history)         |  need measured evidence:
          render -------+   |            v                                  |   1. promotion record -> cluster UID
          layout -----------+       classify.Classify                       |      of its directory -> live MP ->
                                                                            |      StatusTrusted -> EvidenceFunc (M0: none)
                                                                            |   2. else `accepted` -> GitHub reviews
                                                                            v      by gates.bypassApprovers on head
                                                                   findings + exit code
```

### Classifier rules in one table

Only `spec.resource` is classified, because it is what enforces. A change that leaves `spec.resource` unchanged (for example a new candidate-only policy, or an edited candidate) gets no labels; its side effects are `check`'s job (CNP-009, CNP-011) and lint's CNP-010.

| Situation | Labels |
|---|---|
| Old and new both nil | error |
| `spec.resource` cannot be decoded, or a rule list has the wrong type | Narrowing |
| Resource removed, or the policy deleted | Removal (only) |
| New resource hash equals an earlier resource hash on the base branch | Revert (only) |
| Same `render.EmbeddedHash` | none |
| Resource kind not in `kinds.All` | Narrowing |
| apiVersion or kind changed | FirstPolicy, Narrowing (+ DenyOrL7 if the new one has deny or L7) |
| Gateway route kind | Route (raises no finding in M0; M3 adds the static checks and controller status it requires) |
| Tetragon kind with an enforcement action in old or new | TetragonEnforce (CLS-001, so it blocks in M0 unless a bypass is approved; M4 refines the action test) |
| No old resource (Cilium) | FirstPolicy (+ DenyOrL7 if it has deny or L7) |
| Cilium update | rule-by-rule comparison, below |

Cilium update comparison (rules are matched by position: `spec`, then `specs[]`):

| Change | Label |
|---|---|
| In any rule and direction, the deny list differs, or the allow rules that carry L7 differ (a deny or L7 rule moved to another `specs[]` entry counts) | DenyOrL7 |
| A `specs[]` entry added / removed | SelectorAdds / Narrowing |
| Selector requirement removed / added (matchLabels and matchExpressions normalised to one requirement set) | SelectorAdds / Narrowing |
| A direction gains its first rule, or its default-deny turns on | SelectorAdds |
| A direction loses all rules, or its default-deny turns off | Narrowing |
| An existing allow rule changed or removed | Narrowing |
| An allow rule with `fromRequires`, `toRequires` or `authentication` added, changed or removed | Narrowing |
| Any other rule field changed (`description` and `log` are ignored) | Narrowing |
| Only non-L7 allow rules without those three fields appended, nothing else | WidenOnly |

"Carries L7" means a `toPorts[]` entry with non-empty `rules`, `serverNames`, `listener`, `terminatingTLS` or `originatingTLS`.

### Findings this work package emits

| Code | Severity | Where | When |
|---|---|---|---|
| SPEC-001 | blocking | lint | A file or document does not parse; a symlink inside the layout in `--changed` mode |
| SPEC-002 | blocking | lint | Our CRD's schema or CEL, the Cilium bundle's schema or CEL, an unknown field, or a malformed `promotion`, `adopt` or `consents` annotation (`consents` entries must be bound: `<consent>@sha256:<64 hex>`) |
| SPEC-003 | blocking | lint | `render.Render` refuses the policy |
| CNP-004 | info | lint | `- {}` in `ingress` or `egress` |
| CNP-005 | review_required | lint | `world`, `world-ipv4`, `world-ipv6` or `all` entity; a CIDR, CIDR set or `toGroups` peer; a wildcard `toFQDNs` pattern |
| CNP-006 | blocking | lint | `nodeSelector` in `spec` or any `specs[]` |
| CNP-008 | blocking | lint | `toFQDNs` and no egress DNS rule anywhere in the same object |
| CNP-013 / CNP-014 | blocking / warning | lint | Kafka, `l7proto` or `l7` rules removed (1.20) / deprecated (1.18: `l7proto`, `l7`; 1.19: all three) on the chosen Cilium minor |
| CNP-010 | review_required | lint `--changed` | A new candidate content next to an existing resource |
| CLS-001 | blocking | lint `--changed`, verify | FirstPolicy, SelectorAdds or TetragonEnforce not met |
| CLS-002 / CLS-003 | blocking | lint `--changed`, verify | Narrowing / DenyOrL7, unless the `consents` annotation has a `narrowing` / `deny-l7` entry bound to the changed file's `render.DesiredSpecHash`; otherwise the detail names the exact line to add |
| REV-001 | warning | lint `--changed`, verify | Removal or Revert |
| LAYOUT-001 | blocking | lint (with a workspace) | Path, cluster, kind, namespace or name disagree with the layout |
| CFG-001 | review_required | lint `--changed`, verify | `nomothetes.yaml` or `.nomo/ignore.yaml` changed |
| BYPASS-001 | review_required | lint, verify | An `accepted` annotation; also printed as a top line, `GATE BYPASSED BY ANNOTATION: <text> (<object>)`, in table and github output |
| VER-001 (new) | inconclusive | verify | The live status is not trusted (exit 3). No consent clears it, `inconclusive` included |

CNP-001, CNP-002, CNP-003, CNP-007, CNP-009 and CNP-011 need cluster state; M0.06 (`check`) emits them, as the foundation's finding table says. The offline counterpart of CNP-001 is CLS-001. WAVE-001 (earlier-wave clusters must hold the same content) and ADOPT-001 (takeover of an existing object) also need live clusters; the foundation assigns both to `plan` (M0.07). This work package only checks the shape of the `adopt` annotation (SPEC-002).

### Decisions and design deviations

Each deviation is also marked "DESIGN DEVIATION:" in the task that implements it. Design §16.3 (2026-12-03) adopted item 6, and items 16 and 17 apply §16.3. They are not deviations. The part of item 6 once inherited from M0.01 Appendix B item 18 (the hash covers `resource` and `candidate` together) is resolved: §16.3 item 3, as clarified on 2026-12-03, says so.

1. **SelectorAdds also covers a direction that gains rules or turns default-deny on.** Design §6 puts "the direction set" changes under "anything else, Narrowing", whose requirement is only a consent. But such a change flips every selected endpoint in that direction to default-deny, which is exactly what FirstPolicy needs measured evidence for. So it gets SelectorAdds (measured evidence). (T4)
2. **WidenOnly normalisation.** `description` and `log` are ignored (neither changes enforcement), and "appended" means every old allow rule is still present (multiset containment), whatever the order. An appended allow rule with `fromRequires`, `toRequires` or `authentication` is Narrowing, not WidenOnly, because those fields restrict other rules of the same endpoints (Cilium 1.18 docs and `MapStateEntry.Merge`), so the design's "allows are a union" argument fails for them. (T4)
3. **L7 includes SNI, listeners and TLS contexts.** DenyOrL7 is raised for `toPorts[].rules` as the design says, and also for `serverNames`, `listener`, `terminatingTLS` and `originatingTLS`, because they also send traffic through the proxy, which policy verdicts cannot measure. (T3, T4)
4. **One Cilium bundle per minor** (1.18, 1.19, 1.20), with `--cilium-minor` and the newest as default. Design §6 says "the newest Cilium schema"; 1.20 removed Kafka, `l7proto` and `l7`, so a single schema would give 1.18 users false SPEC-002. On 1.20 the removed rule types are stripped before the schema check and reported once, as CNP-013. (T1, T2, T5, T6)
5. **verify gates on a subset of lint's findings** (`verify.GateCodes`). CNP-005, CNP-008, CNP-013 and CNP-014 depend on other policies in the cluster or on a Cilium minor the repository does not record (a DNS rule for `toFQDNs` often lives in another policy). `check` and `plan` report them with the cluster in view. (T13)
6. **The `consents` annotation clears CLS-002 and CLS-003 in `lint --changed` and `verify`, never CLS-001, and only for the content it names.** In GitOps there is no `plan --accept` at merge time. The consent travels in the file instead, where the reviewer sees it; Narrowing and DenyOrL7 need only a consent in M0 (there is no `check --estimate` before M5). A measured-evidence label can never be met by text the author writes (principle 3), so `unshadowed` is ignored. Each entry is `<consent>@sha256:<hex>` (M0.01-T13), and lint honours it only when the hash equals `render.DesiredSpecHash` of the changed file's spec (`lint.HonouredConsents`). A consent kept in the file therefore never approves a later change to `spec.resource` or `spec.candidate`. The human who approves the change adds the line to the repository file by hand. M0.07's `gitops write` keeps an existing value, never writes one and prints the exact line in PR.md. Claude never writes it, and M0.08's hook asks when it tries. The owner chose this on 2026-12-03 (design §16.3 item 3; index open question 3, option (b), with the binding added). *Resolved 2026-12-03; not a deviation:* §16.3 item 3, as clarified, binds an entry to `resource` and `candidate` together, which is what `render.DesiredSpecHash` covers, so editing a candidate also needs a new line (M0.01 Appendix B item 18, resolved). (T6, T9)
7. **New finding VER-001 (inconclusive).** Design §6 says every gate that reads MP status "exits 3 unless the operator's field manager wrote the status subresource and each condition's observedGeneration equals metadata.generation"; the catalogue had no code for it. (T10)
8. **An approval counts only on the current head commit.** Otherwise an approver could approve before the author adds the `accepted` annotation. (T12)
9. **The promoter is matched to a GitHub login by name only.** `by` in a promotion record is a Kubernetes SelfSubjectReview username; nothing links it verifiably to a GitHub login. verify rejects an approver whose login equals the whole username, the part after its last `:`, or that part without `@domain`. Owner decision pending (see Open questions). (T12)
10. **The Action verifies a downloaded `nomo` by sha256 only.** Design §6 says the Action verifies "the nomo checksum and cosign signature". M0 has no signed releases; keyless cosign signing arrives with the M2 release work (design §9, §14). By default the Action builds `nomo` from its own pinned commit. (T17)
11. **`lint --changed` reports parse errors only for files under the layout's fixed prefix** (`nomothetes/` for the default layout), so unrelated YAML in the repository never blocks. A ManagedPolicy found outside the layout still gets LAYOUT-001. (T9)
12. **Working-tree files are never read through a symlink** in `--changed` mode (SPEC-001 instead). In CI the pull request controls the tree, and a link could point at the runner's kubeconfig. (T9)
13. **`verify` contacts a cluster only for a change that carries a promotion record.** Without one, a measured-evidence label cannot pass in M0 anyway, and the bypass check needs only GitHub. (T13)
14. **A ManagedPolicy file without `metadata.namespace` is linted, not refused.** M0.02's `Render` needs an owner namespace; lint renders such a file in the namespace its embedded objects name, or `default`. With a workspace, LAYOUT-001 still requires the namespace. (T6)
15. **CFG-001 covers every change to `nomothetes.yaml`.** Design §6 names `clusters`, `class` and `gates`; `layout` and `waves` also change gates (LAYOUT-001, WAVE-001), so lint does not try to tell the fields apart. (T9)
16. **`inconclusive` changes nothing in CI.** Design §16.3 item 4: `--accept inconclusive` lets `plan` write a plan for check's cannot-evaluate findings (EVAL-001 to EVAL-004), and `nomo apply` records it in the annotation bound to the spec. lint and verify never emit EVAL-*, so the entry is well-formed and honoured but clears nothing here. VER-001 is a trust finding with no consent (M0.01's `TestCatalogueIsWellFormed` enforces that), so a run with VER-001 exits 3 whatever the annotation holds. (T10, T13, T18)
17. **An unconsented CLS-002 or CLS-003 names the line that would clear it.** The detail ends with `to consent, a human adds the line policy.nomothetes.io/consents: <entries>`, bound to the changed file's hash. This is the line PR.md prints, so a human who edits the file without `gitops write` can find it in the CI output. When the file keeps an entry for that consent bound to other content, the detail says so. (T9)

### Contracts used (from M0.01 and M0.02)

`v1alpha1.{PolicyObject, ManagedPolicySpec.ResourceObject, CandidateObject, NewPolicyObject, GroupVersion, AnnotationAccepted, AnnotationPromotion, AnnotationAdopt, AnnotationConsents, MaxAcceptedLength, FieldManagerOperator, ParsePromotionRecord, ParseAdoptRef, PromotionRecord, Condition* and Reason* constants}`; `kinds.{Lookup, Family*}`; `canon.JSON`; `render.{Render, OwnerOf, Options, EmbeddedHash, DesiredSpecHash}` (M0.02 implements `Render`); `findings.{Code constants, New, Finding, Observed, Sort, ExitCode, Cleared, ApplyConsents, PlanConsents, Consent*, BoundConsent, BindConsents, FormatConsentAnnotation, ParseConsentAnnotation, ConsentsFor, IgnoreFile, ParseIgnore, IgnorePath, Catalogue, Entry, Inconclusive}`; `manifest.{Document, Parse, ReadPaths, MaxFileBytes}`; `workspace.{Workspace, Parse, Cluster, MatchPath, EffectiveGates, FileName, ClusterScopeDir, LiveClusterUID, BuiltinProdMinObserve}`; `classify.{Label constants, Input, Result, Label.NeedsMeasuredEvidence, Label.Finding}`; `lint.{Options, ChangedOptions, Change, ChangedResult}`; `envelope.{New, Static, Reported, DataPathOffline, DataPathAPIServer}`; `exitcode.{Usage, Blocking, Environment, New, Usagef, Code}`; `cli.{App, App.Emit, App.run, App.NewKube, App.Now, App.FailOn, Format*, TableFunc, Kube, WarningCollector.DrainInto, execute (test helper)}` and the unexported output helpers `clean`, `ghData`, `ghProperty` and `object` in `internal/cli/app.go`.

### Contracts added

These are new exported identifiers in new files, owned by M0.05. Nothing defined by M0.01 changes signature.

| Package | Identifier | Purpose and users |
|---|---|---|
| `internal/bundles` | `NewestCiliumMinor`, `CiliumMinors`, `CiliumVersion`, `ErrNoBundle`, `For`, `Schema{Kind, Namespaced}`, `(*Schema).Validate`, `Violation{Path, Detail, Unknown}` | Offline validation. M3 adds Gateway API bundles, M4 Tetragon bundles; each Cilium minor bump refreshes `ciliumFiles`. |
| `internal/lint` | `Base{Rev, Workspace, Ignore}`, `ReadBase(ctx, repoRoot, base)`, `HistoryLimit` | Reading BASE once; `verify` uses it. |
| `internal/lint` | `RepoRelative(root, p) (string, bool)` | Repository-relative paths with symlinks resolved (macOS `/var` vs `/private/var`); `nomo lint` uses it for path filters. M0.07 can use it in `gitops write` and `diff`. |
| `internal/lint` | `HonouredConsents(p v1alpha1.PolicyObject) []findings.Consent` | The consents the file's `policy.nomothetes.io/consents` annotation gives its current spec: `findings.ConsentsFor(ParseConsentAnnotation(value), render.DesiredSpecHash(spec))` minus `unshadowed`; nil for a malformed value or a spec that cannot be hashed. `lint --changed` and `verify` use it. M0.07's `gitops write` can call it to mark a file's CLS-002 and CLS-003 "as verify would". |
| `internal/findings` | `VER001` (appended to `Catalogue` by `init` in `catalogue_verify.go`) | verify's inconclusive result. `nomo explain VER-001` (M0.07) finds it through `Lookup`. `Catalogue` order is not part of any contract: M0.07-T1 adds WAVE-002 and OWN-001 by editing `catalogue.go`, so the order depends on `init` order. No test may assume a sorted or fixed-order `Catalogue`; look entries up with `Lookup`. M0.07-T1 may move VER-001 into `catalogue.go` in its CONTRACT CHANGE commit (see T10). |
| `internal/verify` | `Run`, `Options`, `Result`, `GateCodes`, `Cluster`, `Connect`, `EvidenceFunc`, `NoEvidenceYet`, `StatusTrusted`, `PullRequest`, `Review`, `Reviews`, `GitHub`, `GitHubFromEnv` | The CI gate. M2 replaces `NoEvidenceYet` with the real `status.evidence` evaluation. M0.07 may reuse `StatusTrusted` for wave checks. |
| (behaviour) | `policy.nomothetes.io/consents` clears CLS-002 and CLS-003 in `lint --changed` and `verify`, only through entries bound to the changed file's spec | Design §16.3 item 3, decided 2026-12-03. The value is `findings.FormatConsentAnnotation` output, `<consent>@sha256:<64 hex>` entries, comma-separated, no spaces (anything else is SPEC-002). An entry is honoured only when its hash equals `render.DesiredSpecHash` of the file's current spec (`lint.HonouredConsents`). A human adds the line by hand and reviewers see it in the diff. `unshadowed` is ignored, and `inconclusive` clears nothing here. M0.07-T10's `gitops write` keeps an existing value when it rewrites a repository file and never writes one (the plan file is untrusted). PR.md prints the exact line, `policy.nomothetes.io/consents: <FormatConsentAnnotation(BindConsents(needed, hash))>`. An unconsented CLS-002 or CLS-003 finding ends with the same line (T9). M0.08's hook asks when Claude adds or changes the line. |
| (behaviour) | The bypass top line: `GATE BYPASSED BY ANNOTATION: <text> (<object>)` | The one form for every human-readable BYPASS-001 line in M0. `<text>` is the `accepted` annotation's text after `sanitize.String` (controls, newlines and bidi characters removed). `<object>` is what M0.01's `object` helper in `internal/cli/app.go` writes: `<ns>/<name>`, or `<name>` for a cluster-scoped policy. Each producer applies its own length cap. `nomo lint` and `nomo verify` print it in table output and as the message of a `::warning file=<file>,title=GATE BYPASSED::` command in github output (T15). M0.07-T2 (`planfile.Summary`) and M0.07-T15 (the `status` table) adopt it; PR.md may set the first words in bold. M0.08-T4's hook moves `Summary`'s bypass lines to the top of its reason and prints its own line only in its fallback summary. |
| `Makefile` | target `bundles` | Copies `config/crd/bases/*.yaml` into `internal/bundles/crds/nomothetes/`. Run it after every `make manifests`. |
| `action/action.yml` | inputs `command`, `base`, `cilium-minor`, `nomo-url`, `nomo-sha256`, `github-token`, `kubeconfig` | The CI interface. |

This plan also edits one M0.01 test file: it removes `"lint"` (T15) and `"verify"` (T16) from the stub list in `TestStubCommandsExitWithEnvironment` in `internal/cli/root_test.go`, because those commands stop being stubs.

### How `verify` learns pull-request reviews

`verify` reads the GitHub Actions environment, never a file the pull request controls:
- `GITHUB_EVENT_PATH` gives `pull_request.number` and `pull_request.head.sha` (set for `pull_request` and `pull_request_review` events). No pull request means no bypass can be verified. If the API's head differs from the event's head, the run is stale and no approval counts. A `merge_group` (merge queue) run has no pull request, so a bypassed change cannot pass there in M0.
- `GITHUB_REPOSITORY` and `GITHUB_API_URL` (must be https) give the API endpoint.
- `GITHUB_TOKEN` (the Action passes its `github-token` input) needs `pull-requests: read`. It is sent only to `GITHUB_API_URL`, and error text never contains a response body.

It calls `GET /repos/{repo}/pulls/{n}` (author and head SHA), `GET /repos/{repo}/pulls/{n}/reviews` (paged), and, for an `@org/team` entry in `gates.bypassApprovers`, `GET /orgs/{org}/teams/{team}/members`. The default `GITHUB_TOKEN` cannot read organisation team membership, so team entries need a token with organisation members read access (a GitHub App installation token or a fine-grained token); otherwise verify exits 4 and says so. A login's latest APPROVED, CHANGES_REQUESTED or DISMISSED review decides; it counts only if it approves the current head commit and the login is neither the author nor the promoter. The workflow must also run on `pull_request_review` so that an approval re-runs the gate.

---
## Tasks

All paths are relative to the repository root (module `github.com/nomothetes/nomothetes`). Run every command from the repository root. Work on a branch:

```bash
git switch -c m0-05-classify-lint-verify
```

Rules from M0.01 apply throughout: never `gofmt -w` a directory (format the files a task touched, by name); `gofmt -l <dirs>` must print nothing before each commit; write non-ASCII test characters as `\U0000XXXX`; every commit message ends with the `Co-Authored-By` line.

### M0.05-T1: Embedded CRD bundles and `bundles.For`

DESIGN DEVIATION: design §6 embeds "the newest Cilium schema". This task embeds one CNP and one CCNP CRD per maintained Cilium minor (1.18.17, 1.19.11, 1.20.5), because 1.20 removed Kafka, `l7proto` and `l7` from the CRD (verified: v1.20.5 `crds/v2/ciliumnetworkpolicies.yaml`). The files are kept byte for byte and checked by sha256, so a refresh is a deliberate edit. Our own two CRDs are copies of `config/crd/bases`, kept equal by a new `make bundles` target and a test. `//go:embed` cannot reach outside the package directory, which is why they are copied.

The CRDs are compiled with the API server's own conversion and structural-schema code. Compilation happens once per file, on first use.

**Files:**
- Create: `internal/bundles/crds/cilium/v1.18.17/{ciliumnetworkpolicies,ciliumclusterwidenetworkpolicies}.yaml`, the same for `v1.19.11` and `v1.20.5` (downloaded)
- Create: `internal/bundles/crds/nomothetes/policy.nomothetes.io_{managedpolicies,clustermanagedpolicies}.yaml` (copied by `make bundles`)
- Create: `internal/bundles/bundles.go`, `internal/bundles/schema.go`
- Test: `internal/bundles/bundles_test.go`
- Modify: `Makefile`, `go.mod`, `go.sum`

**Step 1: Download the Cilium CRDs and check them.**

```bash
for v in 1.18.17 1.19.11 1.20.5; do
  mkdir -p internal/bundles/crds/cilium/v$v
  for f in ciliumnetworkpolicies ciliumclusterwidenetworkpolicies; do
    curl -fsSL -o internal/bundles/crds/cilium/v$v/$f.yaml \
      "https://raw.githubusercontent.com/cilium/cilium/v$v/pkg/k8s/apis/cilium.io/client/crds/v2/$f.yaml"
  done
done
shasum -a 256 internal/bundles/crds/cilium/*/*.yaml
```

Expected, exactly:

```text
c54b5358d006638a29257e97c1f1d417005ce999fce32c0270960fc4f75c246b  internal/bundles/crds/cilium/v1.18.17/ciliumclusterwidenetworkpolicies.yaml
6be92d49dbdbdb23e41b07dd6e88649162e40b06f4dc2e68b06c75b0e92346e3  internal/bundles/crds/cilium/v1.18.17/ciliumnetworkpolicies.yaml
ae742b7ad66ddb4af752b6ae9787f2d3bc4597e3f29df80417967767f9bf2a79  internal/bundles/crds/cilium/v1.19.11/ciliumclusterwidenetworkpolicies.yaml
1b1738a904de1152c43078e6a873440aea100f30f10ce5ed4e8622524c13fa43  internal/bundles/crds/cilium/v1.19.11/ciliumnetworkpolicies.yaml
2f151c82ad39a21a707e9974fbce6a0e5fe42d04e499503c23dc73854d8c766a  internal/bundles/crds/cilium/v1.20.5/ciliumclusterwidenetworkpolicies.yaml
5d9d055b16209e8b20eb7ec4a2fda24697ee333d45ac165ed5eadc111ae7371c  internal/bundles/crds/cilium/v1.20.5/ciliumnetworkpolicies.yaml
```

If a hash differs, stop: the upstream tag moved or the download was altered. Do not edit these files.

**Step 2: Add the `bundles` Makefile target.** Add it after the `manifests` target. The recipe line starts with a tab.

```makefile
.PHONY: bundles
bundles: manifests ## Copy the generated CRDs into internal/bundles (lint embeds them).
	cp config/crd/bases/policy.nomothetes.io_managedpolicies.yaml config/crd/bases/policy.nomothetes.io_clustermanagedpolicies.yaml internal/bundles/crds/nomothetes/
```

Then:

```bash
mkdir -p internal/bundles/crds/nomothetes
make bundles
ls internal/bundles/crds/nomothetes
make help | grep bundles
```

Expected: `policy.nomothetes.io_clustermanagedpolicies.yaml  policy.nomothetes.io_managedpolicies.yaml`, and a help line `  bundles            Copy the generated CRDs into internal/bundles (lint embeds them).`

**Step 3: Add the dependencies.**

```bash
go get k8s.io/apiextensions-apiserver@v0.37.3 k8s.io/apiserver@v0.37.3
```

**Step 4: Write the failing test.**

`internal/bundles/bundles_test.go`:

```go
package bundles

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCiliumFilesMatchTheirChecksums(t *testing.T) {
	if len(ciliumFiles) != 2*len(CiliumMinors) {
		t.Fatalf("want two files per minor, got %d", len(ciliumFiles))
	}
	for _, f := range ciliumFiles {
		data, err := crdFS.ReadFile(f.Path)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		if got := hex.EncodeToString(sum[:]); got != f.SHA256 {
			t.Errorf("%s: sha256 %s, want %s", f.Path, got, f.SHA256)
		}
	}
}

func TestNomothetesCRDsMatchConfig(t *testing.T) {
	for _, p := range nomothetesFiles {
		embedded, err := crdFS.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		onDisk, err := os.ReadFile(filepath.Join("..", "..", "config", "crd", "bases", filepath.Base(p)))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(embedded, onDisk) {
			t.Errorf("%s differs from config/crd/bases; run `make bundles`", p)
		}
	}
}

func TestForEveryKindAndMinor(t *testing.T) {
	for _, m := range append([]int{0}, CiliumMinors...) {
		for _, k := range []string{"CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy"} {
			s, err := For("cilium.io/v2", k, m)
			if err != nil || s.Kind != k {
				t.Fatalf("For(%s, %d) = %v, %v", k, m, s, err)
			}
		}
	}
	for _, k := range []string{"ManagedPolicy", "ClusterManagedPolicy"} {
		if _, err := For("policy.nomothetes.io/v1alpha1", k, 0); err != nil {
			t.Fatalf("For(%s) = %v", k, err)
		}
	}
	if _, err := For("gateway.networking.k8s.io/v1", "HTTPRoute", 0); !errors.Is(err, ErrNoBundle) {
		t.Fatalf("HTTPRoute error = %v, want ErrNoBundle", err)
	}
	if _, err := For("cilium.io/v2", "CiliumNetworkPolicy", 17); err == nil {
		t.Fatal("minor 17 must fail")
	}
}
```

**Step 5: Run it and watch it fail.**

```bash
go test ./internal/bundles/
```

Expected: a build failure, `undefined: ciliumFiles`, `undefined: crdFS`, `undefined: For` and similar.

**Step 6: Write the implementation.**

`internal/bundles/bundles.go`:

```go
// Package bundles embeds the CRD schemas that `nomo lint` validates against
// offline: the Cilium CiliumNetworkPolicy and CiliumClusterwideNetworkPolicy
// CRDs of every maintained Cilium minor, and Nomothetes' own ManagedPolicy and
// ClusterManagedPolicy CRDs. Validation uses the API server's own code
// (k8s.io/apiextensions-apiserver), so lint reports what a Strict create would.
//
// Ownership: M0.05. Refreshing a Cilium bundle is a maintenance task (design
// §12): download the files, update ciliumFiles, run the tests.
package bundles

import (
	"embed"
	"errors"
	"fmt"
	"sync"
)

//go:embed crds
var crdFS embed.FS

// NewestCiliumMinor is the Cilium minor lint uses when none is given.
const NewestCiliumMinor = 20

// CiliumMinors lists the Cilium minors with an embedded schema, oldest first.
var CiliumMinors = []int{18, 19, 20}

// ciliumVersions maps a minor to the exact Cilium release its CRDs come from.
var ciliumVersions = map[int]string{18: "1.18.17", 19: "1.19.11", 20: "1.20.5"}

// file is one embedded CRD file with the sha256 it must have.
type file struct {
	Path   string // path inside crdFS
	SHA256 string // lowercase hex sha256 of the file bytes
}

// ciliumFiles are the upstream files, byte for byte, from
// https://raw.githubusercontent.com/cilium/cilium/v<version>/pkg/k8s/apis/cilium.io/client/crds/v2/<name>.yaml
var ciliumFiles = []file{
	{"crds/cilium/v1.18.17/ciliumnetworkpolicies.yaml", "6be92d49dbdbdb23e41b07dd6e88649162e40b06f4dc2e68b06c75b0e92346e3"},
	{"crds/cilium/v1.18.17/ciliumclusterwidenetworkpolicies.yaml", "c54b5358d006638a29257e97c1f1d417005ce999fce32c0270960fc4f75c246b"},
	{"crds/cilium/v1.19.11/ciliumnetworkpolicies.yaml", "1b1738a904de1152c43078e6a873440aea100f30f10ce5ed4e8622524c13fa43"},
	{"crds/cilium/v1.19.11/ciliumclusterwidenetworkpolicies.yaml", "ae742b7ad66ddb4af752b6ae9787f2d3bc4597e3f29df80417967767f9bf2a79"},
	{"crds/cilium/v1.20.5/ciliumnetworkpolicies.yaml", "5d9d055b16209e8b20eb7ec4a2fda24697ee333d45ac165ed5eadc111ae7371c"},
	{"crds/cilium/v1.20.5/ciliumclusterwidenetworkpolicies.yaml", "2f151c82ad39a21a707e9974fbce6a0e5fe42d04e499503c23dc73854d8c766a"},
}

// nomothetesFiles are copies of config/crd/bases, kept equal by `make bundles`
// and checked by TestNomothetesCRDsMatchConfig.
var nomothetesFiles = []string{
	"crds/nomothetes/policy.nomothetes.io_managedpolicies.yaml",
	"crds/nomothetes/policy.nomothetes.io_clustermanagedpolicies.yaml",
}

// ErrNoBundle is returned for a kind that has no embedded schema.
var ErrNoBundle = errors.New("no embedded schema for this kind")

// CiliumVersion returns the Cilium release whose CRDs back minor.
func CiliumVersion(minor int) (string, bool) {
	v, ok := ciliumVersions[minor]
	return v, ok
}

var (
	cacheMu sync.Mutex
	cache   = map[string]*Schema{}
)

// For returns the schema for apiVersion and kind. ciliumMinor picks the Cilium
// bundle; 0 means NewestCiliumMinor. It returns ErrNoBundle for any other
// kind, and an error for an unknown Cilium minor.
func For(apiVersion, kind string, ciliumMinor int) (*Schema, error) {
	if ciliumMinor == 0 {
		ciliumMinor = NewestCiliumMinor
	}
	var path string
	switch {
	case apiVersion == "policy.nomothetes.io/v1alpha1" && kind == "ManagedPolicy":
		path = nomothetesFiles[0]
	case apiVersion == "policy.nomothetes.io/v1alpha1" && kind == "ClusterManagedPolicy":
		path = nomothetesFiles[1]
	case apiVersion == "cilium.io/v2" && (kind == "CiliumNetworkPolicy" || kind == "CiliumClusterwideNetworkPolicy"):
		v, ok := ciliumVersions[ciliumMinor]
		if !ok {
			return nil, fmt.Errorf("no Cilium schema for minor %d (have %v)", ciliumMinor, CiliumMinors)
		}
		name := "ciliumnetworkpolicies.yaml"
		if kind == "CiliumClusterwideNetworkPolicy" {
			name = "ciliumclusterwidenetworkpolicies.yaml"
		}
		path = "crds/cilium/v" + v + "/" + name
	default:
		return nil, fmt.Errorf("%s %s: %w", apiVersion, kind, ErrNoBundle)
	}
	cacheMu.Lock()
	defer cacheMu.Unlock()
	if s, ok := cache[path]; ok {
		return s, nil
	}
	data, err := crdFS.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s, err := compile(data, apiVersion)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	cache[path] = s
	return s, nil
}
```

`internal/bundles/schema.go`:

```go
package bundles

import (
	"fmt"

	"k8s.io/apiextensions-apiserver/pkg/apis/apiextensions"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	structuralschema "k8s.io/apiextensions-apiserver/pkg/apiserver/schema"
	schemacel "k8s.io/apiextensions-apiserver/pkg/apiserver/schema/cel"
	apiservervalidation "k8s.io/apiextensions-apiserver/pkg/apiserver/validation"
	"k8s.io/apimachinery/pkg/runtime/schema"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
	"sigs.k8s.io/yaml"
)

// Schema validates objects of one kind and version.
type Schema struct {
	Kind       string
	Namespaced bool
	structural *structuralschema.Structural
	validator  apiservervalidation.SchemaValidator
	cel        *schemacel.Validator
}

func compile(crdYAML []byte, apiVersion string) (*Schema, error) {
	var crd apiextensionsv1.CustomResourceDefinition
	if err := yaml.UnmarshalStrict(crdYAML, &crd); err != nil {
		return nil, err
	}
	gv, err := schema.ParseGroupVersion(apiVersion)
	if err != nil {
		return nil, err
	}
	for _, v := range crd.Spec.Versions {
		if v.Name != gv.Version {
			continue
		}
		if v.Schema == nil || v.Schema.OpenAPIV3Schema == nil {
			return nil, fmt.Errorf("version %s has no schema", v.Name)
		}
		internal := &apiextensions.JSONSchemaProps{}
		if err := apiextensionsv1.Convert_v1_JSONSchemaProps_To_apiextensions_JSONSchemaProps(v.Schema.OpenAPIV3Schema, internal, nil); err != nil {
			return nil, err
		}
		st, err := structuralschema.NewStructural(internal)
		if err != nil {
			return nil, err
		}
		val, _, err := apiservervalidation.NewSchemaValidator(internal)
		if err != nil {
			return nil, err
		}
		return &Schema{
			Kind:       crd.Spec.Names.Kind,
			Namespaced: crd.Spec.Scope == apiextensionsv1.NamespaceScoped,
			structural: st,
			validator:  val,
			cel:        schemacel.NewValidator(st, true, celconfig.PerCallLimit),
		}, nil
	}
	return nil, fmt.Errorf("version %s not found", gv.Version)
}
```

**Step 7: Tidy and watch it pass.**

```bash
go mod tidy
go test ./internal/bundles/
go list -m k8s.io/apiextensions-apiserver k8s.io/apiserver
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/bundles` (the first build compiles the CEL libraries and takes about a minute), then `k8s.io/apiextensions-apiserver v0.37.3` and `k8s.io/apiserver v0.37.3`.

**Step 8: Lint and commit.**

```bash
gofmt -l internal/bundles
make lint
git add Makefile go.mod go.sum internal/bundles
git commit -F - <<'EOF'
feat(bundles): embed Cilium and Nomothetes CRDs for offline validation

One CNP and one CCNP CRD per maintained Cilium minor (1.18.17,
1.19.11, 1.20.5), checked by sha256, plus copies of our CRDs kept
equal to config/crd/bases by `make bundles`. Schemas are compiled
with apiextensions-apiserver on first use.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

Expected: `gofmt -l` prints nothing; `make lint` ends with `0 issues.`

### M0.05-T2: `Schema.Validate`, the API server's checks offline

`Validate` runs what the API server runs on a create with `fieldValidation=Strict`: pruning with unknown-field tracking (an unknown field is a Strict 400 and a silent drop otherwise), ObjectMeta coercion and validation, defaulting, the OpenAPI schema, embedded-resource metadata, list types, then CEL with the API server's cost limits (`PerCallLimit` 1,000,000 and `RuntimeCELCostBudget` 10,000,000). As in the API server (`hasBlockingErr` in apiextensions-apiserver v0.37.3 `pkg/registry/customresource/strategy.go`), CEL is skipped only after a NotSupported, Required, TooLong, TooMany or TypeInvalid error, and then the API server's "some validation rules were not checked" message is added. It works on a deep copy and returns violations sorted by path. The cases below were run against the real bundles.

**Files:**
- Create: `internal/bundles/validate.go`
- Test: `internal/bundles/validate_test.go`

**Step 1: Write the failing test.**

`internal/bundles/validate_test.go`:

```go
package bundles

import (
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

func obj(t *testing.T, y string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := yaml.Unmarshal([]byte(y), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func paths(vs []Violation) string {
	var b strings.Builder
	for _, v := range vs {
		b.WriteString(v.Path + ": " + v.Detail + "\n")
	}
	return b.String()
}

const goodCNP = `
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: api, namespace: shop}
spec:
  endpointSelector: {matchLabels: {app: api}}
  ingress:
  - fromEndpoints: [{matchLabels: {app: web}}]
    toPorts: [{ports: [{port: "8080", protocol: TCP}]}]
`

func TestValidCNPHasNoViolations(t *testing.T) {
	for _, m := range CiliumMinors {
		s, _ := For("cilium.io/v2", "CiliumNetworkPolicy", m)
		if v := s.Validate(obj(t, goodCNP)); len(v) != 0 {
			t.Errorf("minor %d: %s", m, paths(v))
		}
	}
}

func TestUnknownFieldIsReported(t *testing.T) {
	s, _ := For("cilium.io/v2", "CiliumNetworkPolicy", 20)
	o := obj(t, strings.Replace(goodCNP, "endpointSelector", "endpointSelectr", 1))
	v := s.Validate(o)
	got := paths(v)
	if !strings.Contains(got, "spec.endpointSelectr: unknown field") {
		t.Fatalf("violations:\n%s", got)
	}
	if _, ok := o["spec"].(map[string]any)["endpointSelectr"]; !ok {
		t.Fatal("Validate must not modify its input")
	}
}

func TestKafkaIsUnknownOnlyOn120(t *testing.T) {
	k := obj(t, goodCNP)
	tp := k["spec"].(map[string]any)["ingress"].([]any)[0].(map[string]any)["toPorts"].([]any)[0].(map[string]any)
	tp["rules"] = map[string]any{"kafka": []any{map[string]any{"topic": "orders"}}}
	for _, m := range []int{18, 19} {
		s, _ := For("cilium.io/v2", "CiliumNetworkPolicy", m)
		if v := s.Validate(k); len(v) != 0 {
			t.Errorf("minor %d: %s", m, paths(v))
		}
	}
	s, _ := For("cilium.io/v2", "CiliumNetworkPolicy", 20)
	got := paths(s.Validate(k))
	if !strings.Contains(got, "spec.ingress[0].toPorts[0].rules.kafka: unknown field") {
		t.Fatalf("1.20 violations:\n%s", got)
	}
}

func TestSchemaRulesAreEnforced(t *testing.T) {
	s, _ := For("cilium.io/v2", "CiliumNetworkPolicy", 20)
	noRules := obj(t, "apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata: {name: x}\nspec: {endpointSelector: {}}\n")
	got := paths(s.Validate(noRules))
	if !strings.Contains(got, "spec.ingress: Required value") {
		t.Fatalf("a spec without any rule list must be rejected (CRD anyOf):\n%s", got)
	}
	if !strings.Contains(got, "some validation rules were not checked") {
		t.Fatalf("a Required error stops CEL, as in the API server:\n%s", got)
	}
	noSpec := obj(t, "apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata: {name: x}\n")
	got = paths(s.Validate(noSpec))
	if !strings.Contains(got, "spec or specs must be provided") {
		t.Fatal("1.20 CEL rule must fire")
	}
	badPort := obj(t, strings.Replace(goodCNP, `"8080"`, `"http-not-a-port!"`, 1))
	if len(s.Validate(badPort)) == 0 {
		t.Fatal("bad port must be rejected")
	}
	badName := obj(t, strings.Replace(goodCNP, "name: api", "name: Bad_Name", 1))
	if len(s.Validate(badName)) == 0 {
		t.Fatal("bad name must be rejected")
	}
}

const goodMP = `
apiVersion: policy.nomothetes.io/v1alpha1
kind: ManagedPolicy
metadata: {name: api, namespace: shop}
spec:
  candidate:
    apiVersion: cilium.io/v2
    kind: CiliumNetworkPolicy
    metadata: {name: api}
    spec: {endpointSelector: {}, ingress: [{}]}
`

func TestManagedPolicyCEL(t *testing.T) {
	s, _ := For("policy.nomothetes.io/v1alpha1", "ManagedPolicy", 0)
	if v := s.Validate(obj(t, goodMP)); len(v) != 0 {
		t.Fatalf("good MP: %s", paths(v))
	}
	cases := []struct{ name, from, to, want string }{
		{"embedded name", "metadata: {name: api}\n    spec", "metadata: {name: other}\n    spec", "embedded metadata.name must be empty or equal metadata.name"},
		{"ccnp in mp", "kind: CiliumNetworkPolicy", "kind: CiliumClusterwideNetworkPolicy", "belong in a ClusterManagedPolicy"},
		{"reserved infix", "metadata: {name: api, namespace: shop}", "metadata: {name: a-nmt-b, namespace: shop}", "must not contain '-nmt-'"},
		{"bad label", "metadata: {name: api}\n", "metadata: {name: api, labels: {\"not a key\": x}}\n", "spec.candidate.metadata.labels: Invalid value"},
		{"neither", "  candidate:", "  candidat:", "spec.resource or spec.candidate must be set"},
	}
	for _, c := range cases {
		got := paths(s.Validate(obj(t, strings.Replace(goodMP, c.from, c.to, 1))))
		if !strings.Contains(got, c.want) {
			t.Errorf("%s: violations:\n%s\nwant %q", c.name, got, c.want)
		}
	}
	// An invalid name is not a blocking error type, so CEL still runs.
	both := strings.Replace(strings.Replace(goodMP, "  candidate:", "  candidat:", 1), "name: api, namespace: shop", "name: Bad_Name, namespace: shop", 1)
	got := paths(s.Validate(obj(t, both)))
	if !strings.Contains(got, "metadata.name: Invalid value") || !strings.Contains(got, "spec.resource or spec.candidate must be set") {
		t.Fatalf("both the name error and the CEL error must be reported:\n%s", got)
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/bundles/
```

Expected: a build failure, `s.Validate undefined (type *Schema has no field or method Validate)` and `undefined: Violation`.

**Step 3: Write the implementation.**

`internal/bundles/validate.go`:

```go
package bundles

import (
	"context"
	"sort"
	"strings"

	structuralschema "k8s.io/apiextensions-apiserver/pkg/apiserver/schema"
	structuraldefaulting "k8s.io/apiextensions-apiserver/pkg/apiserver/schema/defaulting"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema/listtype"
	schemaobjectmeta "k8s.io/apiextensions-apiserver/pkg/apiserver/schema/objectmeta"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema/pruning"
	apiservervalidation "k8s.io/apiextensions-apiserver/pkg/apiserver/validation"
	metavalidation "k8s.io/apimachinery/pkg/api/validation"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation/field"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
)

// Violation is one problem the API server would report.
type Violation struct {
	// Path is the field path, for example "spec.ingress[0].toPorts[0].rules.kafka".
	Path string
	// Detail is the API server's message for the path.
	Detail string
	// Unknown is true for a field the schema does not declare. A Strict write
	// rejects it; any other write silently drops it.
	Unknown bool
}

// Validate checks obj the way the API server checks a create with
// fieldValidation=Strict: unknown fields, metadata, the OpenAPI schema,
// embedded resources, list types and x-kubernetes-validations (CEL). obj is
// not modified. Violations are sorted by path.
func (s *Schema) Validate(obj map[string]any) []Violation {
	o := runtime.DeepCopyJSON(obj)
	var out []Violation
	for _, p := range pruning.PruneWithOptions(o, s.structural, true, structuralschema.UnknownFieldPathOptions{TrackUnknownFieldPaths: true}) {
		out = append(out, Violation{Path: p, Detail: "unknown field", Unknown: true})
	}
	ferr, unknownMeta := schemaobjectmeta.CoerceWithOptions(nil, o, s.structural, true, schemaobjectmeta.CoerceOptions{ReturnUnknownFieldPaths: true})
	for _, p := range unknownMeta {
		out = append(out, Violation{Path: p, Detail: "unknown field", Unknown: true})
	}
	if ferr != nil {
		return sortViolations(append(out, fromFieldErrors(field.ErrorList{ferr})...))
	}
	structuraldefaulting.Default(o, s.structural)

	var errs field.ErrorList
	if meta, _, err := schemaobjectmeta.GetObjectMeta(o, false); err != nil {
		errs = append(errs, field.Invalid(field.NewPath("metadata"), nil, err.Error()))
	} else if meta != nil {
		m := meta.DeepCopy()
		if s.Namespaced && m.Namespace == "" {
			m.Namespace = "default" // a file may leave the namespace to the applier
		}
		if !s.Namespaced {
			m.Namespace = ""
		}
		errs = append(errs, metavalidation.ValidateObjectMeta(m, s.Namespaced, metavalidation.NameIsDNSSubdomain, field.NewPath("metadata"))...)
	}
	errs = append(errs, apiservervalidation.ValidateCustomResource(nil, o, s.validator)...)
	errs = append(errs, schemaobjectmeta.Validate(context.Background(), nil, o, s.structural, false)...)
	errs = append(errs, listtype.ValidateListSetsAndMaps(nil, s.structural, o)...)
	if s.cel != nil { // cel is nil when the CRD has no CEL rules
		if blocksCEL(errs) {
			errs = append(errs, field.Invalid(nil, nil, celSkipped))
		} else {
			celErrs, _ := s.cel.Validate(context.Background(), nil, s.structural, o, nil, celconfig.RuntimeCELCostBudget)
			errs = append(errs, celErrs...)
		}
	}
	return sortViolations(append(out, fromFieldErrors(errs)...))
}

// celSkipped is the API server's message when CEL rules do not run.
const celSkipped = "some validation rules were not checked because the object was invalid; correct the existing errors to complete validation"

// blocksCEL copies the API server's hasBlockingErr
// (apiextensions-apiserver pkg/registry/customresource/strategy.go): these
// error types stop CRD CEL rules from running. Any other error does not.
func blocksCEL(errs field.ErrorList) bool {
	for _, e := range errs {
		switch e.Type {
		case field.ErrorTypeNotSupported, field.ErrorTypeRequired, field.ErrorTypeTooLong, field.ErrorTypeTooMany, field.ErrorTypeTypeInvalid:
			return true
		}
	}
	return false
}

func fromFieldErrors(errs field.ErrorList) []Violation {
	out := make([]Violation, 0, len(errs))
	for _, e := range errs {
		path := strings.TrimPrefix(e.Field, "<nil>")
		path = strings.TrimPrefix(path, ".")
		out = append(out, Violation{Path: path, Detail: e.ErrorBody()})
	}
	return out
}

func sortViolations(v []Violation) []Violation {
	sort.SliceStable(v, func(i, j int) bool {
		if v[i].Path != v[j].Path {
			return v[i].Path < v[j].Path
		}
		return v[i].Detail < v[j].Detail
	})
	return v
}
```

**Step 4: Run it and watch it pass.**

```bash
go test ./internal/bundles/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/bundles`. For reference, the API server's messages look like this (from the real run):
- no rule list: `: Invalid value: "": "spec" must validate at least one schema (anyOf)` and `spec.ingress: Required value`, then, because a Required error stops CEL, `: Invalid value: null: some validation rules were not checked because the object was invalid; correct the existing errors to complete validation`;
- 1.20 without `spec`: `: Invalid value: spec or specs must be provided`;
- MP name with `-nmt-`: `: Invalid value: metadata.name must be a DNS-1123 label of at most 63 characters and must not contain '-nmt-'`.

**Step 5: Commit.**

```bash
gofmt -l internal/bundles
make lint
git add internal/bundles/validate.go internal/bundles/validate_test.go
git commit -F - <<'EOF'
feat(bundles): validate objects like a Strict create, offline

Pruning with unknown-field tracking, ObjectMeta checks, defaulting,
OpenAPI schema, embedded resources, list types and CRD CEL with the
API server's cost limits, on a deep copy.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.05-T3: The classifier core

This task implements `Classify` for every case except the rule-by-rule comparison of a Cilium update. Until T4, every Cilium update is labelled Narrowing. That is the design's "anything else" rule, so it is conservative, never permissive.

Classification is on `spec.resource` only (see "Classifier rules in one table"). Unparseable input never fails: it is Narrowing. Removal and Revert replace every other label, so a rollback never blocks an incident (design §8 walkthrough 5).

DESIGN DEVIATION: the L7 test (`carriesL7`) also counts `serverNames`, `listener`, `terminatingTLS` and `originatingTLS`; the design names only `toPorts[].rules`.

**Files:**
- Delete: `internal/classify/stub.go`, `internal/classify/stub_test.go`
- Create: `internal/classify/classify.go`, `internal/classify/cilium_parse.go`
- Test: `internal/classify/classify_test.go`

**Step 1: Delete the stub and write the failing test.**

```bash
git rm -q internal/classify/stub.go internal/classify/stub_test.go
```

`internal/classify/classify_test.go`:

```go
package classify

import (
	"slices"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/yaml"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/render"
)

// cnp returns an embedded CiliumNetworkPolicy with the given spec YAML.
func cnp(t *testing.T, specYAML string) *runtime.RawExtension {
	t.Helper()
	var spec any
	if err := yaml.Unmarshal([]byte(specYAML), &spec); err != nil {
		t.Fatal(err)
	}
	obj := map[string]any{
		"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy",
		"metadata": map[string]any{"name": "api"}, "spec": spec,
	}
	b, err := yaml.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	j, err := yaml.YAMLToJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	return &runtime.RawExtension{Raw: j}
}

func raw(s string) *runtime.RawExtension { return &runtime.RawExtension{Raw: []byte(s)} }

func spec(resource, candidate *runtime.RawExtension) *v1alpha1.ManagedPolicySpec {
	return &v1alpha1.ManagedPolicySpec{Resource: resource, Candidate: candidate}
}

func labels(t *testing.T, in Input) []Label {
	t.Helper()
	r, err := Classify(in)
	if err != nil {
		t.Fatalf("Classify: %v", err)
	}
	for _, l := range r.Labels {
		if r.Reasons[l] == "" {
			t.Errorf("label %s has no reason", l)
		}
	}
	if !slices.IsSorted(r.Labels) {
		t.Errorf("labels not sorted: %v", r.Labels)
	}
	return r.Labels
}

func expect(t *testing.T, name string, got []Label, want ...Label) {
	t.Helper()
	if want == nil {
		want = []Label{}
	}
	if !slices.Equal(got, want) {
		t.Errorf("%s: labels = %v, want %v", name, got, want)
	}
}

const base = `
endpointSelector: {matchLabels: {app: api}}
ingress:
- fromEndpoints: [{matchLabels: {app: web}}]
  toPorts: [{ports: [{port: "8080", protocol: TCP}]}]
`

func TestClassifyRejectsEmptyInput(t *testing.T) {
	if _, err := Classify(Input{}); err == nil {
		t.Fatal("Old and New both nil must be an error")
	}
}

func TestFirstPolicyAndRemoval(t *testing.T) {
	expect(t, "new resource", labels(t, Input{New: spec(cnp(t, base), nil)}), FirstPolicy)
	expect(t, "promotion of a candidate", labels(t, Input{Old: spec(nil, cnp(t, base)), New: spec(cnp(t, base), nil)}), FirstPolicy)
	expect(t, "resource removed", labels(t, Input{Old: spec(cnp(t, base), nil), New: spec(nil, cnp(t, base))}), Removal)
	expect(t, "policy deleted", labels(t, Input{Old: spec(cnp(t, base), nil)}), Removal)
}

func TestCandidateOnlyChangesHaveNoLabels(t *testing.T) {
	expect(t, "new candidate-only policy", labels(t, Input{New: spec(nil, cnp(t, base))}))
	other := strings.Replace(base, "app: web", "app: other", 1)
	expect(t, "candidate edited", labels(t, Input{Old: spec(nil, cnp(t, base)), New: spec(nil, cnp(t, other))}))
	expect(t, "candidate added next to resource", labels(t, Input{Old: spec(cnp(t, base), nil), New: spec(cnp(t, base), cnp(t, other))}))
}

func TestFirstPolicyWithDenyOrL7(t *testing.T) {
	deny := base + "ingressDeny: [{fromEntities: [world]}]\n"
	expect(t, "deny", labels(t, Input{New: spec(cnp(t, deny), nil)}), DenyOrL7, FirstPolicy)
	l7 := strings.Replace(base, `toPorts: [{ports: [{port: "8080", protocol: TCP}]}]`,
		`toPorts: [{ports: [{port: "8080", protocol: TCP}], rules: {http: [{method: GET}]}}]`, 1)
	expect(t, "http", labels(t, Input{New: spec(cnp(t, l7), nil)}), DenyOrL7, FirstPolicy)
}

func TestRevertAndUnchanged(t *testing.T) {
	older := strings.Replace(base, "app: web", "app: old", 1)
	u, err := (&v1alpha1.ManagedPolicySpec{Resource: cnp(t, older)}).ResourceObject()
	if err != nil {
		t.Fatal(err)
	}
	h, err := render.EmbeddedHash(u)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, "revert", labels(t, Input{Old: spec(cnp(t, base), nil), New: spec(cnp(t, older), nil), EarlierResourceHashes: []string{h}}), Revert)
	expect(t, "same resource", labels(t, Input{Old: spec(cnp(t, base), nil), New: spec(cnp(t, base), nil)}))
}

func TestUnparseableInputIsNarrowing(t *testing.T) {
	good := spec(cnp(t, base), nil)
	for name, bad := range map[string]*runtime.RawExtension{
		"not json":         raw(`{"apiVersion":`),
		"no kind":          raw(`{"apiVersion":"cilium.io/v2","spec":{}}`),
		"spec not object":  raw(`{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","spec":[1]}`),
		"ingress not list": raw(`{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","spec":{"endpointSelector":{},"ingress":{}}}`),
		"label not string": raw(`{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","spec":{"endpointSelector":{"matchLabels":{"a":1}},"ingress":[{}]}}`),
		"unknown kind":     raw(`{"apiVersion":"apps/v1","kind":"Deployment","spec":{}}`),
	} {
		expect(t, name, labels(t, Input{Old: good, New: spec(bad, nil)}), Narrowing)
	}
}

func TestKindChange(t *testing.T) {
	ccnp := raw(`{"apiVersion":"cilium.io/v2","kind":"CiliumClusterwideNetworkPolicy","spec":{"endpointSelector":{},"ingress":[{}]}}`)
	expect(t, "kind change", labels(t, Input{Old: spec(cnp(t, base), nil), New: spec(ccnp, nil)}), FirstPolicy, Narrowing)
}

func TestRoutesAndTetragon(t *testing.T) {
	route := raw(`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"HTTPRoute","spec":{"hostnames":["a.example"]}}`)
	expect(t, "route", labels(t, Input{New: spec(route, nil)}), Route)
	enforce := raw(`{"apiVersion":"cilium.io/v1alpha1","kind":"TracingPolicy","spec":{"kprobes":[{"call":"x","selectors":[{"matchActions":[{"action":"Sigkill"}]}]}]}}`)
	observe := raw(`{"apiVersion":"cilium.io/v1alpha1","kind":"TracingPolicy","spec":{"kprobes":[{"call":"x","selectors":[{"matchActions":[{"action":"Post"}]}]}]}}`)
	expect(t, "enforcing tetragon", labels(t, Input{New: spec(enforce, nil)}), TetragonEnforce)
	expect(t, "observe-only tetragon", labels(t, Input{New: spec(observe, nil)}))
	expect(t, "enforcing to observe", labels(t, Input{Old: spec(enforce, nil), New: spec(observe, nil)}), TetragonEnforce)
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/classify/
```

Expected: a build failure, `undefined: Classify`.

**Step 3: Write the rule parser.** It turns each rule (`spec`, then each `specs[]` entry) into canonical sets: selector requirements, allow rules, allow rules that carry L7, allow rules with a restrictive field (`fromRequires`, `toRequires`, `authentication`; T4 uses them), deny rules, `enableDefaultDeny`, and everything else as one canonical JSON string.

`internal/classify/cilium_parse.go`:

```go
package classify

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nomothetes/nomothetes/internal/canon"
)

var sides = [2]string{"ingress", "egress"}

// knownRuleKeys are compared field by field. description and log do not change
// enforcement and are ignored. Every other key is compared whole.
var knownRuleKeys = []string{
	"endpointSelector", "nodeSelector", "ingress", "ingressDeny", "egress", "egressDeny",
	"enableDefaultDeny", "description", "log",
}

// restrictiveKeys are allow-rule fields that restrict other rules of the same
// endpoints, so the allow rules are no longer a plain union. fromRequires and
// toRequires (deprecated, still accepted by Cilium 1.18) apply to every rule
// that selects the endpoint (Cilium 1.18 language.rst). An authentication
// requirement wins when allow entries merge (MapStateEntry.Merge), so it also
// applies to traffic another rule already allows.
var restrictiveKeys = []string{"fromRequires", "toRequires", "authentication"}

// rule is one Cilium rule (spec, or one entry of specs) in canonical form.
type rule struct {
	endpointSelector *selectorReqs
	nodeSelector     *selectorReqs
	allow            [2][]string // canonical JSON of each allow rule, by side
	allowL7          [2][]string // the subset of allow that carries L7
	allowRestrict    [2][]string // the subset of allow with a restrictiveKeys field
	deny             [2][]string
	defaultDeny      [2]*bool // enableDefaultDeny.ingress and .egress
	rest             string   // canonical JSON of every other key
}

// selectorReqs is a label selector as a sorted set of canonical requirements.
type selectorReqs struct {
	reqs []string
}

// parseRules returns spec followed by every entry of specs.
func parseRules(u *unstructured.Unstructured) ([]rule, error) {
	var raw []map[string]any
	if s, ok := u.Object["spec"]; ok {
		m, ok := s.(map[string]any)
		if !ok {
			return nil, errors.New("spec is not an object")
		}
		raw = append(raw, m)
	}
	if s, ok := u.Object["specs"]; ok {
		list, ok := s.([]any)
		if !ok {
			return nil, errors.New("specs is not a list")
		}
		for _, e := range list {
			m, ok := e.(map[string]any)
			if !ok {
				return nil, errors.New("specs entry is not an object")
			}
			raw = append(raw, m)
		}
	}
	if len(raw) == 0 {
		return nil, errors.New("neither spec nor specs is set")
	}
	out := make([]rule, 0, len(raw))
	for _, m := range raw {
		r, err := parseRule(m)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func parseRule(m map[string]any) (rule, error) {
	var r rule
	var err error
	if r.endpointSelector, err = parseSelector(m, "endpointSelector"); err != nil {
		return r, err
	}
	if r.nodeSelector, err = parseSelector(m, "nodeSelector"); err != nil {
		return r, err
	}
	for i, side := range sides {
		if r.allow[i], r.allowL7[i], r.allowRestrict[i], err = parseList(m, side); err != nil {
			return r, err
		}
		if r.deny[i], _, _, err = parseList(m, side+"Deny"); err != nil {
			return r, err
		}
	}
	if v, ok := m["enableDefaultDeny"]; ok {
		edd, ok := v.(map[string]any)
		if !ok {
			return r, errors.New("enableDefaultDeny is not an object")
		}
		for i, side := range sides {
			if b, ok := edd[side]; ok {
				bv, ok := b.(bool)
				if !ok {
					return r, fmt.Errorf("enableDefaultDeny.%s is not a boolean", side)
				}
				r.defaultDeny[i] = &bv
			}
		}
	}
	rest := map[string]any{}
	for k, v := range m {
		if !slices.Contains(knownRuleKeys, k) {
			rest[k] = v
		}
	}
	b, err := canon.JSON(rest)
	if err != nil {
		return r, err
	}
	r.rest = string(b)
	return r, nil
}

// parseList returns the canonical JSON of every rule in m[key], the subset
// that carries L7, and the subset with a restrictiveKeys field.
func parseList(m map[string]any, key string) (all, l7, restrict []string, err error) {
	v, ok := m[key]
	if !ok || v == nil {
		return nil, nil, nil, nil
	}
	list, ok := v.([]any)
	if !ok {
		return nil, nil, nil, fmt.Errorf("%s is not a list", key)
	}
	for _, e := range list {
		item, ok := e.(map[string]any)
		if !ok {
			return nil, nil, nil, fmt.Errorf("%s entry is not an object", key)
		}
		b, err := canon.JSON(item)
		if err != nil {
			return nil, nil, nil, err
		}
		all = append(all, string(b))
		hasL7, err := carriesL7(item)
		if err != nil {
			return nil, nil, nil, err
		}
		if hasL7 {
			l7 = append(l7, string(b))
		}
		for _, k := range restrictiveKeys {
			if nonEmpty(item[k]) {
				restrict = append(restrict, string(b))
				break
			}
		}
	}
	return all, l7, restrict, nil
}

// carriesL7 reports whether an allow rule has any toPorts entry with L7 rules,
// SNI server names, a listener or TLS contexts. All of these send traffic
// through the proxy, which policy verdicts cannot measure.
func carriesL7(item map[string]any) (bool, error) {
	v, ok := item["toPorts"]
	if !ok || v == nil {
		return false, nil
	}
	list, ok := v.([]any)
	if !ok {
		return false, errors.New("toPorts is not a list")
	}
	for _, e := range list {
		pr, ok := e.(map[string]any)
		if !ok {
			return false, errors.New("toPorts entry is not an object")
		}
		if rules, ok := pr["rules"].(map[string]any); ok {
			for _, rv := range rules {
				if nonEmpty(rv) {
					return true, nil
				}
			}
		}
		for _, k := range []string{"serverNames", "listener", "terminatingTLS", "originatingTLS"} {
			if nonEmpty(pr[k]) {
				return true, nil
			}
		}
	}
	return false, nil
}

func nonEmpty(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case []any:
		return len(t) > 0
	case map[string]any:
		return len(t) > 0
	case string:
		return t != ""
	}
	return true
}

// parseSelector reads a label selector. An absent key gives nil.
func parseSelector(m map[string]any, key string) (*selectorReqs, error) {
	v, ok := m[key]
	if !ok || v == nil {
		return nil, nil
	}
	sel, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s is not an object", key)
	}
	s := &selectorReqs{reqs: []string{}}
	for k, val := range sel {
		switch k {
		case "matchLabels":
			labels, ok := val.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("%s.matchLabels is not an object", key)
			}
			for lk, lv := range labels {
				str, ok := lv.(string)
				if !ok {
					return nil, fmt.Errorf("%s.matchLabels.%s is not a string", key, lk)
				}
				s.reqs = append(s.reqs, requirement(lk, "In", []string{str}))
			}
		case "matchExpressions":
			exprs, ok := val.([]any)
			if !ok {
				return nil, fmt.Errorf("%s.matchExpressions is not a list", key)
			}
			for _, e := range exprs {
				req, err := parseExpression(e)
				if err != nil {
					return nil, fmt.Errorf("%s.matchExpressions: %w", key, err)
				}
				s.reqs = append(s.reqs, req)
			}
		default:
			// Unknown selector field: compare it whole.
			b, err := canon.JSON(map[string]any{k: val})
			if err != nil {
				return nil, err
			}
			s.reqs = append(s.reqs, "raw\x00"+string(b))
		}
	}
	slices.Sort(s.reqs)
	s.reqs = slices.Compact(s.reqs)
	return s, nil
}

func parseExpression(e any) (string, error) {
	m, ok := e.(map[string]any)
	if !ok {
		return "", errors.New("entry is not an object")
	}
	key, ok1 := m["key"].(string)
	op, ok2 := m["operator"].(string)
	if !ok1 || !ok2 {
		return "", errors.New("key and operator must be strings")
	}
	var values []string
	if v, ok := m["values"]; ok && v != nil {
		list, ok := v.([]any)
		if !ok {
			return "", errors.New("values is not a list")
		}
		for _, x := range list {
			s, ok := x.(string)
			if !ok {
				return "", errors.New("values entry is not a string")
			}
			values = append(values, s)
		}
	}
	for k := range m {
		if k != "key" && k != "operator" && k != "values" {
			return "", fmt.Errorf("unknown field %q", k)
		}
	}
	return requirement(key, op, values), nil
}

func requirement(key, op string, values []string) string {
	v := slices.Clone(values)
	slices.Sort(v)
	v = slices.Compact(v)
	return key + "\x00" + op + "\x00" + strings.Join(v, "\x00")
}

// hasDenyOrL7 reports whether any rule holds deny rules or L7 allow rules.
func hasDenyOrL7(rules []rule) bool {
	for _, r := range rules {
		for i := range sides {
			if len(r.deny[i]) > 0 || len(r.allowL7[i]) > 0 {
				return true
			}
		}
	}
	return false
}
```

**Step 4: Write `Classify`.** The last lines of `classifyResource` are the T3 placeholder that T4 replaces.

`internal/classify/classify.go`:

```go
package classify

import (
	"errors"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/kinds"
	"github.com/nomothetes/nomothetes/internal/render"
)

// Fixed reason texts. They are computed by nomo, never copied from input.
const (
	reasonUnparseable   = "spec.resource could not be parsed, so the change cannot be classified"
	reasonUnknownKind   = "the resource kind is not one Nomothetes can classify"
	reasonKindChanged   = "the resource apiVersion or kind changed"
	reasonRemoved       = "spec.resource is removed"
	reasonRevert        = "spec.resource equals an earlier resource on the base branch"
	reasonFirst         = "there is no earlier spec.resource"
	reasonRoute         = "Gateway route change: static checks plus controller status"
	reasonTetragon      = "change to a Tetragon policy with enforcement actions"
	reasonDenyOrL7First = "the first resource holds deny rules or L7 rules"
	reasonDenyOrL7      = "deny rules or L7 rules are added, changed or removed"
	reasonAnyUpdate     = "the resource changed; every update counts as Narrowing until rules are compared"
)

// tetragonEnforceActions are Tetragon's enforcement actions (design §3).
var tetragonEnforceActions = []string{"sigkill", "signal", "notifyenforcer", "override", "set"}

// Classify labels one change. It never fails on content it cannot parse:
// such input is labelled Narrowing. It returns an error only for an Input
// with both Old and New nil.
//
// Only spec.resource is classified: it is what enforces. A candidate has no
// enforcing effect beyond the side effects `check` reports (design principle 5).
// A change that leaves spec.resource unchanged gets no labels.
func Classify(in Input) (Result, error) {
	if in.Old == nil && in.New == nil {
		return Result{}, errors.New("classify: Old and New are both nil")
	}
	b := newBuilder()
	oldRes, oldErr := resourceOf(in.Old)
	newRes, newErr := resourceOf(in.New)
	if oldErr != nil || newErr != nil {
		b.add(Narrowing, reasonUnparseable)
		return b.result(), nil
	}
	switch {
	case oldRes == nil && newRes == nil:
		// Candidate-only on both sides: nothing enforcing changes.
	case newRes == nil:
		b.add(Removal, reasonRemoved)
	default:
		newHash, err := render.EmbeddedHash(newRes)
		if err != nil {
			b.add(Narrowing, reasonUnparseable)
			break
		}
		if oldRes != nil {
			oldHash, err := render.EmbeddedHash(oldRes)
			if err != nil {
				b.add(Narrowing, reasonUnparseable)
				break
			}
			if oldHash == newHash {
				break // resource unchanged
			}
		}
		if slices.Contains(in.EarlierResourceHashes, newHash) {
			b.add(Revert, reasonRevert)
			break
		}
		classifyResource(b, oldRes, newRes)
	}
	return b.result(), nil
}

// resourceOf decodes spec.resource. A nil spec or an absent resource gives nil, nil.
func resourceOf(s *v1alpha1.ManagedPolicySpec) (*unstructured.Unstructured, error) {
	if s == nil {
		return nil, nil
	}
	u, err := s.ResourceObject()
	if err != nil {
		return nil, err
	}
	if u != nil && (u.GetAPIVersion() == "" || u.GetKind() == "") {
		return nil, errors.New("embedded object without apiVersion or kind")
	}
	return u, nil
}

func classifyResource(b *builder, oldRes, newRes *unstructured.Unstructured) {
	k, ok := kinds.Lookup(newRes.GetAPIVersion(), newRes.GetKind())
	if !ok {
		b.add(Narrowing, reasonUnknownKind)
		return
	}
	cilium := k.Family == kinds.FamilyCiliumNamespaced || k.Family == kinds.FamilyCiliumClusterwide
	if oldRes != nil && (oldRes.GetAPIVersion() != newRes.GetAPIVersion() || oldRes.GetKind() != newRes.GetKind()) {
		b.add(FirstPolicy, reasonKindChanged)
		b.add(Narrowing, reasonKindChanged)
		if cilium {
			if rules, err := parseRules(newRes); err != nil || hasDenyOrL7(rules) {
				b.add(DenyOrL7, reasonDenyOrL7First)
			}
		}
		return
	}
	switch k.Family {
	case kinds.FamilyGatewayRoutes:
		b.add(Route, reasonRoute)
		return
	case kinds.FamilyTetragonNamespaced, kinds.FamilyTetragonClusterwide:
		// M4 refines this. Observe-only Tetragon policies enforce nothing.
		if enforcing(newRes.Object["spec"]) || (oldRes != nil && enforcing(oldRes.Object["spec"])) {
			b.add(TetragonEnforce, reasonTetragon)
		}
		return
	}
	newRules, err := parseRules(newRes)
	if err != nil {
		b.add(Narrowing, reasonUnparseable)
		return
	}
	if oldRes == nil {
		b.add(FirstPolicy, reasonFirst)
		if hasDenyOrL7(newRules) {
			b.add(DenyOrL7, reasonDenyOrL7First)
		}
		return
	}
	if _, err := parseRules(oldRes); err != nil {
		b.add(Narrowing, reasonUnparseable)
		return
	}
	b.add(Narrowing, reasonAnyUpdate) // M0.05-T4 replaces this with compareRules
}

// enforcing reports whether a Tetragon spec holds a matchActions entry with an
// enforcement action anywhere.
func enforcing(v any) bool {
	switch t := v.(type) {
	case map[string]any:
		if acts, ok := t["matchActions"].([]any); ok {
			for _, a := range acts {
				if m, ok := a.(map[string]any); ok {
					if s, ok := m["action"].(string); ok && slices.Contains(tetragonEnforceActions, strings.ToLower(s)) {
						return true
					}
				}
			}
		}
		for _, e := range t {
			if enforcing(e) {
				return true
			}
		}
	case []any:
		for _, e := range t {
			if enforcing(e) {
				return true
			}
		}
	}
	return false
}

// builder collects labels and the first reason given for each.
type builder struct {
	reasons map[Label]string
}

func newBuilder() *builder { return &builder{reasons: map[Label]string{}} }

func (b *builder) add(l Label, reason string) {
	if _, ok := b.reasons[l]; !ok {
		b.reasons[l] = reason
	}
}

func (b *builder) result() Result {
	labels := make([]Label, 0, len(b.reasons))
	for l := range b.reasons {
		labels = append(labels, l)
	}
	slices.Sort(labels)
	return Result{Labels: labels, Reasons: b.reasons}
}
```

**Step 5: Run it and watch it pass.**

```bash
go test ./internal/classify/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/classify` (this includes M0.01's `TestLabelRequirements` and `TestResultHas`).

**Step 6: Commit.**

```bash
gofmt -l internal/classify
make lint
git add internal/classify
git commit -F - <<'EOF'
feat(classify): label changes to spec.resource

FirstPolicy, Removal, Revert, Route, TetragonEnforce and DenyOrL7 for
first policies. Unparseable input and every Cilium update are
Narrowing until rule comparison lands.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.05-T4: Rule-by-rule comparison: WidenOnly, SelectorAdds, Narrowing, DenyOrL7

WidenOnly is syntactic (design §6): every old rule is unchanged, the only change is non-L7 allow rules appended in directions that already have rules, and selectors, deny rules, effective default-deny and the direction set are unchanged. It is sound because allows are a union.

Selectors become sets of canonical requirements (`matchLabels` key `k` value `v` is the requirement `k In [v]`), so the same selector written two ways compares equal. A requirement only in the new set can only match fewer endpoints (Narrowing); one only in the old set can only match more (SelectorAdds); both means both labels.

DESIGN DEVIATION: a direction that gains its first rule, or whose default-deny turns on, gets SelectorAdds (measured evidence), not Narrowing (consent only). Such a change flips every selected endpoint in that direction to default-deny, like a first policy. `description` and `log` are ignored, and "appended" is multiset containment, so rule order does not matter.

DESIGN DEVIATION: an allow rule that carries `fromRequires`, `toRequires` or `authentication` is never "appended" for WidenOnly; adding, changing or removing one is Narrowing. The design's soundness argument ("allows are a union") does not hold for these fields. Cilium 1.18's `language.rst` says `fromRequires` and `toRequires` "limit all ingress and egress traffic that applies to its endpoint selector", and 1.18 still accepts them. An `authentication` requirement wins when allow entries merge (`pkg/policy/types/entry.go`, `MapStateEntry.Merge`), so it also applies to traffic another rule allows.

**Files:**
- Create: `internal/classify/cilium_compare.go`
- Modify: `internal/classify/classify.go`
- Test: `internal/classify/classify_compare_test.go`

**Step 1: Write the failing test.**

`internal/classify/classify_compare_test.go`:

```go
package classify

import (
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/runtime"
)

func TestDescriptionAndLogAreIgnored(t *testing.T) {
	described := base + "description: reviewed in PR 7\nlog: {value: audit}\n"
	expect(t, "description and log only", labels(t, Input{Old: spec(cnp(t, base), nil), New: spec(cnp(t, described), nil)}))
}

func TestWidenOnly(t *testing.T) {
	appended := base + `- fromEndpoints: [{matchLabels: {app: batch}}]
  toPorts: [{ports: [{port: "9090", protocol: TCP}]}]
`
	expect(t, "allow appended", labels(t, Input{Old: spec(cnp(t, base), nil), New: spec(cnp(t, appended), nil)}), WidenOnly)
	l7Appended := base + `- fromEndpoints: [{matchLabels: {app: batch}}]
  toPorts: [{ports: [{port: "9090", protocol: TCP}], rules: {http: [{method: GET}]}}]
`
	expect(t, "L7 allow appended", labels(t, Input{Old: spec(cnp(t, base), nil), New: spec(cnp(t, l7Appended), nil)}), DenyOrL7)
	newSide := base + "egress: [{toEndpoints: [{matchLabels: {app: db}}]}]\n"
	expect(t, "allow into a new direction", labels(t, Input{Old: spec(cnp(t, base), nil), New: spec(cnp(t, newSide), nil)}), SelectorAdds)
	// fromRequires limits every rule of the endpoint (Cilium 1.18 still accepts it),
	// and an authentication requirement wins over other allows on the same traffic.
	requires := base + `- fromEndpoints: [{matchLabels: {app: batch}}]
  fromRequires: [{matchLabels: {env: prod}}]
`
	expect(t, "allow with fromRequires appended", labels(t, Input{Old: spec(cnp(t, base), nil), New: spec(cnp(t, requires), nil)}), Narrowing)
	auth := base + `- fromEndpoints: [{matchLabels: {app: web}}]
  authentication: {mode: required}
`
	expect(t, "allow with authentication appended", labels(t, Input{Old: spec(cnp(t, base), nil), New: spec(cnp(t, auth), nil)}), Narrowing)
}

func TestNarrowing(t *testing.T) {
	changed := strings.Replace(base, `"8080"`, `"8081"`, 1)
	expect(t, "allow changed", labels(t, Input{Old: spec(cnp(t, base), nil), New: spec(cnp(t, changed), nil)}), Narrowing)
	removedSide := "endpointSelector: {matchLabels: {app: api}}\negress: [{toEndpoints: [{}]}]\n"
	withEgress := base + "egress: [{toEndpoints: [{}]}]\n"
	expect(t, "direction removed", labels(t, Input{Old: spec(cnp(t, withEgress), nil), New: spec(cnp(t, removedSide), nil)}), Narrowing)
	off := base + "enableDefaultDeny: {ingress: false}\n"
	expect(t, "default-deny turned off", labels(t, Input{Old: spec(cnp(t, base), nil), New: spec(cnp(t, off), nil)}), Narrowing)
	expect(t, "default-deny turned on", labels(t, Input{Old: spec(cnp(t, off), nil), New: spec(cnp(t, base), nil)}), SelectorAdds)
	labelled := base + "labels: [{key: team, value: a}]\n"
	expect(t, "other field", labels(t, Input{Old: spec(cnp(t, base), nil), New: spec(cnp(t, labelled), nil)}), Narrowing)
}

func TestSelectorChanges(t *testing.T) {
	narrower := strings.Replace(base, "matchLabels: {app: api}", "matchLabels: {app: api, tier: web}", 1)
	broader := strings.Replace(base, "matchLabels: {app: api}", "matchLabels: {}", 1)
	swapped := strings.Replace(base, "matchLabels: {app: api}", "matchLabels: {app: other}", 1)
	sameAsExpr := strings.Replace(base, "matchLabels: {app: api}", "matchExpressions: [{key: app, operator: In, values: [api]}]", 1)
	old := spec(cnp(t, base), nil)
	expect(t, "narrower", labels(t, Input{Old: old, New: spec(cnp(t, narrower), nil)}), Narrowing)
	expect(t, "broader", labels(t, Input{Old: old, New: spec(cnp(t, broader), nil)}), SelectorAdds)
	expect(t, "swapped", labels(t, Input{Old: old, New: spec(cnp(t, swapped), nil)}), Narrowing, SelectorAdds)
	expect(t, "same selector, other form", labels(t, Input{Old: old, New: spec(cnp(t, sameAsExpr), nil)}))
}

func TestDenyChangesAndSpecs(t *testing.T) {
	deny := base + "ingressDeny: [{fromEntities: [world]}]\n"
	expect(t, "deny added", labels(t, Input{Old: spec(cnp(t, base), nil), New: spec(cnp(t, deny), nil)}), DenyOrL7)
	expect(t, "deny removed", labels(t, Input{Old: spec(cnp(t, deny), nil), New: spec(cnp(t, base), nil)}), DenyOrL7)

	withSpecs := func(n int) *runtime.RawExtension {
		var b strings.Builder
		b.WriteString(`{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","metadata":{"name":"api"},"specs":[`)
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteString(",")
			}
			b.WriteString(`{"endpointSelector":{"matchLabels":{"n":"` + string(rune('a'+i)) + `"}},"ingress":[{}]}`)
		}
		b.WriteString("]}")
		return raw(b.String())
	}
	expect(t, "specs entry added", labels(t, Input{Old: spec(withSpecs(1), nil), New: spec(withSpecs(2), nil)}), SelectorAdds)
	expect(t, "specs entry removed", labels(t, Input{Old: spec(withSpecs(2), nil), New: spec(withSpecs(1), nil)}), Narrowing)

	// Moving a deny rule to another specs entry moves it to other endpoints.
	denyAt := func(n int) *runtime.RawExtension {
		rules := []string{
			`{"endpointSelector":{"matchLabels":{"n":"a"}},"ingress":[{}]}`,
			`{"endpointSelector":{"matchLabels":{"n":"b"}},"ingress":[{}]}`,
		}
		rules[n] = strings.Replace(rules[n], `"ingress":[{}]`, `"ingress":[{}],"ingressDeny":[{"fromEntities":["world"]}]`, 1)
		return raw(`{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","metadata":{"name":"api"},"specs":[` + strings.Join(rules, ",") + `]}`)
	}
	expect(t, "deny moved to another specs entry", labels(t, Input{Old: spec(denyAt(0), nil), New: spec(denyAt(1), nil)}), DenyOrL7)
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/classify/
```

Expected: FAIL, with lines such as `description and log only: labels = [Narrowing], want []` and `allow appended: labels = [Narrowing], want [WidenOnly]`. The two new `fromRequires` and `authentication` cases already pass, because T3 labels every update Narrowing; they guard against a regression to WidenOnly.

**Step 3: Write the comparison.**

`internal/classify/cilium_compare.go`:

```go
package classify

import "slices"

// Fixed reason texts for Cilium rule comparison.
const (
	reasonRuleAdded       = "a rule entry (specs[]) is added, so new endpoints may be selected"
	reasonRuleRemoved     = "a rule entry (specs[]) is removed"
	reasonSelectorBroader = "the selector may match more endpoints"
	reasonSelectorNarrow  = "the selector may match fewer endpoints"
	reasonSelectorSwap    = "the selector is added or removed"
	reasonSideGained      = "a direction gains rules or turns default-deny on, so its endpoints flip to default-deny"
	reasonSideLost        = "a direction loses its rules or turns default-deny off"
	reasonAllowChanged    = "an existing allow rule is changed or removed"
	reasonRestrictive     = "an allow rule with fromRequires, toRequires or authentication is added, changed or removed; those fields restrict other rules of the same endpoints"
	reasonOtherChanged    = "a field other than rules, selectors, description and log changed"
	reasonWidenOnly       = "only non-L7 allow rules are appended to directions that already have rules"
)

// compareRules labels an update of a Cilium resource. Rules are matched by
// position: spec first, then specs in order. Deny and L7 rules are compared
// per rule and direction, because moving one to another rule moves it to
// other endpoints.
func compareRules(b *builder, old, new []rule) {
	widen, appended := true, false
	for i := 0; i < max(len(old), len(new)); i++ {
		switch {
		case i >= len(old):
			b.add(SelectorAdds, reasonRuleAdded)
			if hasDenyOrL7(new[i : i+1]) {
				b.add(DenyOrL7, reasonDenyOrL7)
			}
			widen = false
		case i >= len(new):
			b.add(Narrowing, reasonRuleRemoved)
			if hasDenyOrL7(old[i : i+1]) {
				b.add(DenyOrL7, reasonDenyOrL7)
			}
			widen = false
		default:
			w, a := compareRule(b, old[i], new[i])
			widen = widen && w
			appended = appended || a
		}
	}
	if widen && appended && len(b.reasons) == 0 {
		b.add(WidenOnly, reasonWidenOnly)
	}
}

// compareRule labels one rule pair. It returns whether the pair is still
// widen-only and whether any allow rule was appended.
func compareRule(b *builder, o, n rule) (widen, appended bool) {
	widen = compareSelector(b, o.endpointSelector, n.endpointSelector)
	widen = compareSelector(b, o.nodeSelector, n.nodeSelector) && widen
	for i := range sides {
		oHas := len(o.allow[i])+len(o.deny[i]) > 0
		nHas := len(n.allow[i])+len(n.deny[i]) > 0
		oDD := oHas && (o.defaultDeny[i] == nil || *o.defaultDeny[i])
		nDD := nHas && (n.defaultDeny[i] == nil || *n.defaultDeny[i])
		if (!oHas && nHas) || (!oDD && nDD) {
			b.add(SelectorAdds, reasonSideGained)
			widen = false
		}
		if (oHas && !nHas) || (oDD && !nDD) {
			b.add(Narrowing, reasonSideLost)
			widen = false
		}
		if !sameMultiset(o.deny[i], n.deny[i]) || !sameMultiset(o.allowL7[i], n.allowL7[i]) {
			b.add(DenyOrL7, reasonDenyOrL7)
			widen = false
		}
		if !sameMultiset(o.allowRestrict[i], n.allowRestrict[i]) {
			b.add(Narrowing, reasonRestrictive)
			widen = false
		}
		switch {
		case sameMultiset(o.allow[i], n.allow[i]):
		case subset(o.allow[i], n.allow[i]):
			appended = true
		default:
			b.add(Narrowing, reasonAllowChanged)
			widen = false
		}
	}
	if o.rest != n.rest {
		b.add(Narrowing, reasonOtherChanged)
		widen = false
	}
	return widen, appended
}

// compareSelector labels a selector change and reports whether it is unchanged.
// More requirements can only match fewer endpoints, fewer can only match more.
func compareSelector(b *builder, o, n *selectorReqs) bool {
	switch {
	case o == nil && n == nil:
		return true
	case o == nil || n == nil:
		b.add(SelectorAdds, reasonSelectorSwap)
		b.add(Narrowing, reasonSelectorSwap)
		return false
	}
	if slices.Equal(o.reqs, n.reqs) {
		return true
	}
	oInN, nInO := subset(o.reqs, n.reqs), subset(n.reqs, o.reqs)
	if !oInN {
		b.add(SelectorAdds, reasonSelectorBroader)
	}
	if !nInO {
		b.add(Narrowing, reasonSelectorNarrow)
	}
	return false
}

// sameMultiset reports whether a and b hold the same strings with the same counts.
func sameMultiset(a, b []string) bool {
	return len(a) == len(b) && subset(a, b)
}

// subset reports whether every element of a appears in b at least as often.
func subset(a, b []string) bool {
	counts := map[string]int{}
	for _, s := range b {
		counts[s]++
	}
	for _, s := range a {
		if counts[s] == 0 {
			return false
		}
		counts[s]--
	}
	return true
}
```

**Step 4: Replace the T3 placeholder in `classify.go`.** Two edits.

In `classifyResource`, replace:

```go
	if _, err := parseRules(oldRes); err != nil {
		b.add(Narrowing, reasonUnparseable)
		return
	}
	b.add(Narrowing, reasonAnyUpdate) // M0.05-T4 replaces this with compareRules
}
```

with:

```go
	oldRules, err := parseRules(oldRes)
	if err != nil {
		b.add(Narrowing, reasonUnparseable)
		return
	}
	compareRules(b, oldRules, newRules)
}
```

In the reason constants at the top, delete this line:

```go
	reasonAnyUpdate     = "the resource changed; every update counts as Narrowing until rules are compared"
```

**Step 5: Run it and watch it pass.**

```bash
gofmt -w internal/classify/classify.go
go test ./internal/classify/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/classify`.

**Step 6: Commit.**

```bash
gofmt -l internal/classify
make lint
git add internal/classify/classify.go internal/classify/cilium_compare.go internal/classify/classify_compare_test.go
git commit -F - <<'EOF'
feat(classify): compare Cilium rules for WidenOnly and selector changes

Syntactic WidenOnly, SelectorAdds and Narrowing from selector
requirement sets, direction and default-deny flips, changed allow
rules and allow rules with fromRequires, toRequires or
authentication, and DenyOrL7 for deny and L7 changes.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.05-T5: Static Cilium checks

Checks that need only the policy text: CNP-004, CNP-005, CNP-006, CNP-008, CNP-013 and CNP-014. They run on bare CNP/CCNP documents and on each embedded `resource` and `candidate`. CNP-008 looks for an egress DNS rule anywhere in the same object (spec and specs); a DNS rule in another policy is invisible offline, which is why `verify` does not gate on CNP-008 (T13).

L7 support per minor (verified in Cilium's upgrade notes and `pkg/policy/api/l4.go`): `l7proto` and `l7` are deprecated in 1.18, Kafka in 1.19, and all three are removed in 1.20. `withoutRemovedL7` gives the schema check (T6) a copy without them on 1.20, so a Kafka rule is reported once, as CNP-013, not also as an unknown field and a `oneOf` failure on the emptied `rules` object.

**Files:**
- Create: `internal/lint/cilium.go`
- Test: `internal/lint/cilium_test.go`

**Step 1: Write the failing test.**

`internal/lint/cilium_test.go`:

```go
package lint

import (
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/nomothetes/nomothetes/internal/findings"
)

// cnpObject returns a CiliumNetworkPolicy object with the given spec YAML.
func cnpObject(t *testing.T, specYAML string) map[string]any {
	t.Helper()
	var spec map[string]any
	if err := yaml.Unmarshal([]byte(specYAML), &spec); err != nil {
		t.Fatal(err)
	}
	return map[string]any{"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy", "metadata": map[string]any{"name": "api"}, "spec": spec}
}

// record returns an emit that renders "CODE detail".
func record() emit {
	return func(code findings.Code, detail string) findings.Finding {
		return findings.New(code, findings.Observed{Detail: detail})
	}
}

func summary(fs []findings.Finding) string {
	var parts []string
	for _, f := range fs {
		parts = append(parts, string(f.Code)+" "+f.Observed.Detail)
	}
	return strings.Join(parts, "|")
}

func TestCiliumFindings(t *testing.T) {
	cases := []struct {
		name, spec, want string
	}{
		{"deny-all rule", "endpointSelector: {}\ningress: [{}]\n", "CNP-004 p.spec.ingress[0]"},
		{"world entity", "endpointSelector: {}\negress: [{toEntities: [world]}]\n", "CNP-005 p.spec.egress[0].toEntities"},
		{"all entity", "endpointSelector: {}\ningress: [{fromEntities: [all]}]\n", "CNP-005 p.spec.ingress[0].fromEntities"},
		{"cidr", "endpointSelector: {}\negress: [{toCIDRSet: [{cidr: 10.0.0.0/8}]}]\n", "CNP-005 p.spec.egress[0].toCIDRSet"},
		{"wildcard fqdn with dns", "endpointSelector: {}\negress:\n- toFQDNs: [{matchPattern: '*.example.com'}]\n- toPorts: [{ports: [{port: '53', protocol: UDP}], rules: {dns: [{matchPattern: '*'}]}}]\n", "CNP-005 p.spec.egress[0].toFQDNs"},
		{"node selector", "nodeSelector: {matchLabels: {role: db}}\ningress: [{fromEntities: [cluster]}]\n", "CNP-006 p.spec.nodeSelector"},
		{"fqdn without dns", "endpointSelector: {}\negress: [{toFQDNs: [{matchName: api.example.com}]}]\n", "CNP-008 p.spec.egress[0].toFQDNs"},
		{"dns rule only on ingress", "endpointSelector: {}\negress: [{toFQDNs: [{matchName: a.example}]}]\ningress:\n- toPorts: [{ports: [{port: '53', protocol: UDP}], rules: {dns: [{matchName: a.example}]}}]\n", "CNP-008 p.spec.egress[0].toFQDNs"},
		{"clean", "endpointSelector: {}\ningress: [{fromEndpoints: [{matchLabels: {app: web}}]}]\n", ""},
	}
	for _, c := range cases {
		got := summary(ciliumFindings(cnpObject(t, c.spec), "p", 20, record()))
		if got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestCiliumFindingsWalksSpecs(t *testing.T) {
	obj := map[string]any{"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy", "specs": []any{
		map[string]any{"endpointSelector": map[string]any{}, "ingress": []any{map[string]any{"fromEndpoints": []any{map[string]any{}}}}},
		map[string]any{"endpointSelector": map[string]any{}, "egress": []any{map[string]any{}}},
	}}
	if got := summary(ciliumFindings(obj, "", 20, record())); got != "CNP-004 specs[1].egress[0]" {
		t.Fatalf("got %q", got)
	}
}

func TestL7Support(t *testing.T) {
	cases := []struct {
		ruleType string
		minor    int
		want     l7Status
	}{
		{"kafka", 18, l7Supported}, {"kafka", 19, l7Deprecated}, {"kafka", 20, l7Removed},
		{"l7proto", 18, l7Deprecated}, {"l7proto", 19, l7Deprecated}, {"l7proto", 20, l7Removed},
		{"l7", 18, l7Deprecated}, {"l7", 20, l7Removed},
	}
	for _, c := range cases {
		if got := l7Support(c.ruleType, c.minor); got != c.want {
			t.Errorf("l7Support(%s, %d) = %d, want %d", c.ruleType, c.minor, got, c.want)
		}
	}
}

func TestWithoutRemovedL7(t *testing.T) {
	obj := cnpObject(t, "endpointSelector: {}\ningress:\n- toPorts:\n  - {ports: [{port: '9092', protocol: TCP}], rules: {kafka: [{topic: a}]}}\n  - {ports: [{port: '80', protocol: TCP}], rules: {http: [{method: GET}], l7proto: x}}\n")
	got := withoutRemovedL7(obj)
	ports := got["spec"].(map[string]any)["ingress"].([]any)[0].(map[string]any)["toPorts"].([]any)
	if _, ok := ports[0].(map[string]any)["rules"]; ok {
		t.Fatal("a rules object left empty must be dropped")
	}
	rules := ports[1].(map[string]any)["rules"].(map[string]any)
	if _, ok := rules["l7proto"]; ok || rules["http"] == nil {
		t.Fatalf("rules = %v", rules)
	}
	orig := obj["spec"].(map[string]any)["ingress"].([]any)[0].(map[string]any)["toPorts"].([]any)[0].(map[string]any)
	if _, ok := orig["rules"]; !ok {
		t.Fatal("the input must not be modified")
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/lint/
```

Expected: a build failure, `undefined: emit`, `undefined: ciliumFindings`, `undefined: l7Support` and similar.

**Step 3: Write the implementation.**

`internal/lint/cilium.go`:

```go
package lint

import (
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/runtime"

	"github.com/nomothetes/nomothetes/internal/bundles"
	"github.com/nomothetes/nomothetes/internal/findings"
)

// emit builds one finding for the document being linted.
type emit func(code findings.Code, detail string) findings.Finding

// worldEntities are the entities that cover traffic outside the cluster.
var worldEntities = map[string]bool{"world": true, "world-ipv4": true, "world-ipv6": true, "all": true}

// cidrFields are peer fields that name addresses outside label selection.
var cidrFields = []string{"fromCIDR", "fromCIDRSet", "toCIDR", "toCIDRSet", "toGroups"}

// removedL7Types are the L7 rule types Cilium 1.20 removed.
var removedL7Types = []string{"kafka", "l7proto", "l7"}

// l7Status is what a Cilium minor says about one L7 rule type.
type l7Status int

const (
	l7Supported l7Status = iota
	l7Deprecated
	l7Removed
)

// l7Support returns the status of an L7 rule type on a Cilium minor:
// l7proto and l7 (proxylib) are deprecated in 1.18, Kafka in 1.19, and all
// three are removed in 1.20.
func l7Support(ruleType string, minor int) l7Status {
	switch {
	case minor >= 20:
		return l7Removed
	case ruleType == "kafka" && minor == 19:
		return l7Deprecated
	case ruleType != "kafka":
		return l7Deprecated
	}
	return l7Supported
}

// ciliumFindings runs the static checks on one CNP or CCNP object. prefix is
// the object's path inside the document ("" for a bare object, or
// "spec.resource" and "spec.candidate" inside a ManagedPolicy).
func ciliumFindings(obj map[string]any, prefix string, minor int, f emit) []findings.Finding {
	if minor == 0 {
		minor = bundles.NewestCiliumMinor
	}
	var out []findings.Finding
	at := func(p string) string {
		if prefix == "" {
			return p
		}
		return prefix + "." + p
	}
	fqdnAt, hasDNS := "", false
	for _, rs := range ruleSets(obj) {
		path, r := rs.path, rs.rule
		if _, ok := r["nodeSelector"]; ok {
			out = append(out, f(findings.CNP006, at(path+".nodeSelector")))
		}
		for _, side := range []string{"ingress", "egress"} {
			list, _ := r[side].([]any)
			for j, e := range list {
				item, ok := e.(map[string]any)
				if !ok {
					continue // the schema check reports it
				}
				here := at(fmt.Sprintf("%s.%s[%d]", path, side, j))
				if len(item) == 0 {
					out = append(out, f(findings.CNP004, here))
					continue
				}
				if p := worldPeer(item); p != "" {
					out = append(out, f(findings.CNP005, here+"."+p))
				}
				if fq, ok := item["toFQDNs"].([]any); ok && len(fq) > 0 && fqdnAt == "" {
					fqdnAt = here + ".toFQDNs"
				}
				ports, _ := item["toPorts"].([]any)
				for k, pe := range ports {
					pr, _ := pe.(map[string]any)
					rules, _ := pr["rules"].(map[string]any)
					if dns, ok := rules["dns"].([]any); ok && len(dns) > 0 && side == "egress" {
						hasDNS = true
					}
					for _, t := range removedL7Types {
						if !nonEmpty(rules[t]) {
							continue
						}
						where := fmt.Sprintf("%s.toPorts[%d].rules.%s", here, k, t)
						switch l7Support(t, minor) {
						case l7Removed:
							out = append(out, f(findings.CNP013, where))
						case l7Deprecated:
							out = append(out, f(findings.CNP014, where))
						}
					}
				}
			}
		}
	}
	if fqdnAt != "" && !hasDNS {
		out = append(out, f(findings.CNP008, fqdnAt))
	}
	return out
}

// withoutRemovedL7 returns a copy of obj without the L7 rule types Cilium 1.20
// removed, and without any rules object that becomes empty. CNP-013 reports
// those rules; the schema check must not report them again.
func withoutRemovedL7(obj map[string]any) map[string]any {
	c := runtime.DeepCopyJSON(obj)
	for _, rs := range ruleSets(c) {
		for _, side := range []string{"ingress", "egress"} {
			list, _ := rs.rule[side].([]any)
			for _, e := range list {
				item, _ := e.(map[string]any)
				ports, _ := item["toPorts"].([]any)
				for _, pe := range ports {
					pr, _ := pe.(map[string]any)
					rules, ok := pr["rules"].(map[string]any)
					if !ok {
						continue
					}
					for _, t := range removedL7Types {
						delete(rules, t)
					}
					if len(rules) == 0 {
						delete(pr, "rules")
					}
				}
			}
		}
	}
	return c
}

// ruleSet is one Cilium rule object and its path.
type ruleSet struct {
	path string
	rule map[string]any
}

// ruleSets returns the "spec" and "specs[i]" rule objects, in order.
func ruleSets(obj map[string]any) []ruleSet {
	var out []ruleSet
	if s, ok := obj["spec"].(map[string]any); ok {
		out = append(out, ruleSet{"spec", s})
	}
	if list, ok := obj["specs"].([]any); ok {
		for i, e := range list {
			if s, ok := e.(map[string]any); ok {
				out = append(out, ruleSet{fmt.Sprintf("specs[%d]", i), s})
			}
		}
	}
	return out
}

// worldPeer returns the first peer field of an allow rule that reaches world,
// a CIDR or a wildcard FQDN, or "".
func worldPeer(item map[string]any) string {
	for _, k := range []string{"fromEntities", "toEntities"} {
		list, _ := item[k].([]any)
		for _, e := range list {
			if s, ok := e.(string); ok && worldEntities[s] {
				return k
			}
		}
	}
	for _, k := range cidrFields {
		if nonEmpty(item[k]) {
			return k
		}
	}
	list, _ := item["toFQDNs"].([]any)
	for _, e := range list {
		m, _ := e.(map[string]any)
		if p, ok := m["matchPattern"].(string); ok && strings.Contains(p, "*") {
			return "toFQDNs"
		}
	}
	return ""
}

func nonEmpty(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case []any:
		return len(t) > 0
	case map[string]any:
		return len(t) > 0
	case string:
		return t != ""
	}
	return true
}
```

**Step 4: Run it and watch it pass.**

```bash
go test ./internal/lint/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/lint` (M0.01's stub test for `Documents` and `Changed` still passes; T6 and T8 replace it).

**Step 5: Commit.**

```bash
gofmt -l internal/lint
make lint
git add internal/lint/cilium.go internal/lint/cilium_test.go
git commit -F - <<'EOF'
feat(lint): add static Cilium checks

CNP-004 deny-all rules, CNP-005 world, CIDR and wildcard FQDN peers,
CNP-006 nodeSelector, CNP-008 toFQDNs without a DNS rule, and
CNP-013/CNP-014 for L7 types removed or deprecated per Cilium minor.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.05-T6: `lint.Documents` and `lint.Paths`

Per document: a parse error is SPEC-001. A ManagedPolicy or ClusterManagedPolicy is validated against our CRD bundle (schema and CEL, SPEC-002), each embedded Cilium object against the chosen Cilium bundle (SPEC-002) and the static checks (T5); if the schema is clean, `render.Render` runs and any error is SPEC-003 (M0.02 also refuses `nodeSelector` in a CNP, several L7 types in one `toPorts` entry and Kafka on 1.20, so those may carry SPEC-003 next to CNP-006 or CNP-013; a ManagedPolicy file without `metadata.namespace` is rendered in the namespace its embedded objects name, or `default`, because M0.02 needs an owner namespace and a file may leave it to the applier); the `accepted` annotation gives BYPASS-001 (its text capped at 1024 bytes), and malformed `promotion`, `adopt` or `consents` annotations give SPEC-002. A `consents` value must parse with M0.01's `findings.ParseConsentAnnotation` (design §16.3 item 3): entries `<consent>@sha256:<64 hex>`, comma-separated, no whitespace. The unbound list of earlier drafts (`narrowing,deny-l7`) is malformed. An entry bound to other content is well-formed here; T9 decides whether it matches a change. Bare CNP/CCNP documents get the schema and static checks. Other kinds, `nomothetes.yaml`, `kustomization.yaml` and anything under `.nomo/` or `.github/` are skipped. Findings carry the document's first line and a repository-relative path (`RepoRelative` resolves symlinks in the root and in the path's directory, so `/var` and `/private/var` on macOS agree), pass through the ignore file, and are sorted.

M0.01 created `stub.go` with stubs for `Documents`, `Paths` and `Changed`. This task removes the first two from it; T8 deletes the file.

**Files:**
- Create: `internal/lint/documents.go`
- Modify: `internal/lint/stub.go`, `internal/lint/stub_test.go`
- Test: `internal/lint/documents_test.go`

**Step 1: Write the failing test.**

`internal/lint/documents_test.go`:

```go
package lint

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/manifest"
)

// mpYAML is a valid ManagedPolicy whose candidate spec is the given YAML,
// indented under "spec:" of the candidate (6 spaces).
func mpYAML(name, namespace, candidateSpec string) string {
	return `apiVersion: policy.nomothetes.io/v1alpha1
kind: ManagedPolicy
metadata:
  name: ` + name + `
  namespace: ` + namespace + `
spec:
  candidate:
    apiVersion: cilium.io/v2
    kind: CiliumNetworkPolicy
    metadata: {name: ` + name + `}
    spec:
` + indent(candidateSpec, "      ")
}

func indent(s, pre string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, l := range lines {
		lines[i] = pre + l
	}
	return strings.Join(lines, "\n") + "\n"
}

const okSpec = `endpointSelector: {matchLabels: {app: api}}
ingress:
- fromEndpoints: [{matchLabels: {app: web}}]
  toPorts: [{ports: [{port: "8080", protocol: TCP}]}]
`

func lintText(t *testing.T, path, text string, opts Options) []findings.Finding {
	t.Helper()
	fs, err := Documents(manifest.Parse(path, []byte(text)), opts)
	if err != nil {
		t.Fatalf("Documents: %v", err)
	}
	return fs
}

func codes(fs []findings.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, string(f.Code))
	}
	return out
}

func has(fs []findings.Finding, code findings.Code) bool {
	for _, f := range fs {
		if f.Code == code {
			return true
		}
	}
	return false
}

// findDetail returns the first finding with code whose detail contains part.
func findDetail(fs []findings.Finding, code findings.Code, part string) findings.Finding {
	for _, f := range fs {
		if f.Code == code && strings.Contains(f.Observed.Detail, part) {
			return f
		}
	}
	return findings.Finding{}
}

func find(fs []findings.Finding, code findings.Code) findings.Finding {
	for _, f := range fs {
		if f.Code == code {
			return f
		}
	}
	return findings.Finding{}
}

func TestValidPolicyHasNoFindings(t *testing.T) {
	fs := lintText(t, "p.yaml", mpYAML("api", "shop", okSpec), Options{})
	if len(fs) != 0 {
		t.Fatalf("findings = %v", fs)
	}
}

func TestPolicyWithoutNamespaceIsRendered(t *testing.T) {
	text := strings.Replace(mpYAML("api", "shop", okSpec), "  namespace: shop\n", "", 1)
	if fs := lintText(t, "p.yaml", text, Options{}); len(fs) != 0 {
		t.Fatalf("a file may leave the namespace to the applier: %v", fs)
	}
	clash := strings.Replace(text, "metadata: {name: api}", "metadata: {name: api, namespace: a}", 1)
	clash = strings.Replace(clash, "  candidate:", "  resource:\n    apiVersion: cilium.io/v2\n    kind: CiliumNetworkPolicy\n    metadata: {name: api, namespace: b}\n    spec: {endpointSelector: {}, ingress: [{}]}\n  candidate:", 1)
	if fs := lintText(t, "p.yaml", clash, Options{}); !has(fs, findings.SPEC003) {
		t.Fatalf("embedded objects in two namespaces must be refused: %v", fs)
	}
}

func TestParseErrorIsSPEC001(t *testing.T) {
	fs := lintText(t, "bad.yaml", "apiVersion: v1\nkind: [unclosed\n", Options{})
	if len(fs) != 1 || fs[0].Code != findings.SPEC001 || fs[0].Observed.File != "bad.yaml" || fs[0].Line != 1 {
		t.Fatalf("findings = %+v", fs)
	}
}

func TestSchemaAndCELViolationsAreSPEC002(t *testing.T) {
	typo := strings.Replace(mpYAML("api", "shop", okSpec), "endpointSelector", "endpointSelectr", 1)
	fs := lintText(t, "p.yaml", typo, Options{})
	if f := findDetail(fs, findings.SPEC002, "spec.candidate.spec.endpointSelectr: unknown field"); f.Code == "" {
		t.Fatalf("findings = %+v", fs)
	}
	wrongName := strings.Replace(mpYAML("api", "shop", okSpec), "metadata: {name: api}", "metadata: {name: other}", 1)
	fs = lintText(t, "p.yaml", wrongName, Options{})
	if f := findDetail(fs, findings.SPEC002, "embedded metadata.name must be empty or equal metadata.name"); f.Code == "" {
		t.Fatalf("findings = %+v", fs)
	}
}

func TestRendererRefusalIsSPEC003(t *testing.T) {
	text := strings.Replace(mpYAML("api", "shop", okSpec), "metadata: {name: api}", "metadata: {name: api, finalizers: [x.example/keep]}", 1)
	fs := lintText(t, "p.yaml", text, Options{})
	f := find(fs, findings.SPEC003)
	if f.Code == "" || !strings.Contains(f.Observed.Detail, "finalizers") {
		t.Fatalf("findings = %+v", fs)
	}
}

func TestStaticChecksRunOnEmbeddedObjects(t *testing.T) {
	fs := lintText(t, "p.yaml", mpYAML("api", "shop", "endpointSelector: {}\negress: [{toFQDNs: [{matchName: a.example}]}]\n"), Options{})
	f := find(fs, findings.CNP008)
	if f.Observed.Detail != "spec.candidate.spec.egress[0].toFQDNs" || f.Observed.Namespace != "shop" || f.Observed.Name != "api" || f.Line != 1 {
		t.Fatalf("findings = %+v", fs)
	}
}

func TestL7TypesPerCiliumMinor(t *testing.T) {
	kafka := "endpointSelector: {}\ningress:\n- toPorts: [{ports: [{port: '9092', protocol: TCP}], rules: {kafka: [{topic: orders}]}}]\n"
	l7proto := "endpointSelector: {}\ningress:\n- toPorts: [{ports: [{port: '9000', protocol: TCP}], rules: {l7proto: r2d2, l7: [{cmd: READ}]}}]\n"
	cases := []struct {
		spec  string
		minor int
		want  []string
	}{
		{kafka, 20, []string{"CNP-013"}},
		{kafka, 0, []string{"CNP-013"}},
		{kafka, 19, []string{"CNP-014"}},
		{kafka, 18, nil},
		{l7proto, 18, []string{"CNP-014", "CNP-014"}},
		{l7proto, 20, []string{"CNP-013", "CNP-013"}},
	}
	for _, c := range cases {
		fs := lintText(t, "p.yaml", mpYAML("api", "shop", c.spec), Options{CiliumMinor: c.minor})
		var got []string
		for _, code := range codes(fs) {
			if code == "CNP-013" || code == "CNP-014" || code == "SPEC-002" {
				got = append(got, code) // SPEC-003 may come from the renderer (M0.02)
			}
		}
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("minor %d: codes = %v, want %v", c.minor, got, c.want)
		}
	}
}

func TestBareCiliumPolicyIsLinted(t *testing.T) {
	bare := "apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata: {name: api}\nspec:\n" + indent("endpointSelector: {}\ningress: [{}]\n", "  ")
	fs := lintText(t, "cnp.yaml", bare, Options{})
	if len(fs) != 1 || fs[0].Code != findings.CNP004 || fs[0].Observed.Detail != "spec.ingress[0]" {
		t.Fatalf("findings = %+v", fs)
	}
	other := "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: x}\n"
	if fs := lintText(t, "cm.yaml", other, Options{}); len(fs) != 0 {
		t.Fatalf("other kinds must be skipped: %v", fs)
	}
}

func TestNonPolicyFilesAreSkipped(t *testing.T) {
	for _, p := range []string{"nomothetes.yaml", "a/kustomization.yaml", ".nomo/ignore.yaml", ".github/workflows/ci.yaml"} {
		if fs := lintText(t, p, "key: [unclosed\n", Options{}); len(fs) != 0 {
			t.Errorf("%s must be skipped: %v", p, fs)
		}
	}
}

func TestAnnotations(t *testing.T) {
	text := strings.Replace(mpYAML("api", "shop", okSpec), "  namespace: shop\n",
		"  namespace: shop\n  annotations:\n    policy.nomothetes.io/accepted: incident 42, approved by on-call\n    policy.nomothetes.io/promotion: '{\"mp\":\"u\"}'\n    policy.nomothetes.io/consents: 'narrowing, deny-l7'\n", 1)
	fs := lintText(t, "p.yaml", text, Options{})
	b := find(fs, findings.BYPASS001)
	if b.Observed.Detail != "incident 42, approved by on-call" || b.Message != "GATE BYPASSED BY ANNOTATION" {
		t.Fatalf("BYPASS-001 = %+v", b)
	}
	var details []string
	for _, f := range fs {
		if f.Code == findings.SPEC002 {
			details = append(details, f.Observed.Detail)
		}
	}
	joined := strings.Join(details, "|")
	if !strings.Contains(joined, "policy.nomothetes.io/promotion") || !strings.Contains(joined, "policy.nomothetes.io/consents") {
		t.Fatalf("SPEC-002 details = %v", details)
	}
	long := strings.Replace(text, "incident 42, approved by on-call", strings.Repeat("x", 2000), 1)
	if d := find(lintText(t, "p.yaml", long, Options{}), findings.BYPASS001).Observed.Detail; len(d) > 1024+len(" (cut)") {
		t.Fatalf("accepted text not capped: %d bytes", len(d))
	}
}

func TestConsentsAnnotationMustBeBound(t *testing.T) {
	h := "sha256:" + strings.Repeat("ab", 32)
	withConsents := func(v string) []findings.Finding {
		text := strings.Replace(mpYAML("api", "shop", okSpec), "  namespace: shop\n",
			"  namespace: shop\n  annotations:\n    policy.nomothetes.io/consents: "+v+"\n", 1)
		return lintText(t, "p.yaml", text, Options{})
	}
	// The bound form, as nomo apply writes it and PR.md prints it. An entry
	// bound to other content is well-formed; lint --changed decides whether
	// it matches the change (T9).
	if fs := withConsents("deny-l7@" + h + ",inconclusive@" + h + ",narrowing@sha256:" + strings.Repeat("0", 64)); len(fs) != 0 {
		t.Fatalf("a bound value is well-formed: %v", fs)
	}
	for v, want := range map[string]string{
		"narrowing":                         "not bound to a spec hash",
		"narrowing@sha256:ABC":              "is not sha256:<64 lowercase hex>",
		"narrowing@" + h + ",,deny-l7@" + h: "empty entry",
		"bogus@" + h:                        `unknown consent "bogus"`,
	} {
		f := find(withConsents(v), findings.SPEC002)
		if !strings.HasPrefix(f.Observed.Detail, "policy.nomothetes.io/consents: ") || !strings.Contains(f.Observed.Detail, want) {
			t.Errorf("%s: SPEC-002 = %+v, want %q", v, f, want)
		}
	}
}

func TestIgnoreHidesNonBlocking(t *testing.T) {
	ign, err := findings.ParseIgnore([]byte("ignore:\n- {code: CNP-004, target: shop/api, reason: visibility, expires: \"2027-01-01\"}\n"))
	if err != nil {
		t.Fatal(err)
	}
	text := mpYAML("api", "shop", "endpointSelector: {}\ningress: [{}]\n")
	opts := Options{Ignore: ign, Now: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	if fs := lintText(t, "p.yaml", text, opts); len(fs) != 0 {
		t.Fatalf("CNP-004 must be ignored: %v", fs)
	}
	opts.Now = time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	if fs := lintText(t, "p.yaml", text, opts); !has(fs, findings.CNP004) {
		t.Fatalf("an expired entry must not hide CNP-004: %v", fs)
	}
}

func TestRepoRelativeResolvesSymlinks(t *testing.T) {
	real := t.TempDir()
	if err := os.MkdirAll(filepath.Join(real, "nomothetes", "dev"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		root, p, want string
		ok            bool
	}{
		{real, filepath.Join(link, "nomothetes", "dev"), "nomothetes/dev", true},
		{link, filepath.Join(real, "nomothetes", "dev", "a.yaml"), "nomothetes/dev/a.yaml", true},
		{real, real, ".", true},
		{link, filepath.Join(real, "not", "yet", "there.yaml"), "not/yet/there.yaml", true},
		{real, filepath.Dir(real), "", false},
	}
	for _, c := range cases {
		got, ok := RepoRelative(c.root, c.p)
		if got != c.want || ok != c.ok {
			t.Errorf("RepoRelative(%s, %s) = %q, %v; want %q, %v", c.root, c.p, got, ok, c.want, c.ok)
		}
	}
}
```

**Step 2: Keep only the `Changed` stub.** Replace the whole of `internal/lint/stub.go` with:

```go
package lint

import (
	"context"
	"errors"
)

// ErrNotImplemented is returned by the stubs until M0.05 lands.
var ErrNotImplemented = errors.New("lint: not implemented (work package M0.05)")

// Changed lints every MP or CMP document changed between Base and the working
// tree, labels each change with classify, and reports CLS-*, REV-001,
// BYPASS-001, CFG-001 and LAYOUT-001 findings. It runs git in RepoRoot.
func Changed(ctx context.Context, opts ChangedOptions) (*ChangedResult, error) {
	return nil, ErrNotImplemented
}
```

Replace the whole of `internal/lint/stub_test.go` with:

```go
package lint

import (
	"context"
	"errors"
	"testing"
)

// M0.05-T8 deletes this file together with stub.go.
func TestChangedStubReturnsNotImplemented(t *testing.T) {
	if _, err := Changed(context.Background(), ChangedOptions{}); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("Changed stub = %v", err)
	}
}
```

**Step 3: Run it and watch it fail.**

```bash
go test ./internal/lint/
```

Expected: a build failure, `undefined: Documents` and `undefined: RepoRelative`.

**Step 4: Write the implementation.** `lintPolicy` takes `rel` already; T7 uses it for the layout check.

`internal/lint/documents.go`:

```go
package lint

import (
	"encoding/json"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"k8s.io/apimachinery/pkg/runtime"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/bundles"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/manifest"
	"github.com/nomothetes/nomothetes/internal/render"
	"github.com/nomothetes/nomothetes/internal/workspace"
)

// skippedNames are YAML files in a GitOps repository that are not policies.
var skippedNames = []string{workspace.FileName, "kustomization.yaml", "kustomization.yml"}

// skippedDirs are directory names whose YAML files are never policies.
var skippedDirs = []string{".nomo", ".github"}

// Documents lints parsed documents. It returns findings, already filtered
// through Options.Ignore; the error is for internal failures only.
func Documents(docs []manifest.Document, opts Options) ([]findings.Finding, error) {
	out := []findings.Finding{}
	for _, d := range docs {
		out = append(out, lintDocument(d, opts)...)
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	kept, _ := opts.Ignore.Apply(out, now)
	if kept == nil {
		kept = []findings.Finding{}
	}
	findings.Sort(kept)
	return kept, nil
}

// Paths reads files and directories with manifest.ReadPaths and lints them.
func Paths(paths []string, opts Options) ([]findings.Finding, error) {
	docs, err := manifest.ReadPaths(paths)
	if err != nil {
		return nil, err
	}
	return Documents(docs, opts)
}

// skipPath reports whether a repository-relative path is never a policy file.
func skipPath(rel string) bool {
	if slices.Contains(skippedNames, path.Base(rel)) {
		return true
	}
	for _, seg := range strings.Split(path.Dir(rel), "/") {
		if slices.Contains(skippedDirs, seg) {
			return true
		}
	}
	return false
}

// relPath returns p relative to root with forward slashes. When root is ""
// or p is outside root, it returns p cleaned.
func relPath(p, root string) string {
	if root != "" {
		if rel, ok := RepoRelative(root, p); ok {
			return rel
		}
	}
	return filepath.ToSlash(filepath.Clean(p))
}

// RepoRelative returns p relative to root, with forward slashes. Symlinks in
// root and in p's directory are resolved first (the longest part that
// exists), so a path under /var and a root under /private/var (macOS) agree.
// p's last element is kept, so a linked file keeps its own name. ok is false
// when p is outside root.
func RepoRelative(root, p string) (rel string, ok bool) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", false
	}
	absP, err := filepath.Abs(p)
	if err != nil {
		return "", false
	}
	absRoot = resolveExisting(absRoot)
	absP = filepath.Join(resolveExisting(filepath.Dir(absP)), filepath.Base(absP))
	r, err := filepath.Rel(absRoot, absP)
	if err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
		return "", false
	}
	return filepath.ToSlash(r), true
}

// resolveExisting resolves symlinks in the longest existing prefix of the
// absolute path p and appends the rest unchanged.
func resolveExisting(p string) string {
	rest := ""
	for cur := p; ; {
		if r, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Join(r, rest)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return p
		}
		rest = filepath.Join(filepath.Base(cur), rest)
		cur = parent
	}
}

func lintDocument(d manifest.Document, opts Options) []findings.Finding {
	rel := relPath(d.Path, opts.RepoRoot)
	if skipPath(rel) {
		return nil
	}
	obs := findings.Observed{File: rel}
	if d.Policy != nil {
		obs.Kind, obs.Namespace, obs.Name = d.Policy.PolicyKind(), d.Policy.GetNamespace(), d.Policy.GetName()
	} else if d.Object != nil {
		obs.Kind, obs.Namespace, obs.Name = d.Object.GetKind(), d.Object.GetNamespace(), d.Object.GetName()
	}
	f := func(code findings.Code, detail string) findings.Finding {
		o := obs
		o.Detail = detail
		fd := findings.New(code, o)
		fd.Line = d.Line
		return fd
	}
	switch {
	case d.Err != nil:
		return []findings.Finding{f(findings.SPEC001, d.Err.Error())}
	case d.Policy != nil:
		return lintPolicy(rel, d, opts, f)
	case d.Object != nil && isCilium(d.Object.GetAPIVersion(), d.Object.GetKind()):
		out := schemaFindings(d.Object.GetAPIVersion(), d.Object.GetKind(), d.Object.Object, "", opts.CiliumMinor, f)
		return append(out, ciliumFindings(d.Object.Object, "", opts.CiliumMinor, f)...)
	}
	return nil // not a policy kind lint knows
}

func lintPolicy(rel string, d manifest.Document, opts Options, f emit) []findings.Finding {
	p := d.Policy
	out := schemaFindings(v1alpha1.GroupVersion.String(), p.PolicyKind(), d.Object.Object, "", 0, f)
	schemaOK := len(out) == 0
	spec, _ := d.Object.Object["spec"].(map[string]any)
	for _, role := range []string{"resource", "candidate"} {
		emb, ok := spec[role].(map[string]any)
		if !ok {
			continue
		}
		apiVersion, _ := emb["apiVersion"].(string)
		kind, _ := emb["kind"].(string)
		if !isCilium(apiVersion, kind) {
			continue // our CRD's CEL rules already reject other kinds
		}
		embFs := schemaFindings(apiVersion, kind, emb, "spec."+role, opts.CiliumMinor, f)
		schemaOK = schemaOK && len(embFs) == 0
		out = append(out, embFs...)
		out = append(out, ciliumFindings(emb, "spec."+role, opts.CiliumMinor, f)...)
	}
	if schemaOK {
		owner := render.OwnerOf(p)
		if !p.ClusterScoped() && owner.Namespace == "" {
			// The file leaves the namespace to the applier (kubectl -n, Flux
			// targetNamespace). Render it in the namespace its embedded
			// objects name, or "default".
			owner.Namespace = embeddedNamespace(p, "default")
		}
		if _, err := render.Render(owner, p.PolicySpec(), render.Options{CiliumMinor: opts.CiliumMinor}); err != nil {
			out = append(out, f(findings.SPEC003, err.Error()))
		}
	}
	out = append(out, annotationFindings(p, f)...)
	return out
}

// embeddedNamespace returns the metadata.namespace of spec.resource, else of
// spec.candidate, or fallback when neither sets one.
func embeddedNamespace(p v1alpha1.PolicyObject, fallback string) string {
	for _, raw := range []*runtime.RawExtension{p.PolicySpec().Resource, p.PolicySpec().Candidate} {
		if raw == nil {
			continue
		}
		var obj struct {
			Metadata struct {
				Namespace string `json:"namespace"`
			} `json:"metadata"`
		}
		if json.Unmarshal(raw.Raw, &obj) == nil && obj.Metadata.Namespace != "" {
			return obj.Metadata.Namespace
		}
	}
	return fallback
}

// isCilium reports whether apiVersion and kind name a CNP or CCNP.
func isCilium(apiVersion, kind string) bool {
	return apiVersion == "cilium.io/v2" && (kind == "CiliumNetworkPolicy" || kind == "CiliumClusterwideNetworkPolicy")
}

// schemaFindings validates obj against its embedded bundle (SPEC-002). On
// Cilium 1.20 and later, removed L7 rule types are left to CNP-013.
func schemaFindings(apiVersion, kind string, obj map[string]any, prefix string, minor int, f emit) []findings.Finding {
	if minor == 0 {
		minor = bundles.NewestCiliumMinor
	}
	s, err := bundles.For(apiVersion, kind, minor)
	if err != nil {
		return []findings.Finding{f(findings.SPEC002, join(prefix, "")+err.Error())}
	}
	if isCilium(apiVersion, kind) && minor >= 20 {
		obj = withoutRemovedL7(obj)
	}
	var out []findings.Finding
	for _, v := range s.Validate(obj) {
		out = append(out, f(findings.SPEC002, join(prefix, v.Path)+v.Detail))
	}
	return out
}

// join formats "prefix.path: " for a finding detail.
func join(prefix, p string) string {
	switch {
	case prefix == "" && p == "":
		return ""
	case prefix == "":
		return p + ": "
	case p == "":
		return prefix + ": "
	}
	return prefix + "." + p + ": "
}

// annotationFindings reports BYPASS-001 and malformed Nomothetes annotations.
func annotationFindings(p v1alpha1.PolicyObject, f emit) []findings.Finding {
	var out []findings.Finding
	ann := p.GetAnnotations()
	if text, ok := ann[v1alpha1.AnnotationAccepted]; ok {
		out = append(out, f(findings.BYPASS001, capText(text, v1alpha1.MaxAcceptedLength)))
	}
	if v, ok := ann[v1alpha1.AnnotationPromotion]; ok {
		if _, err := v1alpha1.ParsePromotionRecord(v); err != nil {
			out = append(out, f(findings.SPEC002, err.Error()))
		}
	}
	if v, ok := ann[v1alpha1.AnnotationAdopt]; ok {
		if _, err := v1alpha1.ParseAdoptRef(v); err != nil {
			out = append(out, f(findings.SPEC002, err.Error()))
		}
	}
	if v, ok := ann[v1alpha1.AnnotationConsents]; ok {
		// Entries are <consent>@sha256:<hex>, bound to the spec they approve
		// (M0.01-T13). The parser rejects whitespace, unknown consents,
		// malformed hashes and the old unbound list.
		if _, err := findings.ParseConsentAnnotation(v); err != nil {
			out = append(out, f(findings.SPEC002, v1alpha1.AnnotationConsents+": "+err.Error()))
		}
	}
	return out
}

// capText cuts s to at most n bytes on a rune boundary.
func capText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + " (cut)"
}
```

**Step 5: Run it and watch it pass.**

```bash
go test ./internal/lint/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/lint`. `TestRendererRefusalIsSPEC003` exercises M0.02's renderer: an embedded `finalizers` list must be `InvalidSpec` (design §3). If it fails with "render: not implemented", M0.02 has not landed; finish it first.

**Step 6: Commit.**

```bash
gofmt -l internal/lint
make lint
git add internal/lint/documents.go internal/lint/documents_test.go internal/lint/stub.go internal/lint/stub_test.go
git commit -F - <<'EOF'
feat(lint): lint policy documents offline

Parse errors (SPEC-001), schema and CEL against the embedded bundles
(SPEC-002), renderer refusals (SPEC-003), static Cilium checks,
BYPASS-001 and malformed annotations, filtered through the ignore file.
A consents annotation must bind each entry to a spec hash.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.05-T7: LAYOUT-001

With a workspace, each ManagedPolicy or ClusterManagedPolicy path must match `workspace.MatchPath`, name a workspace cluster, sit under `_cluster` exactly when it is a ClusterManagedPolicy, and agree on `metadata.namespace`, `metadata.name` and the embedded kind. All problems of one document go into one finding. The per-tenant appliers of design §6 rely on this agreement.

**Files:**
- Create: `internal/lint/layout.go`
- Modify: `internal/lint/documents.go`
- Test: `internal/lint/layout_test.go`

**Step 1: Write the failing test.**

`internal/lint/layout_test.go`:

```go
package lint

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/workspace"
)

const layoutWS = `
clusters:
- {name: dev-us, context: kind-nomo, class: dev, delivery: direct, clusterUID: u1}
`

func TestLayout(t *testing.T) {
	ws, err := workspace.Parse([]byte(layoutWS))
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{Workspace: ws}
	good := "nomothetes/dev-us/shop/ciliumnetworkpolicy-api.yaml"
	if fs := lintText(t, good, mpYAML("api", "shop", okSpec), opts); len(fs) != 0 {
		t.Fatalf("matching path: %v", fs)
	}
	cases := map[string]string{
		"nomothetes/dev-us/other/ciliumnetworkpolicy-api.yaml":           "does not match the path namespace",
		"nomothetes/dev-us/shop/ciliumnetworkpolicy-web.yaml":            "does not match the path name",
		"nomothetes/dev-us/shop/ciliumclusterwidenetworkpolicy-api.yaml": "does not match the path kind",
		"nomothetes/prod-eu/shop/ciliumnetworkpolicy-api.yaml":           `cluster "prod-eu" is not in the workspace`,
		"nomothetes/dev-us/_cluster/ciliumnetworkpolicy-api.yaml":        "must not be under _cluster",
		"policies/api.yaml": "does not match the workspace layout",
	}
	for p, want := range cases {
		f := find(lintText(t, p, mpYAML("api", "shop", okSpec), opts), findings.LAYOUT001)
		if !strings.Contains(f.Observed.Detail, want) {
			t.Errorf("%s: LAYOUT-001 = %+v, want %q", p, f, want)
		}
	}
	if fs := lintText(t, "policies/api.yaml", mpYAML("api", "shop", okSpec), Options{}); has(fs, findings.LAYOUT001) {
		t.Fatal("no workspace means no layout check")
	}
}

func TestPathsAndRepoRoot(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "nomothetes", "dev-us", "shop", "ciliumnetworkpolicy-api.yaml")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(mpYAML("api", "other", okSpec)), 0o644); err != nil {
		t.Fatal(err)
	}
	ws, _ := workspace.Parse([]byte(layoutWS))
	fs, err := Paths([]string{dir}, Options{Workspace: ws, RepoRoot: dir})
	if err != nil {
		t.Fatal(err)
	}
	if f := find(fs, findings.LAYOUT001); f.Observed.File != "nomothetes/dev-us/shop/ciliumnetworkpolicy-api.yaml" {
		t.Fatalf("finding file must be repository-relative: %+v", fs)
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/lint/
```

Expected: FAIL in `TestLayout` (lines such as `nomothetes/dev-us/other/ciliumnetworkpolicy-api.yaml: LAYOUT-001 = {...}, want "does not match the path namespace"`) and in `TestPathsAndRepoRoot`.

**Step 3: Write the layout check.**

`internal/lint/layout.go`:

```go
package lint

import (
	"fmt"
	"strings"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/workspace"
)

// layoutFindings checks one ManagedPolicy or ClusterManagedPolicy against the
// workspace layout (LAYOUT-001). rel is the repository-relative path.
func layoutFindings(rel string, p v1alpha1.PolicyObject, ws *workspace.Workspace, f emit) []findings.Finding {
	info, ok := ws.MatchPath(rel)
	if !ok {
		return []findings.Finding{f(findings.LAYOUT001, "the path does not match the workspace layout "+ws.Layout)}
	}
	var problems []string
	if _, found := clusterByName(ws, info.Cluster); !found {
		problems = append(problems, fmt.Sprintf("cluster %q is not in the workspace", info.Cluster))
	}
	switch {
	case p.ClusterScoped() && info.Namespace != "":
		problems = append(problems, "a ClusterManagedPolicy must be under "+workspace.ClusterScopeDir)
	case !p.ClusterScoped() && info.Namespace == "":
		problems = append(problems, "a ManagedPolicy must not be under "+workspace.ClusterScopeDir)
	case !p.ClusterScoped() && p.GetNamespace() != info.Namespace:
		problems = append(problems, fmt.Sprintf("metadata.namespace %q does not match the path namespace %q", p.GetNamespace(), info.Namespace))
	}
	if p.GetName() != info.Name {
		problems = append(problems, fmt.Sprintf("metadata.name %q does not match the path name %q", p.GetName(), info.Name))
	}
	if kind := embeddedKind(p); kind != "" && strings.ToLower(kind) != info.Kind {
		problems = append(problems, fmt.Sprintf("kind %q does not match the path kind %q", kind, info.Kind))
	}
	if len(problems) == 0 {
		return nil
	}
	return []findings.Finding{f(findings.LAYOUT001, strings.Join(problems, "; "))}
}

// embeddedKind returns the kind of spec.resource, else of spec.candidate, or "".
func embeddedKind(p v1alpha1.PolicyObject) string {
	if u, err := p.PolicySpec().ResourceObject(); err == nil && u != nil {
		return u.GetKind()
	}
	if u, err := p.PolicySpec().CandidateObject(); err == nil && u != nil {
		return u.GetKind()
	}
	return ""
}

func clusterByName(ws *workspace.Workspace, name string) (workspace.Cluster, bool) {
	for _, c := range ws.Clusters {
		if c.Name == name {
			return c, true
		}
	}
	return workspace.Cluster{}, false
}
```

**Step 4: Call it from `lintPolicy`.** In `internal/lint/documents.go`, replace:

```go
	out = append(out, annotationFindings(p, f)...)
	return out
}
```

with:

```go
	out = append(out, annotationFindings(p, f)...)
	if opts.Workspace != nil {
		out = append(out, layoutFindings(rel, p, opts.Workspace, f)...)
	}
	return out
}
```

**Step 5: Run it and watch it pass.**

```bash
go test ./internal/lint/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/lint`.

**Step 6: Commit.**

```bash
gofmt -l internal/lint
make lint
git add internal/lint/layout.go internal/lint/layout_test.go internal/lint/documents.go
git commit -F - <<'EOF'
feat(lint): add LAYOUT-001 for path, cluster, kind, namespace and name

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.05-T8: Reading BASE with git

`ReadBase` resolves BASE to a commit SHA and reads `nomothetes.yaml` and `.nomo/ignore.yaml` from that commit, never from the working tree (design §6: "a PR cannot loosen its own gate"). A BASE that starts with `-` is refused, and `--end-of-options` stops git from reading it as an option. Files are read with one `git cat-file --batch`, capped at `manifest.MaxFileBytes`. git runs with `GIT_TERMINAL_PROMPT=0` and `LC_ALL=C`; its error text is capped at 300 bytes.

**Files:**
- Create: `internal/lint/git.go`
- Test: `internal/lint/git_test.go`

**Step 1: Write the failing test.** The `repo` helper here is shared by T9's tests. It runs git with an empty global and system config, so the developer's hooks or signing settings cannot interfere.

`internal/lint/git_test.go`:

```go
package lint

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// repo is a throw-away Git repository.
type repo struct {
	t   *testing.T
	dir string
}

func newRepo(t *testing.T) *repo {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	r := &repo{t: t, dir: t.TempDir()}
	r.git("init", "-q", "-b", "main")
	return r
}

func (r *repo) git(args ...string) string {
	r.t.Helper()
	cmd := exec.Command("git", append([]string{"-C", r.dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (r *repo) write(p, content string) {
	r.t.Helper()
	full := filepath.Join(r.dir, filepath.FromSlash(p))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		r.t.Fatal(err)
	}
}

func (r *repo) commit(msg string) {
	r.t.Helper()
	r.git("add", "-A")
	r.git("commit", "-q", "-m", msg)
}

const gitWS = "clusters:\n- {name: dev-us, context: kind-nomo, class: dev, delivery: direct, clusterUID: u1}\n"

func TestReadBase(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", gitWS)
	r.write(".nomo/ignore.yaml", "ignore:\n- {code: CNP-004, target: shop/api, reason: r, expires: \"2099-01-01\"}\n")
	r.commit("base")
	// The working tree differs; ReadBase must not see it.
	r.write("nomothetes.yaml", "clusters: []\n")
	b, err := ReadBase(context.Background(), r.dir, "main")
	if err != nil {
		t.Fatal(err)
	}
	if b.Rev != r.git("rev-parse", "HEAD") || b.Workspace == nil || len(b.Workspace.Clusters) != 1 || b.Ignore == nil || len(b.Ignore.Entries) != 1 {
		t.Fatalf("Base = %+v", b)
	}
	for _, bad := range []string{"", "--output=/tmp/x", "no-such-branch"} {
		if _, err := ReadBase(context.Background(), r.dir, bad); err == nil {
			t.Errorf("base %q must be an error", bad)
		}
	}
}

func TestReadBaseWithoutWorkspace(t *testing.T) {
	r := newRepo(t)
	r.write("README.md", "x\n")
	r.commit("base")
	b, err := ReadBase(context.Background(), r.dir, "main")
	if err != nil || b.Workspace != nil || b.Ignore != nil {
		t.Fatalf("Base = %+v, %v", b, err)
	}
	r.write("nomothetes.yaml", "clusters: [{name: Bad_Name}]\n")
	r.commit("broken workspace")
	if _, err := ReadBase(context.Background(), r.dir, "main"); err == nil || !strings.Contains(err.Error(), "nomothetes.yaml") {
		t.Fatalf("a broken base workspace must be an error: %v", err)
	}
}

func TestReadRevFiles(t *testing.T) {
	r := newRepo(t)
	r.write("a.yaml", "one\n")
	r.write("dir/b.yaml", "two\n")
	r.commit("base")
	got, err := readRevFiles(context.Background(), r.dir, "HEAD", []string{"a.yaml", "missing.yaml", "dir", "dir/b.yaml"})
	if err != nil {
		t.Fatal(err)
	}
	if string(got["a.yaml"]) != "one\n" || string(got["dir/b.yaml"]) != "two\n" || len(got) != 2 {
		t.Fatalf("readRevFiles = %q", got)
	}
	if _, err := readRevFiles(context.Background(), r.dir, "HEAD", []string{"bad\nname"}); err == nil {
		t.Fatal("a path with a line break must be refused")
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/lint/
```

Expected: a build failure, `undefined: ReadBase` and `undefined: readRevFiles`.

**Step 3: Write the implementation.**

`internal/lint/git.go`:

```go
package lint

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/manifest"
	"github.com/nomothetes/nomothetes/internal/workspace"
)

// Base is what `lint --changed` and `verify` read from the base revision.
// A pull request cannot loosen its own gate, because none of this comes from
// the working tree.
type Base struct {
	// Rev is the resolved commit SHA of the base revision.
	Rev string
	// Workspace is nomothetes.yaml at Rev; nil when Rev has none.
	Workspace *workspace.Workspace
	// Ignore is .nomo/ignore.yaml at Rev; nil when Rev has none.
	Ignore *findings.IgnoreFile
}

// ReadBase resolves base in the Git repository at repoRoot and reads the
// workspace and ignore files from that commit.
func ReadBase(ctx context.Context, repoRoot, base string) (*Base, error) {
	if base == "" || strings.HasPrefix(base, "-") {
		return nil, fmt.Errorf("invalid base revision %q", base)
	}
	out, err := git(ctx, repoRoot, nil, "rev-parse", "--verify", "--quiet", "--end-of-options", base+"^{commit}")
	if err != nil {
		return nil, fmt.Errorf("resolve base %q: %w", base, err)
	}
	b := &Base{Rev: strings.TrimSpace(string(out))}
	files, err := readRevFiles(ctx, repoRoot, b.Rev, []string{workspace.FileName, findings.IgnorePath})
	if err != nil {
		return nil, err
	}
	if data, ok := files[workspace.FileName]; ok {
		if b.Workspace, err = workspace.Parse(data); err != nil {
			return nil, fmt.Errorf("%s at %s: %w", workspace.FileName, base, err)
		}
	}
	if data, ok := files[findings.IgnorePath]; ok {
		if b.Ignore, err = findings.ParseIgnore(data); err != nil {
			return nil, fmt.Errorf("at %s: %w", base, err)
		}
	}
	return b, nil
}

// git runs git in root and returns its standard output.
func git(ctx context.Context, root string, stdin io.Reader, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", root}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "LC_ALL=C")
	cmd.Stdin = stdin
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return nil, fmt.Errorf("git %s: %w: %s", args[0], err, msg)
	}
	return out, nil
}

// readRevFiles reads paths at rev with one `git cat-file --batch`. Paths that
// do not exist at rev, or are not files, are absent from the result. A file
// over manifest.MaxFileBytes is an error.
func readRevFiles(ctx context.Context, root, rev string, paths []string) (map[string][]byte, error) {
	specs := make([]string, len(paths))
	for i, p := range paths {
		specs[i] = rev + ":" + p
	}
	blobs, err := catFileBatch(ctx, root, specs)
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	for i, b := range blobs {
		if b != nil {
			out[paths[i]] = b
		}
	}
	return out, nil
}

// catFileBatch returns the blob for each "rev:path" spec, or nil when it is
// missing or not a blob.
func catFileBatch(ctx context.Context, root string, specs []string) ([][]byte, error) {
	var in bytes.Buffer
	for _, s := range specs {
		if strings.ContainsAny(s, "\n\r") {
			return nil, fmt.Errorf("path %q contains a line break", s)
		}
		in.WriteString(s + "\n")
	}
	out, err := git(ctx, root, &in, "cat-file", "--batch")
	if err != nil {
		return nil, err
	}
	r := bufio.NewReader(bytes.NewReader(out))
	blobs := make([][]byte, len(specs))
	for i := range specs {
		header, err := r.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("git cat-file: short output: %w", err)
		}
		fields := strings.Fields(header)
		if len(fields) != 3 {
			continue // "<spec> missing" or "<spec> ambiguous"
		}
		size, err := strconv.Atoi(fields[2])
		if err != nil {
			return nil, fmt.Errorf("git cat-file: bad header %q", header)
		}
		body := make([]byte, size+1) // contents and the trailing newline
		if _, err := io.ReadFull(r, body); err != nil {
			return nil, fmt.Errorf("git cat-file: short body: %w", err)
		}
		if fields[1] != "blob" {
			continue
		}
		if size > manifest.MaxFileBytes {
			return nil, fmt.Errorf("%s: file is larger than %d bytes", specs[i], manifest.MaxFileBytes)
		}
		blobs[i] = body[:size]
	}
	return blobs, nil
}
```

**Step 4: Run it and watch it pass.**

```bash
go test ./internal/lint/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/lint`.

**Step 5: Commit.**

```bash
gofmt -l internal/lint
make lint
git add internal/lint/git.go internal/lint/git_test.go
git commit -F - <<'EOF'
feat(lint): read the workspace and ignore file from the Git base

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.05-T9: `lint.Changed`

`Changed` diffs BASE against the working tree (`git diff --name-status -z --no-renames BASE`, plus untracked files), reads each changed file's BASE version in one batch and its working-tree version without following symlinks, and matches policies by identity: the layout cluster (or the path, outside the layout), kind, namespace and name. Per-cluster copies of one policy therefore stay apart. For each identity whose spec changed it calls `classify.Classify`, with `EarlierResourceHashes` read from up to `HistoryLimit` (100) BASE commits that touched the file, and turns the labels into findings: CLS-001 (one per change, listing every measured label), CLS-002, CLS-003 and REV-001, plus CNP-010 for new candidate content next to a resource. It also runs `Documents` on the changed files (with the BASE workspace) and adds CFG-001 when `nomothetes.yaml` or `.nomo/ignore.yaml` changed. The BASE ignore file filters the result.

Consents (design §16.3 item 3, decided 2026-12-03): `HonouredConsents` returns the entries of the new file's `policy.nomothetes.io/consents` annotation whose hash equals `render.DesiredSpecHash` of that file's spec, minus `unshadowed`. `findings.ApplyConsents` then clears CLS-002 and CLS-003 only, because only their catalogue entries take `narrowing` and `deny-l7`. CLS-001 takes `unshadowed`, which is dropped, and the EVAL-* codes that take `inconclusive` never come from lint. An entry kept from an earlier pull request names that pull request's content, so it never approves this change. An unconsented CLS-002 or CLS-003 ends with the exact line that would clear this change's CLS-002 and CLS-003 findings, as PR.md prints it. When the file keeps an entry for the same consent bound to other content, the detail says so. Only a human adds the line.

In CI, check out the pull request's merge commit (the `actions/checkout` default) with full history, so `git diff BASE` shows exactly what merging would change and the history for Revert exists.

Not a deviation: a consent names `render.DesiredSpecHash`, which covers `spec.resource` and `spec.candidate` together, as design §16.3 item 3 says (clarified 2026-12-03; M0.01 Appendix B item 18, resolved).

DESIGN DEVIATION: parse errors count only for files under the layout's fixed prefix, and a working-tree symlink is SPEC-001, never followed.

DESIGN DEVIATION: CFG-001 is raised for any change to `nomothetes.yaml`, not only to `clusters`, `class` or `gates` as design §6 says. `layout` decides which applier and LAYOUT-001 rule a file falls under, and `waves` decides WAVE-001, so changes to them deserve the same review.

**Files:**
- Create: `internal/lint/worktree.go`, `internal/lint/changed.go`
- Delete: `internal/lint/stub.go`, `internal/lint/stub_test.go`
- Test: `internal/lint/worktree_test.go`, `internal/lint/changed_test.go`

**Step 1: Write the failing tests.**

`internal/lint/worktree_test.go`:

```go
package lint

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestChangedFiles(t *testing.T) {
	r := newRepo(t)
	r.write("a.yaml", "a\n")
	r.write("b.yaml", "b\n")
	r.commit("base")
	r.write("a.yaml", "changed\n")
	if err := os.Remove(filepath.Join(r.dir, "b.yaml")); err != nil {
		t.Fatal(err)
	}
	r.write("dir with space/c.yaml", "new\n")
	files, err := changedFiles(context.Background(), r.dir, r.git("rev-parse", "HEAD"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range files {
		got = append(got, string(f.Status)+" "+f.Path)
	}
	slices.Sort(got)
	if want := []string{"A dir with space/c.yaml", "D b.yaml", "M a.yaml"}; !slices.Equal(got, want) {
		t.Fatalf("changedFiles = %v, want %v", got, want)
	}
}

func TestReadWorkingFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.yaml")
	if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if data, ok, err := readWorkingFile(p); err != nil || !ok || string(data) != "x" {
		t.Fatalf("regular file = %q, %v, %v", data, ok, err)
	}
	if _, ok, err := readWorkingFile(filepath.Join(dir, "none.yaml")); err != nil || ok {
		t.Fatalf("missing file = %v, %v", ok, err)
	}
	link := filepath.Join(dir, "link.yaml")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := readWorkingFile(link); !ok || err == nil || !strings.Contains(err.Error(), "symlinks are never followed") {
		t.Fatalf("symlink = %v, %v", ok, err)
	}
}
```

`internal/lint/changed_test.go`:

```go
package lint

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/classify"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/manifest"
	"github.com/nomothetes/nomothetes/internal/render"
	"github.com/nomothetes/nomothetes/internal/workspace"
)

const repoWS = `clusters:
- {name: dev-us, context: kind-nomo, class: dev, delivery: direct, clusterUID: u1}
- {name: prod-eu, context: prod-eu, class: prod, delivery: gitops, clusterUID: u2}
gates:
  bypassApprovers: ["@org/platform"]
`

const mpPath = "nomothetes/dev-us/shop/ciliumnetworkpolicy-api.yaml"

func (r *repo) changed(base string) *ChangedResult {
	r.t.Helper()
	res, err := Changed(context.Background(), ChangedOptions{Options: Options{RepoRoot: r.dir}, Base: base})
	if err != nil {
		r.t.Fatalf("Changed: %v", err)
	}
	return res
}

// resourceMP is a ManagedPolicy holding spec as resource (and optionally candidate).
func resourceMP(resourceSpec, candidateSpec, annotations string) string {
	s := "apiVersion: policy.nomothetes.io/v1alpha1\nkind: ManagedPolicy\nmetadata:\n  name: api\n  namespace: shop\n"
	if annotations != "" {
		s += "  annotations:\n" + indent(annotations, "    ")
	}
	s += "spec:\n"
	if resourceSpec != "" {
		s += "  resource:\n    apiVersion: cilium.io/v2\n    kind: CiliumNetworkPolicy\n    metadata: {name: api}\n    spec:\n" + indent(resourceSpec, "      ")
	}
	if candidateSpec != "" {
		s += "  candidate:\n    apiVersion: cilium.io/v2\n    kind: CiliumNetworkPolicy\n    metadata: {name: api}\n    spec:\n" + indent(candidateSpec, "      ")
	}
	return s
}

const widerSpec = okSpec + `- fromEndpoints: [{matchLabels: {app: batch}}]
  toPorts: [{ports: [{port: "9090", protocol: TCP}]}]
`

func labelsOf(res *ChangedResult) [][]classify.Label {
	var out [][]classify.Label
	for _, c := range res.Changes {
		out = append(out, c.Labels)
	}
	return out
}

func TestChangedPromotionNeedsMeasuredEvidence(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", repoWS)
	r.write(mpPath, resourceMP("", okSpec, ""))
	r.commit("candidate")
	r.write(mpPath, resourceMP(okSpec, "", ""))

	res := r.changed("main")
	if len(res.Changes) != 1 || !slices.Equal(res.Changes[0].Labels, []classify.Label{classify.FirstPolicy}) {
		t.Fatalf("changes = %+v", labelsOf(res))
	}
	if c := res.Changes[0]; c.Path != mpPath || c.Base == nil || c.New == nil {
		t.Fatalf("change = %+v", c)
	}
	f := find(res.Findings, findings.CLS001)
	if f.Code == "" || f.Consented || !strings.Contains(f.Observed.Detail, "FirstPolicy: no promotion record") || f.Observed.File != mpPath {
		t.Fatalf("findings = %+v", res.Findings)
	}
	if findings.ExitCode(res.Findings, findings.FailOnBlocking) != 1 {
		t.Fatal("an unverified measured-evidence label must fail lint")
	}
}

func TestChangedWidenOnlyPasses(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", repoWS)
	r.write(mpPath, resourceMP(okSpec, "", ""))
	r.commit("enforce")
	r.write(mpPath, resourceMP(widerSpec, "", ""))
	res := r.changed("main")
	if len(res.Changes) != 1 || !slices.Equal(res.Changes[0].Labels, []classify.Label{classify.WidenOnly}) {
		t.Fatalf("changes = %+v", labelsOf(res))
	}
	if len(res.Findings) != 0 {
		t.Fatalf("findings = %+v", res.Findings)
	}
}

// specHash is render.DesiredSpecHash of the one policy in text.
func specHash(t *testing.T, text string) string {
	t.Helper()
	docs := manifest.Parse("p.yaml", []byte(text))
	if len(docs) != 1 || docs[0].Policy == nil {
		t.Fatalf("want one policy: %+v", docs)
	}
	h, err := render.DesiredSpecHash(docs[0].Policy.PolicySpec())
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// consentsLine is the annotation line that binds cs to the spec of text, as
// PR.md prints it and a human adds it.
func consentsLine(t *testing.T, text string, cs ...findings.Consent) string {
	t.Helper()
	b, err := findings.BindConsents(cs, specHash(t, text))
	if err != nil {
		t.Fatal(err)
	}
	return v1alpha1.AnnotationConsents + ": " + findings.FormatConsentAnnotation(b)
}

func TestChangedNarrowingAndConsentAnnotation(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", repoWS)
	r.write(mpPath, resourceMP(widerSpec, "", ""))
	r.commit("enforce")
	narrowed := resourceMP(okSpec, "", "")
	r.write(mpPath, narrowed)
	f := find(r.changed("main").Findings, findings.CLS002)
	want := "; to consent, a human adds the line " + consentsLine(t, narrowed, findings.ConsentNarrowing)
	if f.Code == "" || f.Consented || !strings.HasSuffix(f.Observed.Detail, want) {
		t.Fatalf("CLS-002 = %+v, want a detail ending in %q", f, want)
	}
	r.write(mpPath, resourceMP(okSpec, "", consentsLine(t, narrowed, findings.ConsentNarrowing, findings.ConsentUnshadowed)+"\n"))
	f = find(r.changed("main").Findings, findings.CLS002)
	if !f.Consented || strings.Contains(f.Observed.Detail, "to consent") {
		t.Fatalf("an entry bound to this spec must clear CLS-002: %+v", f)
	}
	// The unbound list of earlier drafts is malformed and clears nothing.
	r.write(mpPath, resourceMP(okSpec, "", "policy.nomothetes.io/consents: narrowing\n"))
	res := r.changed("main")
	if find(res.Findings, findings.CLS002).Consented || !strings.Contains(find(res.Findings, findings.SPEC002).Observed.Detail, "not bound to a spec hash") {
		t.Fatalf("an unbound consent must be SPEC-002 and clear nothing: %+v", res.Findings)
	}
}

// denySpec adds a deny rule to okSpec. Changing a deny rule is DenyOrL7 (CLS-003).
const denySpec = okSpec + "ingressDeny: [{fromEntities: [world]}]\n"

func TestChangedKeptConsentDoesNotApproveALaterChange(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", repoWS)
	r.write(mpPath, resourceMP(widerSpec, "", ""))
	r.commit("enforce")
	// A first pull request narrows the policy and adds a deny rule. The human
	// adds the line bound to that spec, and the pull request merges.
	approved := resourceMP(denySpec, "", "")
	kept := consentsLine(t, approved, findings.ConsentDenyL7, findings.ConsentNarrowing) + "\n"
	r.write(mpPath, resourceMP(denySpec, "", kept))
	res := r.changed("main")
	if !find(res.Findings, findings.CLS002).Consented || !find(res.Findings, findings.CLS003).Consented {
		t.Fatalf("the bound line must clear CLS-002 and CLS-003: %+v", res.Findings)
	}
	r.commit("narrow and deny, with consents")
	// A later pull request narrows again and changes the deny rule, keeping
	// the line. The line names the approved content, not this change.
	later := strings.Replace(strings.Replace(denySpec, `"8080"`, `"8081"`, 1), "[world]", "[cluster]", 1)
	r.write(mpPath, resourceMP(later, "", kept))
	res = r.changed("main")
	for _, code := range []findings.Code{findings.CLS002, findings.CLS003} {
		f := find(res.Findings, code)
		if f.Code == "" || f.Consented || !strings.Contains(f.Observed.Detail, "entry approves other content") {
			t.Errorf("a kept entry must not clear %s: %+v", code, f)
		}
	}
	if findings.ExitCode(res.Findings, findings.FailOnBlocking) != 1 {
		t.Fatalf("the later change must block: %+v", res.Findings)
	}
}

func TestChangedUnshadowedConsentNeverClearsCLS001(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", repoWS)
	r.commit("workspace")
	first := resourceMP(okSpec, "", "")
	r.write(mpPath, resourceMP(okSpec, "", consentsLine(t, first, findings.ConsentUnshadowed)+"\n"))
	res := r.changed("main")
	if f := find(res.Findings, findings.CLS001); f.Code == "" || f.Consented || has(res.Findings, findings.SPEC002) {
		t.Fatalf("a bound unshadowed entry must not clear CLS-001: %+v", res.Findings)
	}
}

func TestChangedRemovalAndRevert(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", repoWS)
	r.write(mpPath, resourceMP(okSpec, "", ""))
	r.commit("v1")
	r.write(mpPath, resourceMP(widerSpec, "", ""))
	r.commit("v2")
	r.write(mpPath, resourceMP(okSpec, "", ""))
	res := r.changed("main")
	if len(res.Changes) != 1 || !slices.Equal(res.Changes[0].Labels, []classify.Label{classify.Revert}) {
		t.Fatalf("revert changes = %+v", labelsOf(res))
	}
	if f := find(res.Findings, findings.REV001); f.Code == "" || findings.ExitCode(res.Findings, findings.FailOnBlocking) != 0 {
		t.Fatalf("revert findings = %+v", res.Findings)
	}
	if err := os.Remove(filepath.Join(r.dir, mpPath)); err != nil {
		t.Fatal(err)
	}
	res = r.changed("main")
	if len(res.Changes) != 1 || !slices.Equal(res.Changes[0].Labels, []classify.Label{classify.Removal}) || res.Changes[0].New != nil {
		t.Fatalf("removal changes = %+v", res.Changes)
	}
}

func TestChangedCandidateNextToResource(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", repoWS)
	r.write(mpPath, resourceMP(okSpec, "", ""))
	r.commit("enforce")
	r.write(mpPath, resourceMP(okSpec, widerSpec, ""))
	res := r.changed("main")
	if len(res.Changes) != 1 || len(res.Changes[0].Labels) != 0 || !has(res.Findings, findings.CNP010) {
		t.Fatalf("changes = %+v findings = %+v", labelsOf(res), res.Findings)
	}
}

func TestChangedWorkspaceFromBaseAndCFG001(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", repoWS)
	r.commit("workspace")
	// The PR adds a cluster and a policy for it in the same change.
	r.write("nomothetes.yaml", repoWS+"- {name: new-eu, context: new-eu, class: dev, delivery: direct, clusterUID: u3}\n")
	r.write("nomothetes/new-eu/shop/ciliumnetworkpolicy-api.yaml", resourceMP("", okSpec, ""))
	res := r.changed("main")
	if !has(res.Findings, findings.CFG001) {
		t.Fatalf("CFG-001 missing: %+v", res.Findings)
	}
	if f := find(res.Findings, findings.LAYOUT001); !strings.Contains(f.Observed.Detail, `cluster "new-eu" is not in the workspace`) {
		t.Fatalf("the base workspace must be used: %+v", res.Findings)
	}
}

func TestChangedIgnoreFromBaseOnly(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", repoWS)
	r.commit("workspace")
	r.write(".nomo/ignore.yaml", "ignore:\n- {code: CNP-004, target: shop/api, reason: r, expires: \"2099-01-01\"}\n")
	r.write(mpPath, resourceMP("", "endpointSelector: {}\ningress: [{}]\n", ""))
	if res := r.changed("main"); !has(res.Findings, findings.CNP004) {
		t.Fatalf("an ignore entry added by the change itself must not apply: %+v", res.Findings)
	}
}

func TestChangedParseErrorsOnlyInsideLayout(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", repoWS)
	r.commit("workspace")
	r.write("nomothetes/dev-us/shop/broken.yaml", "key: [unclosed\n")
	r.write("docs/notes.yaml", "key: [unclosed\n")
	res := r.changed("main")
	var files []string
	for _, f := range res.Findings {
		if f.Code == findings.SPEC001 {
			files = append(files, f.Observed.File)
		}
	}
	if !slices.Equal(files, []string{"nomothetes/dev-us/shop/broken.yaml"}) {
		t.Fatalf("SPEC-001 files = %v", files)
	}
}

func TestChangedRefusesSymlinks(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", repoWS)
	r.commit("workspace")
	secret := filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(secret, []byte("token: secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(r.dir, "nomothetes", "dev-us", "shop", "ciliumnetworkpolicy-api.yaml")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}
	res := r.changed("main")
	f := find(res.Findings, findings.SPEC001)
	if f.Code == "" || !strings.Contains(f.Observed.Detail, "symlinks are never followed") {
		t.Fatalf("findings = %+v", res.Findings)
	}
	for _, f := range res.Findings {
		if strings.Contains(f.Observed.Detail, "secret-value") {
			t.Fatal("the link target must never be read")
		}
	}
}

func TestChangedPerClusterCopiesStayApart(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", repoWS)
	r.write(mpPath, resourceMP(okSpec, "", ""))
	r.commit("dev")
	r.write("nomothetes/prod-eu/shop/ciliumnetworkpolicy-api.yaml", resourceMP("", okSpec, ""))
	res := r.changed("main")
	if len(res.Changes) != 1 || res.Changes[0].Base != nil || len(res.Changes[0].Labels) != 0 {
		t.Fatalf("the prod copy is a new candidate-only policy: %+v", res.Changes)
	}
}

func TestLayoutPrefix(t *testing.T) {
	for layout, want := range map[string]string{
		"nomothetes/{cluster}/{namespace}/{kind}-{name}.yaml":    "nomothetes/",
		"gitops/policy/{cluster}/{namespace}/{kind}-{name}.yaml": "gitops/policy/",
		"{cluster}/{namespace}/{kind}-{name}.yaml":               "",
	} {
		if got := layoutPrefix(&workspace.Workspace{Layout: layout}); got != want {
			t.Errorf("layoutPrefix(%s) = %q, want %q", layout, got, want)
		}
	}
	if layoutPrefix(nil) != "" {
		t.Fatal("no workspace means every path")
	}
}
```

**Step 2: Run them and watch them fail.**

```bash
go test ./internal/lint/
```

Expected: a build failure, `undefined: changedFiles`, `undefined: readWorkingFile` and `undefined: layoutPrefix`.

**Step 3: Delete the stub.**

```bash
git rm -q internal/lint/stub.go internal/lint/stub_test.go
```

**Step 4: Write the working-tree helpers.**

`internal/lint/worktree.go`:

```go
package lint

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/nomothetes/nomothetes/internal/manifest"
)

// fileChange is one path that differs between the base and the working tree.
type fileChange struct {
	Path   string // repository-relative, forward slashes
	Status byte   // 'A' added, 'M' modified, 'D' deleted, 'T' type changed
}

// changedFiles lists paths that differ between rev and the working tree,
// including untracked files. Renames appear as a delete and an add.
func changedFiles(ctx context.Context, root, rev string) ([]fileChange, error) {
	out, err := git(ctx, root, nil, "diff", "--name-status", "-z", "--no-renames", rev, "--")
	if err != nil {
		return nil, err
	}
	var files []fileChange
	parts := strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
	for i := 0; i+1 < len(parts); i += 2 {
		if parts[i] == "" {
			continue
		}
		files = append(files, fileChange{Path: parts[i+1], Status: parts[i][0]})
	}
	out, err = git(ctx, root, nil, "ls-files", "--others", "--exclude-standard", "-z")
	if err != nil {
		return nil, err
	}
	for _, p := range strings.Split(string(out), "\x00") {
		if p != "" {
			files = append(files, fileChange{Path: p, Status: 'A'})
		}
	}
	return files, nil
}

// errSymlink is returned for a working-tree path that is not a regular file.
var errSymlink = errors.New("not a regular file (symlinks are never followed)")

// readWorkingFile reads a regular file of at most manifest.MaxFileBytes. It
// never follows a symlink: in CI the pull request controls the tree, and a
// link could point at the runner's kubeconfig.
func readWorkingFile(path string) ([]byte, bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if !info.Mode().IsRegular() {
		return nil, true, errSymlink
	}
	if info.Size() > manifest.MaxFileBytes {
		return nil, true, fmt.Errorf("file is larger than %d bytes", manifest.MaxFileBytes)
	}
	data, err := os.ReadFile(path)
	return data, true, err
}

// resourceHistory returns the commits on rev that touched path, newest first,
// at most limit of them.
func resourceHistory(ctx context.Context, root, rev, path string, limit int) ([]string, error) {
	out, err := git(ctx, root, nil, "log", "-n", strconv.Itoa(limit), "--format=%H", rev, "--", path)
	if err != nil {
		return nil, err
	}
	return strings.Fields(string(out)), nil
}
```

**Step 5: Write `Changed`.**

`internal/lint/changed.go`:

```go
package lint

import (
	"context"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/canon"
	"github.com/nomothetes/nomothetes/internal/classify"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/manifest"
	"github.com/nomothetes/nomothetes/internal/render"
	"github.com/nomothetes/nomothetes/internal/workspace"
)

// HistoryLimit caps how many base-branch commits Revert detection reads per file.
const HistoryLimit = 100

// located is one MP or CMP document and where it came from.
type located struct {
	path string
	doc  manifest.Document
}

// Changed lints every MP or CMP document changed between Base and the working
// tree, labels each change with classify, and reports CLS-*, REV-001,
// BYPASS-001, CFG-001 and LAYOUT-001 findings. It runs git in RepoRoot.
func Changed(ctx context.Context, opts ChangedOptions) (*ChangedResult, error) {
	root := opts.RepoRoot
	if root == "" {
		root = "."
	}
	base, err := ReadBase(ctx, root, opts.Base)
	if err != nil {
		return nil, err
	}
	files, err := changedFiles(ctx, root, base.Rev)
	if err != nil {
		return nil, err
	}
	lintOpts := opts.Options
	lintOpts.Workspace, lintOpts.Ignore, lintOpts.RepoRoot = base.Workspace, nil, root
	prefix := layoutPrefix(base.Workspace)

	var basePaths []string
	for _, fc := range files {
		if fc.Status != 'A' && policyFile(fc.Path) {
			basePaths = append(basePaths, fc.Path)
		}
	}
	baseData, err := readRevFiles(ctx, root, base.Rev, basePaths)
	if err != nil {
		return nil, err
	}

	out := []findings.Finding{}
	var headDocs []manifest.Document
	baseObjs, headObjs := map[string]located{}, map[string]located{}
	for _, fc := range files {
		if fc.Path == workspace.FileName || fc.Path == findings.IgnorePath {
			out = append(out, findings.New(findings.CFG001, findings.Observed{File: fc.Path}))
			continue
		}
		if !policyFile(fc.Path) {
			continue
		}
		inLayout := strings.HasPrefix(fc.Path, prefix)
		if fc.Status != 'D' {
			data, exists, err := readWorkingFile(filepath.Join(root, filepath.FromSlash(fc.Path)))
			switch {
			case err != nil && inLayout:
				out = append(out, findings.New(findings.SPEC001, findings.Observed{File: fc.Path, Detail: err.Error()}))
			case err == nil && exists:
				for _, d := range manifest.Parse(filepath.Join(root, filepath.FromSlash(fc.Path)), data) {
					if inLayout || d.Policy != nil {
						headDocs = append(headDocs, d)
					}
					if d.Policy != nil {
						headObjs[identity(base.Workspace, fc.Path, d.Policy)] = located{fc.Path, d}
					}
				}
			}
		}
		if data, ok := baseData[fc.Path]; ok {
			for _, d := range manifest.Parse(fc.Path, data) {
				if d.Policy != nil {
					baseObjs[identity(base.Workspace, fc.Path, d.Policy)] = located{fc.Path, d}
				}
			}
		}
	}

	docFindings, err := Documents(headDocs, lintOpts)
	if err != nil {
		return nil, err
	}
	out = append(out, docFindings...)

	keys := make([]string, 0, len(baseObjs)+len(headObjs))
	for k := range baseObjs {
		keys = append(keys, k)
	}
	for k := range headObjs {
		if _, ok := baseObjs[k]; !ok {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	var changes []Change
	for _, k := range keys {
		b, hasBase := baseObjs[k]
		h, hasHead := headObjs[k]
		if hasBase && hasHead && sameSpec(b.doc.Policy, h.doc.Policy) {
			continue
		}
		in := classify.Input{}
		c := Change{}
		if hasBase {
			in.Old, c.Base, c.Path, c.Index = b.doc.Policy.PolicySpec(), b.doc.Policy, b.path, b.doc.Index
		}
		if hasHead {
			in.New, c.New, c.Path, c.Index = h.doc.Policy.PolicySpec(), h.doc.Policy, h.path, h.doc.Index
			if needsHistory(c.Base, c.New) {
				hp := h.path
				if hasBase {
					hp = b.path
				}
				if in.EarlierResourceHashes, err = earlierResourceHashes(ctx, root, base, hp, k); err != nil {
					return nil, err
				}
			}
		}
		res, err := classify.Classify(in)
		if err != nil {
			return nil, err
		}
		c.Labels = res.Labels
		changes = append(changes, c)
		line := 0
		if hasHead {
			line = h.doc.Line
		}
		out = append(out, changeFindings(c, res, line)...)
	}

	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	kept, _ := base.Ignore.Apply(out, now)
	if kept == nil {
		kept = []findings.Finding{}
	}
	findings.Sort(kept)
	return &ChangedResult{Findings: kept, Changes: changes}, nil
}

// policyFile reports whether a changed path may hold policies.
func policyFile(p string) bool {
	switch strings.ToLower(path.Ext(p)) {
	case ".yaml", ".yml", ".json":
		return !skipPath(p)
	}
	return false
}

// identity keys one policy across the base and the working tree: the layout
// cluster (or the path when the path is outside the layout), kind, namespace
// and name. Per-cluster copies of one policy therefore stay apart.
func identity(ws *workspace.Workspace, p string, obj v1alpha1.PolicyObject) string {
	where := "path:" + p
	if ws != nil {
		if info, ok := ws.MatchPath(p); ok {
			where = "cluster:" + info.Cluster
		}
	}
	return strings.Join([]string{where, obj.PolicyKind(), obj.GetNamespace(), obj.GetName()}, "\x00")
}

// sameSpec reports whether two objects have canonically equal specs.
func sameSpec(a, b v1alpha1.PolicyObject) bool {
	ja, err1 := canon.JSON(a.PolicySpec())
	jb, err2 := canon.JSON(b.PolicySpec())
	return err1 == nil && err2 == nil && string(ja) == string(jb)
}

// needsHistory reports whether Revert detection must read history: the new
// resource exists and differs from the base resource.
func needsHistory(base, head v1alpha1.PolicyObject) bool {
	nh := resourceHash(head)
	if nh == "" {
		return false
	}
	return base == nil || resourceHash(base) != nh
}

// resourceHash is render.EmbeddedHash of spec.resource, or "" when absent or unreadable.
func resourceHash(p v1alpha1.PolicyObject) string {
	if p == nil {
		return ""
	}
	return embeddedHash(p.PolicySpec().ResourceObject())
}

// candidateHash is render.EmbeddedHash of spec.candidate, or "".
func candidateHash(p v1alpha1.PolicyObject) string {
	if p == nil {
		return ""
	}
	return embeddedHash(p.PolicySpec().CandidateObject())
}

func embeddedHash(u *unstructured.Unstructured, err error) string {
	if err != nil || u == nil {
		return ""
	}
	h, err := render.EmbeddedHash(u)
	if err != nil {
		return ""
	}
	return h
}

// earlierResourceHashes reads every version of path on the base branch (at
// most HistoryLimit commits) and returns the resource hashes of the policy
// with this identity.
func earlierResourceHashes(ctx context.Context, root string, base *Base, p, key string) ([]string, error) {
	commits, err := resourceHistory(ctx, root, base.Rev, p, HistoryLimit)
	if err != nil || len(commits) == 0 {
		return nil, err
	}
	specs := make([]string, len(commits))
	for i, c := range commits {
		specs[i] = c + ":" + p
	}
	blobs, err := catFileBatch(ctx, root, specs)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, b := range blobs {
		if b == nil {
			continue
		}
		for _, d := range manifest.Parse(p, b) {
			if d.Policy == nil || identity(base.Workspace, p, d.Policy) != key {
				continue
			}
			if h := resourceHash(d.Policy); h != "" && !slices.Contains(out, h) {
				out = append(out, h)
			}
		}
	}
	return out, nil
}

// changeFindings turns one classified change into findings.
func changeFindings(c Change, res classify.Result, line int) []findings.Finding {
	obj := c.New
	if obj == nil {
		obj = c.Base
	}
	obs := findings.Observed{File: c.Path, Kind: obj.PolicyKind(), Namespace: obj.GetNamespace(), Name: obj.GetName()}
	var out []findings.Finding
	var measured []string
	for _, l := range res.Labels {
		code, ok := l.Finding()
		if !ok {
			continue
		}
		if code == findings.CLS001 {
			measured = append(measured, string(l))
			continue
		}
		o := obs
		o.Detail = string(l) + ": " + res.Reasons[l]
		f := findings.New(code, o)
		f.Line = line
		out = append(out, f)
	}
	if len(measured) > 0 {
		o := obs
		o.Detail = strings.Join(measured, ", ") + ": " + measuredEvidenceDetail(c.New)
		f := findings.New(findings.CLS001, o)
		f.Line = line
		out = append(out, f)
	}
	if c.New != nil && resourceHash(c.New) != "" && candidateHash(c.New) != "" && candidateHash(c.New) != candidateHash(c.Base) {
		f := findings.New(findings.CNP010, obs)
		f.Line = line
		out = append(out, f)
	}
	return consentHints(findings.ApplyConsents(out, HonouredConsents(c.New)), c.New)
}

// HonouredConsents returns the consents that the policy's
// policy.nomothetes.io/consents annotation gives its current spec: the
// entries bound to render.DesiredSpecHash of that spec (design §16.3 item
// 3), minus `unshadowed`, because an annotation a person writes can never
// stand in for measured evidence (design principle 3). An entry kept from an
// earlier change names other content and is not honoured, so a later change
// to spec.resource or spec.candidate needs a new entry. A malformed
// annotation (SPEC-002) or a spec that cannot be hashed gives none.
// `inconclusive` is returned like any other consent: it clears only the
// EVAL-* codes, which lint and verify never emit, and never VER-001.
func HonouredConsents(p v1alpha1.PolicyObject) []findings.Consent {
	if p == nil {
		return nil
	}
	entries, err := findings.ParseConsentAnnotation(p.GetAnnotations()[v1alpha1.AnnotationConsents])
	if err != nil {
		return nil
	}
	cs := findings.ConsentsFor(entries, desiredHash(p))
	return slices.DeleteFunc(cs, func(c findings.Consent) bool { return c == findings.ConsentUnshadowed })
}

// desiredHash is render.DesiredSpecHash of the policy's spec, or "" when it
// cannot be computed ("" matches no consent).
func desiredHash(p v1alpha1.PolicyObject) string {
	h, err := render.DesiredSpecHash(p.PolicySpec())
	if err != nil {
		return ""
	}
	return h
}

// consentHints adds to each CLS-002 or CLS-003 finding that is not consented
// the exact annotation line that consents to this change's CLS-002 and CLS-003
// findings, as `nomo gitops write` prints it in PR.md, and says when the
// file's entry for that consent approves other content. Only the human who
// approves the change adds the line (design §16.3 item 3); the plugin's hook
// asks before Claude writes it.
func consentHints(fs []findings.Finding, p v1alpha1.PolicyObject) []findings.Finding {
	h := ""
	if p != nil {
		h = desiredHash(p)
	}
	var needed []findings.Consent
	missing := false
	for _, f := range fs {
		if f.Code == findings.CLS002 || f.Code == findings.CLS003 {
			needed = append(needed, f.Consent)
			missing = missing || !f.Consented
		}
	}
	if !missing || h == "" {
		return fs
	}
	bound, err := findings.BindConsents(needed, h)
	if err != nil {
		return fs
	}
	line := v1alpha1.AnnotationConsents + ": " + findings.FormatConsentAnnotation(bound)
	entries, _ := findings.ParseConsentAnnotation(p.GetAnnotations()[v1alpha1.AnnotationConsents])
	for i, f := range fs {
		if (f.Code != findings.CLS002 && f.Code != findings.CLS003) || f.Consented {
			continue
		}
		if slices.ContainsFunc(entries, func(b findings.BoundConsent) bool { return b.Consent == f.Consent }) {
			fs[i].Observed.Detail += "; the file's " + string(f.Consent) + " entry approves other content"
		}
		fs[i].Observed.Detail += "; to consent, a human adds the line " + line
	}
	return fs
}

// measuredEvidenceDetail explains, offline, why a label that needs measured
// evidence is not satisfied. Lint can check only the shape of a promotion
// record or an accepted annotation; `verify` checks them against the cluster.
func measuredEvidenceDetail(p v1alpha1.PolicyObject) string {
	if p == nil {
		return "no policy"
	}
	var parts []string
	ann := p.GetAnnotations()
	if v, ok := ann[v1alpha1.AnnotationPromotion]; ok {
		rec, err := v1alpha1.ParsePromotionRecord(v)
		switch {
		case err != nil:
			parts = append(parts, "the promotion record is malformed")
		case rec.ContentHash != resourceHash(p):
			parts = append(parts, "the promotion record's contentHash does not match spec.resource")
		default:
			parts = append(parts, "promotion record present, unverified offline (nomo verify checks it)")
		}
	} else {
		parts = append(parts, "no promotion record")
	}
	if _, ok := ann[v1alpha1.AnnotationAccepted]; ok {
		parts = append(parts, "accepted annotation present, unverified offline (needs a gates.bypassApprovers review)")
	}
	return strings.Join(parts, "; ")
}

// layoutPrefix is the fixed part of the layout before its first token, up to
// the last slash: "nomothetes/" for the default layout.
func layoutPrefix(ws *workspace.Workspace) string {
	if ws == nil {
		return ""
	}
	l := ws.Layout
	if i := strings.Index(l, "{"); i >= 0 {
		l = l[:i]
	}
	if i := strings.LastIndex(l, "/"); i >= 0 {
		return l[:i+1]
	}
	return ""
}
```

**Step 6: Run them and watch them pass.**

```bash
go test ./internal/lint/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/lint`. The suite creates about sixteen small Git repositories and takes a few seconds.

To see that the binding is what clears the kept consent, make `HonouredConsents` honour every entry whatever its hash: replace its line `cs := findings.ConsentsFor(entries, desiredHash(p))` with

```go
	var cs []findings.Consent
	for _, e := range entries {
		cs = append(cs, e.Consent)
	}
```

and run `go test -run Consent ./internal/lint/`. Expected: `--- FAIL: TestChangedKeptConsentDoesNotApproveALaterChange` with `a kept entry must not clear CLS-002` and `a kept entry must not clear CLS-003`. Put the line back as Step 5 has it and run `go test ./internal/lint/` again. Expected: `ok`.

**Step 7: Commit.**

```bash
gofmt -l internal/lint
make lint
git add internal/lint
git commit -F - <<'EOF'
feat(lint): label every changed policy against the Git base

lint --changed reads the workspace, ignore file and history from BASE,
matches policies per layout cluster, classifies each change and adds
CLS-*, REV-001, CNP-010 and CFG-001. Working-tree symlinks are never
followed. A consents entry clears CLS-002 or CLS-003, never CLS-001,
and only when it is bound to the changed file's DesiredSpecHash, so a
kept entry never approves a later change. An unconsented CLS-002 or
CLS-003 names the line a human adds.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.05-T10: Finding VER-001

DESIGN DEVIATION: new code `VER-001`, severity `inconclusive` (exit 3): verify read a live policy whose status it cannot trust. M0.01 rule 1 allows new exported identifiers only in new files, so the entry is appended to `Catalogue` by `init` in its own file.

VER-001 takes no consent. Design §16.3 item 4 adds `--accept inconclusive` for check's cannot-evaluate results only (EVAL-001 to EVAL-004). A trust finding keeps its own rule: the operator must catch up, and verify runs again. M0.01's `TestCatalogueIsWellFormed` forbids a consent on any inconclusive code outside EVAL-*. The test below also checks that every plan consent leaves VER-001 unconsented and not `Cleared`.

M0.07-T1 adds WAVE-002 and OWN-001 another way: it edits M0.01's `catalogue.go` in a CONTRACT CHANGE commit. Both ways compile and pass together (M0.08's review replayed them). The order of `Catalogue` then depends on `init` order, so it is not part of any contract. No test may assume that `Catalogue` is sorted or in a fixed order: find entries with `Lookup`, as the test below does, and compare sets, not slices. M0.01's `TestCatalogueIsWellFormed` already rejects a duplicate code. M0.07-T1 may move this entry into `catalogue.go` in its contract commit; it must then delete `catalogue_verify.go` in the same commit (otherwise `VER001` is declared twice and the package does not build). `catalogue_verify_test.go` keeps passing unchanged, because it uses only M0.01's `Lookup`, `New`, `ApplyConsents`, `PlanConsents`, `Cleared` and `ExitCode`.

**Files:**
- Create: `internal/findings/catalogue_verify.go`
- Test: `internal/findings/catalogue_verify_test.go`

**Step 1: Write the failing test.**

`internal/findings/catalogue_verify_test.go`:

```go
package findings

import "testing"

func TestVER001IsInconclusive(t *testing.T) {
	e, ok := Lookup(VER001)
	if !ok || e.Severity != Inconclusive || e.Consent != "" || e.Milestone != "M0" {
		t.Fatalf("VER-001 = %+v, %v", e, ok)
	}
	if ExitCode([]Finding{New(VER001, Observed{})}, FailOnBlocking) != 3 {
		t.Fatal("VER-001 must map to exit 3")
	}
}

// Design §16.3 item 4: `inconclusive` clears only the EVAL-* codes. A trust
// finding keeps its own rule, so no consent, from --accept or from the
// consents annotation, lets a VER-001 run pass.
func TestNoConsentClearsVER001(t *testing.T) {
	fs := ApplyConsents([]Finding{New(VER001, Observed{})}, PlanConsents)
	if fs[0].Consented || Cleared(fs, FailOnBlocking) || ExitCode(fs, FailOnBlocking) != 3 {
		t.Fatalf("VER-001 with every consent = %+v", fs)
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/findings/
```

Expected: a build failure, `undefined: VER001`.

**Step 3: Write the entry.**

`internal/findings/catalogue_verify.go`:

```go
package findings

// VER001 is new in M0.05: `verify` read a live policy whose status it cannot
// trust, so the gate is inconclusive (exit 3), never a pass. It takes no
// consent: `inconclusive` clears only the EVAL-* codes (design §16.3 item 4).
const VER001 Code = "VER-001"

// init appends VER-001 to Catalogue. Catalogue order is not a contract;
// callers find entries with Lookup.
func init() {
	Catalogue = append(Catalogue, Entry{VER001, Inconclusive, "", "M0", "Live status cannot be trusted",
		"verify read the live policy, but its status was not written only by the operator's field manager, or status.observedGeneration or a condition's observedGeneration differs from metadata.generation. The promotion record cannot be checked until the operator catches up. No consent clears it, inconclusive included: run verify again once the operator has reconciled the current generation."})
}
```

**Step 4: Run it and watch it pass.**

```bash
go test ./internal/findings/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/findings`. M0.01's `TestCatalogueIsWellFormed` now also checks VER-001.

Check that no test in the repository depends on `Catalogue` order:

```bash
grep -rn --include='*_test.go' -E 'Catalogue\[|slices\.(IsSorted|Equal)\(Catalogue|sort\.[A-Za-z]+\(Catalogue' internal/ || echo none
```

Expected: `none`.

**Step 5: Commit.**

```bash
gofmt -l internal/findings
make lint
git add internal/findings/catalogue_verify.go internal/findings/catalogue_verify_test.go
git commit -F - <<'EOF'
feat(findings): add VER-001 for live status verify cannot trust

VER-001 takes no consent; inconclusive clears only the EVAL-* codes.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.05-T11: Trusting live status

Design §6: every gate that reads MP status exits 3 unless the operator's field manager wrote the status subresource and each condition's `observedGeneration` equals `metadata.generation`. `StatusTrusted` checks that every `managedFields` entry for the `status` subresource names `nomothetes-operator`, that at least one exists, and that `status.observedGeneration` and every condition's `observedGeneration` equal the generation. Manager names are chosen by clients, so this is a consistency check; the authorizer VAP (M0.04), which lets only the operator ServiceAccount write status, is the boundary. It relies on M0.03 writing status with field owner `v1alpha1.FieldManagerOperator`.

**Files:**
- Create: `internal/verify/doc.go`, `internal/verify/trust.go`
- Test: `internal/verify/trust_test.go`

**Step 1: Write the failing test.**

`internal/verify/trust_test.go`:

```go
package verify

import (
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

// statusPolicy is a policy at generation 4 whose status the operator wrote.
func statusPolicy() *v1alpha1.ManagedPolicy {
	p := &v1alpha1.ManagedPolicy{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "shop", Generation: 4,
		ManagedFields: []metav1.ManagedFieldsEntry{
			{Manager: "nomothetes-cli", Operation: metav1.ManagedFieldsOperationApply},
			{Manager: v1alpha1.FieldManagerOperator, Operation: metav1.ManagedFieldsOperationUpdate, Subresource: "status"},
		}}}
	p.Status.ObservedGeneration = 4
	p.Status.Conditions = []metav1.Condition{
		{Type: v1alpha1.ConditionReady, Status: metav1.ConditionTrue, Reason: v1alpha1.ReasonReady, ObservedGeneration: 4},
		{Type: v1alpha1.ConditionAccepted, Status: metav1.ConditionTrue, Reason: v1alpha1.ReasonAccepted, ObservedGeneration: 4},
	}
	return p
}

func TestStatusTrusted(t *testing.T) {
	if ok, why := StatusTrusted(statusPolicy()); !ok {
		t.Fatalf("operator-written current status must be trusted: %s", why)
	}
	cases := map[string]struct {
		mutate func(p *v1alpha1.ManagedPolicy)
		want   string
	}{
		"foreign status writer": {func(p *v1alpha1.ManagedPolicy) {
			p.ManagedFields = append(p.ManagedFields, metav1.ManagedFieldsEntry{Manager: "kubectl-edit", Subresource: "status"})
		}, `field manager "kubectl-edit"`},
		"never written": {func(p *v1alpha1.ManagedPolicy) { p.ManagedFields = p.ManagedFields[:1] }, "has not written status"},
		"stale status":  {func(p *v1alpha1.ManagedPolicy) { p.Status.ObservedGeneration = 3 }, "status.observedGeneration 3"},
		"stale condition": {func(p *v1alpha1.ManagedPolicy) { p.Status.Conditions[1].ObservedGeneration = 3 },
			"condition Accepted has observedGeneration 3"},
		"no conditions": {func(p *v1alpha1.ManagedPolicy) { p.Status.Conditions = nil }, "no conditions"},
	}
	for name, c := range cases {
		p := statusPolicy()
		c.mutate(p)
		ok, why := StatusTrusted(p)
		if ok || !strings.Contains(why, c.want) {
			t.Errorf("%s: StatusTrusted = %v, %q; want false with %q", name, ok, why, c.want)
		}
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/verify/
```

Expected: a build failure, `undefined: StatusTrusted`.

**Step 3: Write the package comment and the check.**

`internal/verify/doc.go`:

```go
// Package verify is `nomo verify --changed BASE`, the required CI gate
// (design §6). It runs lint.Changed, then checks every label that needs
// measured evidence against the live cluster, with a read-only credential:
// the promotion record's cluster must be the one its layout directory names,
// and the live policy's status must be written by the operator for the
// current generation. In M0 no measured evidence exists, so such a label
// passes only through an `accepted` annotation that a gates.bypassApprovers
// member approved on the pull request.
//
// Ownership: M0.05. M2 replaces NoEvidenceYet with the real evaluation.
package verify
```

`internal/verify/trust.go`:

```go
package verify

import (
	"fmt"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

// StatusTrusted reports whether a gate may read a live policy's status
// (design §6): every status write came from the operator's field manager, and
// status.observedGeneration and every condition's observedGeneration equal
// metadata.generation. Manager names are client-chosen, so this is a
// consistency check; the authorizer VAP, which lets only the operator
// ServiceAccount write status, is the boundary.
func StatusTrusted(p v1alpha1.PolicyObject) (bool, string) {
	wrote := false
	for _, e := range p.GetManagedFields() {
		if e.Subresource != "status" {
			continue
		}
		if e.Manager != v1alpha1.FieldManagerOperator {
			return false, fmt.Sprintf("status was written by field manager %q", e.Manager)
		}
		wrote = true
	}
	if !wrote {
		return false, "the operator has not written status"
	}
	gen := p.GetGeneration()
	st := p.PolicyStatus()
	if st.ObservedGeneration != gen {
		return false, fmt.Sprintf("status.observedGeneration %d differs from metadata.generation %d", st.ObservedGeneration, gen)
	}
	if len(st.Conditions) == 0 {
		return false, "status has no conditions"
	}
	for _, c := range st.Conditions {
		if c.ObservedGeneration != gen {
			return false, fmt.Sprintf("condition %s has observedGeneration %d, not %d", c.Type, c.ObservedGeneration, gen)
		}
	}
	return true, ""
}
```

**Step 4: Run it and watch it pass.**

```bash
go test ./internal/verify/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/verify`.

**Step 5: Commit.**

```bash
gofmt -l internal/verify
make lint
git add internal/verify
git commit -F - <<'EOF'
feat(verify): trust live status only when the operator wrote it

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.05-T12: Bypass approvals

An `accepted` annotation meets a measured-evidence requirement in M0 only when a member of `gates.bypassApprovers` (from BASE) approved the pull request on its current head commit and is neither the author nor the promoter (design §6, `verify`). `bypass` reads the pull request and its reviews once per run, and each team's members once. A login's latest APPROVED, CHANGES_REQUESTED or DISMISSED review decides; COMMENTED and PENDING do not.

DESIGN DEVIATION: an approval counts only on the head commit, so pushing a commit (for example, one that adds the annotation) needs a fresh approval. The promoter `by` is a Kubernetes username; `matchesPromoter` compares it with a GitHub login conservatively (whole name, the part after the last `:`, or that part without `@domain`). No verifiable link between the two exists; see Open questions.

**Files:**
- Create: `internal/verify/bypass.go`
- Test: `internal/verify/bypass_test.go`

**Step 1: Write the failing test.** `fakeReviews` and `head` here are reused by T13 and T14.

`internal/verify/bypass_test.go`:

```go
package verify

import (
	"context"
	"errors"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

const head = "1111111111111111111111111111111111111111"

type fakeReviews struct {
	pr      PullRequest
	reviews []Review
	teams   map[string][]string
	err     error
	calls   int
}

func (f *fakeReviews) PullRequest(context.Context) (PullRequest, error) {
	f.calls++
	return f.pr, f.err
}
func (f *fakeReviews) Reviews(context.Context) ([]Review, error) { return f.reviews, f.err }
func (f *fakeReviews) TeamMembers(_ context.Context, org, team string) ([]string, error) {
	m, ok := f.teams[org+"/"+team]
	if !ok {
		return nil, errors.New("HTTP 404")
	}
	return m, nil
}

func acceptedPolicy(text string) *v1alpha1.ManagedPolicy {
	return &v1alpha1.ManagedPolicy{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "shop",
		Annotations: map[string]string{v1alpha1.AnnotationAccepted: text}}}
}

func TestBypassApprovals(t *testing.T) {
	pr := PullRequest{Number: 7, Author: "alice", HeadSHA: head}
	cases := []struct {
		name    string
		reviews []Review
		by      string
		want    bool
		detail  string
	}{
		{"user approver on head", []Review{{"carol", "APPROVED", head}}, "", true, "approved by carol"},
		{"team approver on head", []Review{{"Bob", "APPROVED", head}}, "", true, "approved by bob (team org/platform)"},
		{"author cannot approve", []Review{{"alice", "APPROVED", head}}, "", false, "no approving review"},
		{"promoter cannot approve", []Review{{"carol", "APPROVED", head}}, "oidc:carol@example.com", false, "no approving review"},
		{"stale approval", []Review{{"carol", "APPROVED", strings.Repeat("0", 40)}}, "", false, "on head 111111111111"},
		{"changes requested later", []Review{{"carol", "APPROVED", head}, {"carol", "CHANGES_REQUESTED", head}}, "", false, "no approving review"},
		{"dismissed later", []Review{{"carol", "APPROVED", head}, {"carol", "DISMISSED", head}}, "", false, "no approving review"},
		{"comment does not undo", []Review{{"carol", "APPROVED", head}, {"carol", "COMMENTED", head}}, "", true, "approved by carol"},
		{"not an approver", []Review{{"mallory", "APPROVED", head}}, "", false, "no approving review"},
	}
	for _, c := range cases {
		b := &bypass{approvers: []string{"carol", "@org/platform"}, reviews: &fakeReviews{pr: pr, reviews: c.reviews, teams: map[string][]string{"org/platform": {"bob"}}}}
		ok, why := b.check(context.Background(), acceptedPolicy("INC-42"), c.by)
		if ok != c.want || !strings.Contains(why, c.detail) {
			t.Errorf("%s: check = %v, %q", c.name, ok, why)
		}
	}
}

func TestBypassRefusals(t *testing.T) {
	ctx := context.Background()
	rv := &fakeReviews{pr: PullRequest{Author: "alice", HeadSHA: head}, reviews: []Review{{"carol", "APPROVED", head}}}
	cases := []struct {
		name string
		b    *bypass
		p    *v1alpha1.ManagedPolicy
		want string
	}{
		{"empty text", &bypass{approvers: []string{"carol"}, reviews: rv}, acceptedPolicy("  "), "empty or longer than 1024 bytes"},
		{"long text", &bypass{approvers: []string{"carol"}, reviews: rv}, acceptedPolicy(strings.Repeat("x", 1025)), "empty or longer than 1024 bytes"},
		{"no approvers", &bypass{reviews: rv}, acceptedPolicy("INC-42"), "gates.bypassApprovers is empty"},
		{"no pull request", &bypass{approvers: []string{"carol"}}, acceptedPolicy("INC-42"), "not running for a pull request"},
	}
	for _, c := range cases {
		if ok, why := c.b.check(ctx, c.p, ""); ok || !strings.Contains(why, c.want) {
			t.Errorf("%s: check = %v, %q", c.name, ok, why)
		}
	}
}

func TestBypassEnvironmentErrors(t *testing.T) {
	ctx := context.Background()
	failing := &fakeReviews{err: errors.New("HTTP 403")}
	b := &bypass{approvers: []string{"carol"}, reviews: failing}
	for i := 0; i < 2; i++ {
		if ok, why := b.check(ctx, acceptedPolicy("INC-42"), ""); ok || !strings.Contains(why, "could not be read") {
			t.Fatalf("check = %v, %q", ok, why)
		}
	}
	if failing.calls != 1 || len(b.errors) != 1 || !strings.Contains(b.errors[0], "HTTP 403") {
		t.Fatalf("reviews must be read once and the error recorded once: calls=%d errors=%v", failing.calls, b.errors)
	}
	b = &bypass{approvers: []string{"@org/missing"}, reviews: &fakeReviews{pr: PullRequest{Author: "alice", HeadSHA: head}, reviews: []Review{{"bob", "APPROVED", head}}}}
	if ok, why := b.check(ctx, acceptedPolicy("INC-42"), ""); ok || !strings.Contains(why, "team org/missing could not be read") || len(b.errors) != 1 {
		t.Fatalf("an unreadable team must not count: %v, %q, %v", ok, why, b.errors)
	}
}

func TestSplitApprovers(t *testing.T) {
	users, teams := splitApprovers([]string{"@Org/Platform", "carol", "@Dave", " ", ""})
	if strings.Join(users, ",") != "carol,dave" || strings.Join(teams, ",") != "org/platform" {
		t.Fatalf("users=%v teams=%v", users, teams)
	}
}

func TestMatchesPromoter(t *testing.T) {
	for _, c := range []struct {
		login, by string
		want      bool
	}{
		{"dave", "oidc:dave@example.com", true},
		{"Dave", "dave", true},
		{"dave", "system:serviceaccount:ci:dave", true},
		{"dave", "david@example.com", false},
		{"dave", "", false},
	} {
		if got := matchesPromoter(c.login, c.by); got != c.want {
			t.Errorf("matchesPromoter(%q, %q) = %v", c.login, c.by, got)
		}
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/verify/
```

Expected: a build failure, `undefined: PullRequest`, `undefined: Review`, `undefined: bypass` and similar.

**Step 3: Write the implementation.**

`internal/verify/bypass.go`:

```go
package verify

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

// PullRequest is the pull request verify runs for.
type PullRequest struct {
	Number  int
	Author  string // GitHub login of the author
	HeadSHA string // current head commit
}

// Review is one submitted pull-request review, in submission order.
type Review struct {
	Login    string
	State    string // APPROVED, CHANGES_REQUESTED, COMMENTED, DISMISSED or PENDING
	CommitID string // the head commit the review was submitted on
}

// Reviews reads the pull request and its reviews. GitHub implements it.
type Reviews interface {
	PullRequest(ctx context.Context) (PullRequest, error)
	Reviews(ctx context.Context) ([]Review, error)
	// TeamMembers lists the logins of org/team. It needs a token that can
	// read the organization's members.
	TeamMembers(ctx context.Context, org, team string) ([]string, error)
}

// bypass decides whether `accepted` annotations are approved. One serves a
// whole run, so reviews and team members are read at most once.
type bypass struct {
	approvers []string // gates.bypassApprovers from BASE
	reviews   Reviews  // nil outside a pull request
	loaded    bool
	pr        PullRequest
	approved  []string // lowercase logins whose latest decisive review approves the head
	loadErr   error
	teams     map[string][]string
	errors    []string // environment problems, for Result.Errors
}

// check decides whether p's accepted annotation is approved: by a
// gates.bypassApprovers member, on the current head commit, who is neither
// the pull request's author nor the promoter `by` (may be "").
func (b *bypass) check(ctx context.Context, p v1alpha1.PolicyObject, by string) (bool, string) {
	raw := p.GetAnnotations()[v1alpha1.AnnotationAccepted]
	switch {
	case strings.TrimSpace(raw) == "" || len(raw) > v1alpha1.MaxAcceptedLength:
		return false, fmt.Sprintf("the accepted annotation is empty or longer than %d bytes", v1alpha1.MaxAcceptedLength)
	case len(b.approvers) == 0:
		return false, "the accepted annotation is not honoured: gates.bypassApprovers is empty at BASE"
	case b.reviews == nil:
		return false, "the accepted annotation cannot be checked: verify is not running for a pull request"
	}
	b.load(ctx)
	if b.loadErr != nil {
		return false, "the accepted annotation cannot be checked: pull-request reviews could not be read"
	}
	users, teams := splitApprovers(b.approvers)
	for _, login := range b.approved {
		if strings.EqualFold(login, b.pr.Author) || matchesPromoter(login, by) {
			continue
		}
		if slices.Contains(users, login) {
			return true, "accepted annotation approved by " + login
		}
		for _, t := range teams {
			members, err := b.teamMembers(ctx, t)
			if err != nil {
				return false, "the accepted annotation cannot be checked: team " + t + " could not be read"
			}
			if slices.Contains(members, login) {
				return true, fmt.Sprintf("accepted annotation approved by %s (team %s)", login, t)
			}
		}
	}
	sha := b.pr.HeadSHA
	if len(sha) > 12 {
		sha = sha[:12]
	}
	return false, "the accepted annotation has no approving review on head " + sha +
		" from gates.bypassApprovers by someone other than the author and the promoter"
}

// load reads the pull request and its reviews once. A login's latest
// APPROVED, CHANGES_REQUESTED or DISMISSED review decides; COMMENTED and
// PENDING do not. An approval counts only on the current head commit, so a
// commit pushed after it (for example, one that adds the annotation) needs a
// new approval.
func (b *bypass) load(ctx context.Context) {
	if b.loaded {
		return
	}
	b.loaded = true
	pr, err := b.reviews.PullRequest(ctx)
	if err == nil {
		var reviews []Review
		if reviews, err = b.reviews.Reviews(ctx); err == nil {
			b.pr = pr
			b.approved = approvedOn(reviews, pr.HeadSHA)
			return
		}
	}
	b.loadErr = err
	b.errors = append(b.errors, "pull-request reviews: "+err.Error())
}

// approvedOn returns the lowercase logins whose latest decisive review is an
// approval of head, in first-review order.
func approvedOn(reviews []Review, head string) []string {
	latest := map[string]Review{}
	var order []string
	for _, rv := range reviews {
		switch rv.State {
		case "APPROVED", "CHANGES_REQUESTED", "DISMISSED":
			login := strings.ToLower(rv.Login)
			if _, seen := latest[login]; !seen {
				order = append(order, login)
			}
			latest[login] = rv
		}
	}
	var out []string
	for _, login := range order {
		if rv := latest[login]; rv.State == "APPROVED" && rv.CommitID == head {
			out = append(out, login)
		}
	}
	return out
}

// teamMembers lists a team's members once per run, lowercased.
func (b *bypass) teamMembers(ctx context.Context, team string) ([]string, error) {
	if m, ok := b.teams[team]; ok {
		return m, nil
	}
	org, slug, _ := strings.Cut(team, "/")
	members, err := b.reviews.TeamMembers(ctx, org, slug)
	if err != nil {
		b.errors = append(b.errors, fmt.Sprintf("team %s: %v", team, err))
		return nil, err
	}
	for i := range members {
		members[i] = strings.ToLower(members[i])
	}
	if b.teams == nil {
		b.teams = map[string][]string{}
	}
	b.teams[team] = members
	return members, nil
}

// splitApprovers splits gates.bypassApprovers into lowercase user logins
// ("alice" or "@alice") and teams ("@org/team" becomes "org/team").
func splitApprovers(entries []string) (users, teams []string) {
	for _, e := range entries {
		e = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(e), "@"))
		switch {
		case e == "":
		case strings.Contains(e, "/"):
			teams = append(teams, e)
		default:
			users = append(users, e)
		}
	}
	return users, teams
}

// matchesPromoter reports whether a GitHub login may be the promoter `by`, a
// Kubernetes username. No verifiable link exists between the two, so the
// match is conservative: the whole username, the part after its last ':', or
// that part without an '@domain' suffix, compared case-insensitively.
func matchesPromoter(login, by string) bool {
	if by == "" {
		return false
	}
	login, b := strings.ToLower(login), strings.ToLower(by)
	last := b[strings.LastIndex(b, ":")+1:]
	local, _, _ := strings.Cut(last, "@")
	return login == b || login == last || login == local
}
```

**Step 4: Run it and watch it pass.**

```bash
go test ./internal/verify/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/verify`.

**Step 5: Commit.**

```bash
gofmt -l internal/verify
make lint
git add internal/verify/bypass.go internal/verify/bypass_test.go
git commit -F - <<'EOF'
feat(verify): honour accepted only with a bypassApprovers approval

The approval must be on the current head commit, by someone other
than the pull request's author and the promoter.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.05-T13: `verify.Run`

`Run` reads BASE once, runs `lint.Changed` with the same options but BASE pinned to the resolved commit SHA (so a ref that moves mid-run cannot give lint a different workspace), keeps only `GateCodes`, and for each change whose labels need measured evidence builds one finding:

1. A promotion record is checked in this order: its `contentHash` equals `render.EmbeddedHash(spec.resource)`; BASE has a workspace and the file's layout directory names a workspace cluster; the record's `cluster` equals that cluster's `clusterUID` ("It rejects a record whose cluster UID differs from that of its directory under layout"); the cluster's kubeconfig context reaches a cluster whose kube-system uid is that `clusterUID` (otherwise an environment error); the live policy exists, has the record's uid and generation, and its candidate is the promoted content; its status is trusted (otherwise VER-001, exit 3); `EvidenceFunc` accepts `status.evidence` against the BASE gates for the cluster's class. In M0 `NoEvidenceYet` always refuses: the operator writes no evidence before M2.
2. Otherwise an `accepted` annotation is checked by T12's `bypass`.
3. A satisfied requirement is CLS-001 with `consented: true` and the reason in the detail; an unsatisfied one is CLS-001 listing every reason.

Consents come from `lint.Changed` (T9), so verify honours a `policy.nomothetes.io/consents` entry only when its hash equals `render.DesiredSpecHash` of the changed file in the checked-out merge commit (design §16.3 item 3). An entry kept from an earlier pull request clears nothing, and an unbound value is SPEC-002, a gate code. verify applies no consent to its own CLS-001 and VER-001. An `inconclusive` entry, which `nomo apply` writes after `plan --accept inconclusive`, is honoured but clears nothing here: VER-001 has no consent, so a run with VER-001 exits 3 (design §16.3 item 4; T10). The two consent tests below pin both rules.

DESIGN DEVIATION: `verify` gates on `GateCodes` only (SPEC-001 to SPEC-003, LAYOUT-001, CNP-006, CNP-010, CLS-002, CLS-003, REV-001, BYPASS-001, CFG-001, plus CLS-001 and VER-001), not on CNP-005, CNP-008, CNP-013 or CNP-014, which depend on other policies or on a Cilium minor the repository does not record. It contacts a cluster only for a change with a promotion record.

**Files:**
- Create: `internal/verify/verify.go`
- Test: `internal/verify/verify_test.go`

**Step 1: Write the failing test.** It builds a real Git repository (a committed candidate-only policy, promoted in the working tree), a fake `Cluster` and T12's `fakeReviews`.

`internal/verify/verify_test.go`:

```go
package verify

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/yaml"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/lint"
	"github.com/nomothetes/nomothetes/internal/manifest"
	"github.com/nomothetes/nomothetes/internal/render"
	"github.com/nomothetes/nomothetes/internal/workspace"
)

const ws = `clusters:
- {name: prod-eu, context: prod-eu, class: prod, delivery: gitops, clusterUID: uid-prod}
gates:
  bypassApprovers: ["carol", "@org/platform"]
`

const mpPath = "nomothetes/prod-eu/shop/ciliumnetworkpolicy-api.yaml"

const specYAML = `endpointSelector: {matchLabels: {app: api}}
ingress:
- fromEndpoints: [{matchLabels: {app: web}}]
`

func indent(s, pre string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, l := range lines {
		lines[i] = pre + l
	}
	return strings.Join(lines, "\n") + "\n"
}

// mp renders a ManagedPolicy with specYAML as resource and/or candidate.
func mp(resource, candidate bool, annotations map[string]string) string {
	s := "apiVersion: policy.nomothetes.io/v1alpha1\nkind: ManagedPolicy\nmetadata:\n  name: api\n  namespace: shop\n"
	if len(annotations) > 0 {
		b, _ := json.Marshal(annotations)
		s += "  annotations: " + string(b) + "\n"
	}
	s += "spec:\n"
	emb := "    apiVersion: cilium.io/v2\n    kind: CiliumNetworkPolicy\n    metadata: {name: api}\n    spec:\n" + indent(specYAML, "      ")
	if resource {
		s += "  resource:\n" + emb
	}
	if candidate {
		s += "  candidate:\n" + emb
	}
	return s
}

func contentHash(t *testing.T) string {
	t.Helper()
	var spec map[string]any
	if err := yaml.Unmarshal([]byte(specYAML), &spec); err != nil {
		t.Fatal(err)
	}
	h, err := render.EmbeddedHash(&unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy", "spec": spec,
	}})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func record(t *testing.T, cluster string) string {
	h := contentHash(t)
	s, err := v1alpha1.PromotionRecord{
		Labels: []string{"FirstPolicy"}, MP: "mp-uid", Generation: 4, Cluster: cluster,
		ContentHash: h, EvidenceDigest: h, StoreHead: h, By: "oidc:dave@example.com",
	}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// promotionRepo commits a candidate-only MP, then promotes it in the working tree.
func promotionRepo(t *testing.T, annotations map[string]string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	run := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	write := func(p, s string) {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run("init", "-q", "-b", "main")
	write("nomothetes.yaml", ws)
	write(mpPath, mp(false, true, nil))
	run("add", "-A")
	run("commit", "-q", "-m", "candidate")
	write(mpPath, mp(true, false, annotations))
	return dir
}

type fakeCluster struct {
	uid    string
	policy v1alpha1.PolicyObject
	err    error
	reads  int
}

func (f *fakeCluster) UID(context.Context) (string, error) { return f.uid, f.err }
func (f *fakeCluster) GetPolicy(_ context.Context, kind, ns, name string) (v1alpha1.PolicyObject, error) {
	f.reads++
	return f.policy, f.err
}

// livePolicy is the live MP before the promotion merges: the candidate holds the promoted content.
func livePolicy(t *testing.T, statusManager string, observed int64) *v1alpha1.ManagedPolicy {
	t.Helper()
	var spec map[string]any
	if err := yaml.Unmarshal([]byte(specYAML), &spec); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy", "metadata": map[string]any{"name": "api"}, "spec": spec})
	p := &v1alpha1.ManagedPolicy{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "shop", UID: "mp-uid", Generation: 4,
		ManagedFields: []metav1.ManagedFieldsEntry{{Manager: statusManager, Operation: metav1.ManagedFieldsOperationUpdate, Subresource: "status"}}}}
	p.Spec.Candidate = &runtime.RawExtension{Raw: b}
	p.Status.ObservedGeneration = observed
	p.Status.Conditions = []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: observed}}
	return p
}

func run(t *testing.T, dir string, cl *fakeCluster, rv Reviews, ev EvidenceFunc) *Result {
	t.Helper()
	res, err := Run(context.Background(), Options{
		Changed: lint.ChangedOptions{Options: lint.Options{RepoRoot: dir}, Base: "main"},
		Connect: func(_ context.Context, c workspace.Cluster) (Cluster, error) {
			if cl == nil {
				return nil, errors.New("no cluster in this test")
			}
			return cl, nil
		},
		Reviews:  rv,
		Evidence: ev,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return res
}

func cls001(t *testing.T, res *Result) findings.Finding {
	t.Helper()
	for _, f := range res.Findings {
		if f.Code == findings.CLS001 || f.Code == findings.VER001 {
			return f
		}
	}
	t.Fatalf("no CLS-001 or VER-001 in %+v", res.Findings)
	return findings.Finding{}
}

func TestPromotionWithoutRecordOrBypassFails(t *testing.T) {
	cl := &fakeCluster{uid: "uid-prod"}
	res := run(t, promotionRepo(t, nil), cl, nil, nil)
	f := cls001(t, res)
	if f.Code != findings.CLS001 || f.Consented || !strings.Contains(f.Observed.Detail, "FirstPolicy: no promotion record") {
		t.Fatalf("finding = %+v", f)
	}
	if cl.reads != 0 || res.ClusterRead {
		t.Fatal("no record means no cluster read")
	}
	if findings.ExitCode(res.Findings, findings.FailOnBlocking) != 1 {
		t.Fatal("exit must be 1")
	}
}

func TestApprovedBypassPassesTheGate(t *testing.T) {
	accepted := map[string]string{v1alpha1.AnnotationAccepted: "INC-42: restore payments egress"}
	rv := &fakeReviews{pr: PullRequest{Number: 7, Author: "alice", HeadSHA: head}, reviews: []Review{{"carol", "APPROVED", head}}}
	res := run(t, promotionRepo(t, accepted), nil, rv, nil)
	f := cls001(t, res)
	if !f.Consented || !strings.Contains(f.Observed.Detail, "FirstPolicy: accepted annotation approved by carol") {
		t.Fatalf("finding = %+v", f)
	}
	if findings.ExitCode(res.Findings, findings.FailOnBlocking) != 0 {
		t.Fatalf("an approved bypass passes; BYPASS-001 is review_required: %+v", res.Findings)
	}
}

func TestPromoterCannotApproveTheBypass(t *testing.T) {
	ann := map[string]string{v1alpha1.AnnotationAccepted: "INC-42", v1alpha1.AnnotationPromotion: record(t, "uid-prod")}
	rv := &fakeReviews{pr: PullRequest{Author: "alice", HeadSHA: head}, reviews: []Review{{"dave", "APPROVED", head}}, teams: map[string][]string{"org/platform": {"dave"}}}
	cl := &fakeCluster{uid: "uid-prod", policy: livePolicy(t, v1alpha1.FieldManagerOperator, 4)}
	f := cls001(t, run(t, promotionRepo(t, ann), cl, rv, nil))
	if f.Consented {
		t.Fatalf("dave promoted (by oidc:dave@example.com), so dave's approval must not count: %+v", f)
	}
}

func TestRecordClusterMustMatchItsDirectory(t *testing.T) {
	ann := map[string]string{v1alpha1.AnnotationPromotion: record(t, "uid-dev")}
	cl := &fakeCluster{uid: "uid-prod"}
	f := cls001(t, run(t, promotionRepo(t, ann), cl, nil, nil))
	if f.Consented || !strings.Contains(f.Observed.Detail, `differs from that of its directory's cluster "prod-eu"`) || cl.reads != 0 {
		t.Fatalf("finding = %+v reads = %d", f, cl.reads)
	}
}

func TestContextReachingAnotherClusterIsAnEnvironmentError(t *testing.T) {
	ann := map[string]string{v1alpha1.AnnotationPromotion: record(t, "uid-prod")}
	res := run(t, promotionRepo(t, ann), &fakeCluster{uid: "uid-other"}, nil, nil)
	if len(res.Errors) != 1 || !strings.Contains(res.Errors[0], `context "prod-eu" reaches a cluster`) {
		t.Fatalf("errors = %v", res.Errors)
	}
}

func TestUntrustedStatusIsInconclusive(t *testing.T) {
	ann := map[string]string{v1alpha1.AnnotationPromotion: record(t, "uid-prod")}
	for name, live := range map[string]*v1alpha1.ManagedPolicy{
		"foreign manager":  livePolicy(t, "kubectl-edit", 4),
		"stale generation": livePolicy(t, v1alpha1.FieldManagerOperator, 3),
	} {
		res := run(t, promotionRepo(t, ann), &fakeCluster{uid: "uid-prod", policy: live}, nil, nil)
		f := cls001(t, res)
		if f.Code != findings.VER001 || findings.ExitCode(res.Findings, findings.FailOnBlocking) != 3 {
			t.Errorf("%s: finding = %+v", name, f)
		}
	}
}

func TestTrustedRecordStillNeedsEvidenceInM0(t *testing.T) {
	ann := map[string]string{v1alpha1.AnnotationPromotion: record(t, "uid-prod")}
	cl := &fakeCluster{uid: "uid-prod", policy: livePolicy(t, v1alpha1.FieldManagerOperator, 4)}
	res := run(t, promotionRepo(t, ann), cl, nil, nil)
	f := cls001(t, res)
	if f.Code != findings.CLS001 || f.Consented || !strings.Contains(f.Observed.Detail, "not available before milestone M2") || !res.ClusterRead {
		t.Fatalf("finding = %+v", f)
	}
	var gotGates workspace.EffectiveGateSet
	pass := func(_ v1alpha1.PolicyObject, _ v1alpha1.PromotionRecord, g workspace.EffectiveGateSet) (bool, string) {
		gotGates = g
		return true, "zero would-drops"
	}
	f = cls001(t, run(t, promotionRepo(t, ann), cl, nil, pass))
	if !f.Consented || !strings.Contains(f.Observed.Detail, "verified promotion record (zero would-drops)") {
		t.Fatalf("finding = %+v", f)
	}
	if gotGates.MinObserve.Duration != workspace.BuiltinProdMinObserve {
		t.Fatalf("prod gates must come from BASE: %+v", gotGates)
	}
}

func TestOnlyGateCodesAreReported(t *testing.T) {
	dir := promotionRepo(t, nil)
	// A deny-all candidate raises CNP-004 (info) in lint; verify does not report it.
	if err := os.WriteFile(filepath.Join(dir, mpPath), []byte(strings.Replace(mp(false, true, nil), "- fromEndpoints: [{matchLabels: {app: web}}]", "- {}", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, f := range run(t, dir, nil, nil, nil).Findings {
		if f.Code == findings.CNP004 {
			t.Fatalf("CNP-004 is not a gate code: %+v", f)
		}
	}
}

// specHash is render.DesiredSpecHash of the one policy in text: the hash a
// consents entry must name.
func specHash(t *testing.T, text string) string {
	t.Helper()
	docs := manifest.Parse(mpPath, []byte(text))
	if len(docs) != 1 || docs[0].Policy == nil {
		t.Fatalf("want one policy: %+v", docs)
	}
	h, err := render.DesiredSpecHash(docs[0].Policy.PolicySpec())
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// commitAll commits the working tree of dir.
func commitAll(t *testing.T, dir, msg string) {
	t.Helper()
	cmd := exec.Command("git", "-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "commit", "-q", "-am", msg)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git commit: %v\n%s", err, out)
	}
}

func TestConsentsMustBeBoundToTheChangedSpec(t *testing.T) {
	dir := promotionRepo(t, nil)
	commitAll(t, dir, "promote")
	// Changing an existing allow rule is Narrowing (CLS-002); no cluster is read.
	narrowed := func(ann map[string]string) string {
		return strings.Replace(mp(true, false, ann), "{app: web}", "{app: web2}", 1)
	}
	for name, c := range map[string]struct {
		consents string
		cleared  bool
	}{
		"bound to this change":          {"narrowing@" + specHash(t, narrowed(nil)), true},
		"kept for the promoted content": {"narrowing@" + specHash(t, mp(true, false, nil)), false},
		"unbound":                       {"narrowing", false},
	} {
		text := narrowed(map[string]string{v1alpha1.AnnotationConsents: c.consents})
		if err := os.WriteFile(filepath.Join(dir, mpPath), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		res := run(t, dir, nil, nil, nil)
		var f findings.Finding
		for _, g := range res.Findings {
			if g.Code == findings.CLS002 {
				f = g
			}
		}
		exit := findings.ExitCode(res.Findings, findings.FailOnBlocking)
		if f.Code == "" || f.Consented != c.cleared || (exit == 0) != c.cleared {
			t.Errorf("%s: exit %d, findings = %+v", name, exit, res.Findings)
		}
	}
}

func TestInconclusiveConsentNeverClearsVER001(t *testing.T) {
	// An inconclusive entry bound to this very spec, as nomo apply writes it
	// after plan --accept inconclusive (design §16.3 item 4).
	ann := map[string]string{
		v1alpha1.AnnotationPromotion: record(t, "uid-prod"),
		v1alpha1.AnnotationConsents:  "inconclusive@" + specHash(t, mp(true, false, nil)),
	}
	res := run(t, promotionRepo(t, ann), &fakeCluster{uid: "uid-prod", policy: livePolicy(t, "kubectl-edit", 4)}, nil, nil)
	if len(res.Changes) != 1 || !slices.Contains(lint.HonouredConsents(res.Changes[0].New), findings.ConsentInconclusive) {
		t.Fatalf("the entry is bound to this spec, so lint honours it: %+v", res.Changes)
	}
	f := cls001(t, res)
	if f.Code != findings.VER001 || f.Consented || findings.Cleared(res.Findings, findings.FailOnBlocking) ||
		findings.ExitCode(res.Findings, findings.FailOnBlocking) != 3 {
		t.Fatalf("inconclusive must never clear VER-001: %+v", res.Findings)
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/verify/
```

Expected: a build failure, `undefined: Run`, `undefined: Options`, `undefined: EvidenceFunc` and similar.

**Step 3: Write the implementation.**

`internal/verify/verify.go`:

```go
package verify

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/classify"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/lint"
	"github.com/nomothetes/nomothetes/internal/render"
	"github.com/nomothetes/nomothetes/internal/workspace"
)

// GateCodes are the codes verify reports from lint.Changed. Others depend on
// the cluster or on a Cilium minor the repository does not record; `check`
// and `plan` report them. CLS-001 is recomputed here; VER-001 is verify's own.
var GateCodes = []findings.Code{
	findings.SPEC001, findings.SPEC002, findings.SPEC003, findings.LAYOUT001, findings.CNP006,
	findings.CNP010, findings.CLS002, findings.CLS003, findings.REV001, findings.BYPASS001, findings.CFG001,
}

// Cluster is read access to one target cluster.
type Cluster interface {
	// UID returns the uid of the kube-system namespace.
	UID(ctx context.Context) (string, error)
	// GetPolicy returns the live ManagedPolicy or ClusterManagedPolicy, or nil when it does not exist.
	GetPolicy(ctx context.Context, kind, namespace, name string) (v1alpha1.PolicyObject, error)
}

// Connect opens read access to a workspace cluster (its kubeconfig context).
type Connect func(ctx context.Context, c workspace.Cluster) (Cluster, error)

// EvidenceFunc decides whether the live policy's status.evidence meets the
// gates for the promoted content. It runs only after the record matched the
// live policy and its status is trusted.
type EvidenceFunc func(live v1alpha1.PolicyObject, rec v1alpha1.PromotionRecord, gates workspace.EffectiveGateSet) (ok bool, detail string)

// NoEvidenceYet is the M0 EvidenceFunc: the operator writes no evidence before M2.
func NoEvidenceYet(v1alpha1.PolicyObject, v1alpha1.PromotionRecord, workspace.EffectiveGateSet) (bool, string) {
	return false, "measured evidence is not available before milestone M2"
}

// Options configure Run.
type Options struct {
	Changed lint.ChangedOptions
	// Connect opens clusters; required.
	Connect Connect
	// Reviews reads pull-request reviews; nil outside a pull request.
	Reviews Reviews
	// Evidence evaluates status.evidence; nil means NoEvidenceYet.
	Evidence EvidenceFunc
}

// Result is the outcome of Run.
type Result struct {
	Findings []findings.Finding
	Changes  []lint.Change
	// Errors are environment problems (unreachable cluster, unreadable reviews).
	// Any of them makes the run exit 4 unless a blocking finding already fails it.
	Errors []string
	// ClusterRead is true when a live policy was read.
	ClusterRead bool
}

// Run verifies the changes between opts.Changed.Base and the working tree.
func Run(ctx context.Context, opts Options) (*Result, error) {
	if opts.Evidence == nil {
		opts.Evidence = NoEvidenceYet
	}
	root := opts.Changed.RepoRoot
	if root == "" {
		root = "."
	}
	base, err := lint.ReadBase(ctx, root, opts.Changed.Base)
	if err != nil {
		return nil, err
	}
	// Pin BASE to the commit just resolved, so lint.Changed reads the same
	// workspace and history even if the ref moves during the run.
	changedOpts := opts.Changed
	changedOpts.Base = base.Rev
	cr, err := lint.Changed(ctx, changedOpts)
	if err != nil {
		return nil, err
	}
	r := &runner{opts: opts, ws: base.Workspace, res: &Result{Findings: []findings.Finding{}, Changes: cr.Changes}}
	r.bp = &bypass{reviews: opts.Reviews}
	if base.Workspace != nil {
		r.bp.approvers = base.Workspace.Gates.BypassApprovers
	}
	for _, f := range cr.Findings {
		if slices.Contains(GateCodes, f.Code) {
			r.res.Findings = append(r.res.Findings, f)
		}
	}
	for _, c := range cr.Changes {
		if len(needsMeasured(c.Labels)) > 0 {
			r.res.Findings = append(r.res.Findings, r.measured(ctx, c))
		}
	}
	r.res.Errors = append(r.res.Errors, r.bp.errors...)
	findings.Sort(r.res.Findings)
	return r.res, nil
}

// needsMeasured returns the labels that need measured evidence.
func needsMeasured(labels []classify.Label) []string {
	var out []string
	for _, l := range labels {
		if l.NeedsMeasuredEvidence() {
			out = append(out, string(l))
		}
	}
	return out
}

type runner struct {
	opts Options
	ws   *workspace.Workspace
	res  *Result
	bp   *bypass
}

// measured returns the finding for one change whose labels need measured
// evidence: CLS-001 (consented when a verified record or an approved bypass
// meets the requirement) or VER-001 when the live status cannot be trusted.
func (r *runner) measured(ctx context.Context, c lint.Change) findings.Finding {
	labels := strings.Join(needsMeasured(c.Labels), ", ")
	p := c.New
	obs := findings.Observed{File: c.Path, Kind: p.PolicyKind(), Namespace: p.GetNamespace(), Name: p.GetName()}
	var reasons []string
	untrusted := ""
	by := ""
	if raw, ok := p.GetAnnotations()[v1alpha1.AnnotationPromotion]; ok {
		rec, err := v1alpha1.ParsePromotionRecord(raw)
		if err != nil {
			reasons = append(reasons, "the promotion record is malformed")
		} else {
			by = rec.By
			ok, why, trust := r.checkRecord(ctx, c, rec)
			if ok {
				obs.Detail = labels + ": verified promotion record (" + why + ")"
				f := findings.New(findings.CLS001, obs)
				f.Consented = true
				return f
			}
			reasons = append(reasons, why)
			untrusted = trust
		}
	} else {
		reasons = append(reasons, "no promotion record")
	}
	if _, ok := p.GetAnnotations()[v1alpha1.AnnotationAccepted]; ok {
		ok, why := r.bp.check(ctx, p, by)
		if ok {
			obs.Detail = labels + ": " + why
			f := findings.New(findings.CLS001, obs)
			f.Consented = true
			return f
		}
		reasons = append(reasons, why)
	}
	obs.Detail = labels + ": " + strings.Join(reasons, "; ")
	if untrusted != "" {
		return findings.New(findings.VER001, obs)
	}
	return findings.New(findings.CLS001, obs)
}

// checkRecord checks a promotion record against the BASE workspace and the
// live cluster. It returns whether the record meets the requirement, why, and
// a non-empty reason when the live status is not trusted.
func (r *runner) checkRecord(ctx context.Context, c lint.Change, rec v1alpha1.PromotionRecord) (bool, string, string) {
	p := c.New
	if h := resourceHash(p); h == "" || h != rec.ContentHash {
		return false, "the promotion record's contentHash does not match spec.resource", ""
	}
	if r.ws == nil {
		return false, "BASE has no workspace, so the record's cluster cannot be checked", ""
	}
	info, ok := r.ws.MatchPath(c.Path)
	if !ok {
		return false, "the file is outside the workspace layout", ""
	}
	cluster, ok := clusterByName(r.ws, info.Cluster)
	if !ok {
		return false, fmt.Sprintf("cluster %q is not in the BASE workspace", info.Cluster), ""
	}
	if rec.Cluster != cluster.ClusterUID {
		return false, fmt.Sprintf("the promotion record's cluster UID differs from that of its directory's cluster %q", cluster.Name), ""
	}
	cl, err := r.opts.Connect(ctx, cluster)
	if err != nil {
		return r.envError("cluster %q: %v", cluster.Name, err)
	}
	uid, err := cl.UID(ctx)
	if err != nil {
		return r.envError("cluster %q: %v", cluster.Name, err)
	}
	if uid != cluster.ClusterUID {
		return r.envError("context %q reaches a cluster whose kube-system uid is not the workspace clusterUID of %q", cluster.Context, cluster.Name)
	}
	live, err := cl.GetPolicy(ctx, p.PolicyKind(), p.GetNamespace(), p.GetName())
	if err != nil {
		return r.envError("cluster %q: read %s: %v", cluster.Name, p.PolicyKind(), err)
	}
	r.res.ClusterRead = true
	switch {
	case live == nil:
		return false, "the live policy does not exist", ""
	case string(live.GetUID()) != rec.MP:
		return false, "the promotion record names another policy uid", ""
	case live.GetGeneration() != rec.Generation:
		return false, fmt.Sprintf("the live policy is at generation %d, the record at %d", live.GetGeneration(), rec.Generation), ""
	case candidateHash(live) != rec.ContentHash:
		return false, "the live candidate is not the promoted content", ""
	}
	if ok, why := StatusTrusted(live); !ok {
		return false, "live status is not trusted: " + why, why
	}
	ok, why := r.opts.Evidence(live, rec, r.ws.EffectiveGates(cluster.Class))
	return ok, why, ""
}

func (r *runner) envError(format string, args ...any) (bool, string, string) {
	msg := fmt.Sprintf(format, args...)
	r.res.Errors = append(r.res.Errors, msg)
	return false, "the promotion record could not be checked (environment error)", ""
}

func clusterByName(ws *workspace.Workspace, name string) (workspace.Cluster, bool) {
	for _, c := range ws.Clusters {
		if c.Name == name {
			return c, true
		}
	}
	return workspace.Cluster{}, false
}

func resourceHash(p v1alpha1.PolicyObject) string {
	u, err := p.PolicySpec().ResourceObject()
	return hashOf(u, err)
}

func candidateHash(p v1alpha1.PolicyObject) string {
	u, err := p.PolicySpec().CandidateObject()
	return hashOf(u, err)
}

func hashOf(u *unstructured.Unstructured, err error) string {
	if err != nil || u == nil {
		return ""
	}
	h, err := render.EmbeddedHash(u)
	if err != nil {
		return ""
	}
	return h
}
```

**Step 4: Run it and watch it pass.**

```bash
go test ./internal/verify/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/verify`.

**Step 5: Commit.**

```bash
gofmt -l internal/verify
make lint
git add internal/verify/verify.go internal/verify/verify_test.go
git commit -F - <<'EOF'
feat(verify): gate measured-evidence labels on live operator status

A promotion record must match its layout cluster's UID, the live
policy and trusted status; M0 has no evidence, so only an approved
accepted annotation passes. Untrusted status is VER-001 (exit 3), and
no consent clears it. A consents entry clears CLS-002 or CLS-003 only
when it is bound to the changed file's spec.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.05-T14: The GitHub client

`GitHubFromEnv` returns nil outside a pull request (no `GITHUB_EVENT_PATH`, or an event without `pull_request`). It requires an https `GITHUB_API_URL` (default `https://api.github.com`), an `owner/name` repository and `GITHUB_TOKEN`. It keeps the event's `pull_request.head.sha`: the head whose merge result this run checked out. `PullRequest` fails if the API reports a different head, because approvals of a newer commit must not count for older content; the newer commit has its own run. Requests carry `Accept: application/vnd.github+json`, `X-GitHub-Api-Version: 2022-11-28` and a bearer token; bodies are capped at 4 MiB; lists are paged 100 at a time up to 30 pages; a non-200 status is reported with its code only, never the body. Go's HTTP client does not forward the `Authorization` header to another host on redirect.

**Files:**
- Create: `internal/verify/github.go`
- Test: `internal/verify/github_test.go`

**Step 1: Write the failing test.**

`internal/verify/github_test.go`:

```go
package verify

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fakeGitHub(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/org/gitops/pulls/7", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"user":{"login":"alice"},"head":{"sha":"`+head+`"}}`)
	})
	mux.HandleFunc("/repos/org/gitops/pulls/7/reviews", func(w http.ResponseWriter, r *http.Request) {
		var page []map[string]any
		if r.URL.Query().Get("page") == "1" {
			for i := 0; i < 100; i++ {
				page = append(page, map[string]any{"user": map[string]any{"login": "bot"}, "state": "COMMENTED", "commit_id": head})
			}
		} else {
			page = append(page, map[string]any{"user": map[string]any{"login": "carol"}, "state": "APPROVED", "commit_id": head})
			page = append(page, map[string]any{"user": nil, "state": "APPROVED", "commit_id": head})
		}
		_ = json.NewEncoder(w).Encode(page)
	})
	mux.HandleFunc("/orgs/org/teams/platform/members", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `[{"login":"bob"}]`)
	})
	mux.HandleFunc("/orgs/org/teams/secret/members", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"message":"token ghs_should_not_leak"}`, http.StatusForbidden)
	})
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" || r.Header.Get("X-GitHub-Api-Version") != "2022-11-28" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mux.ServeHTTP(w, r)
	}))
}

func TestGitHubClient(t *testing.T) {
	srv := fakeGitHub(t)
	defer srv.Close()
	g := &GitHub{API: srv.URL, Repo: "org/gitops", PR: 7, Token: "test-token", HeadSHA: head}
	ctx := context.Background()
	pr, err := g.PullRequest(ctx)
	if err != nil || pr.Author != "alice" || pr.HeadSHA != head || pr.Number != 7 {
		t.Fatalf("PullRequest = %+v, %v", pr, err)
	}
	stale := &GitHub{API: srv.URL, Repo: "org/gitops", PR: 7, Token: "test-token", HeadSHA: strings.Repeat("2", 40)}
	if _, err := stale.PullRequest(ctx); err == nil || !strings.Contains(err.Error(), "head moved") {
		t.Fatalf("a run for an older head must not read the newer head's approvals: %v", err)
	}
	reviews, err := g.Reviews(ctx)
	if err != nil || len(reviews) != 101 || reviews[100].Login != "carol" {
		t.Fatalf("Reviews = %d, %v", len(reviews), err)
	}
	members, err := g.TeamMembers(ctx, "org", "platform")
	if err != nil || len(members) != 1 || members[0] != "bob" {
		t.Fatalf("TeamMembers = %v, %v", members, err)
	}
	_, err = g.TeamMembers(ctx, "org", "secret")
	if err == nil || !strings.Contains(err.Error(), "HTTP 403") || strings.Contains(err.Error(), "ghs_") {
		t.Fatalf("a 403 must be reported without the response body: %v", err)
	}
	if _, err := g.TeamMembers(ctx, "org", "../x"); err == nil {
		t.Fatal("an invalid team slug must be refused")
	}
	g.Token = "wrong"
	if _, err := g.PullRequest(ctx); err == nil || !strings.Contains(err.Error(), "HTTP 401") {
		t.Fatalf("bad token error = %v", err)
	}
}

func TestGitHubFromEnv(t *testing.T) {
	dir := t.TempDir()
	prEvent := filepath.Join(dir, "pr.json")
	pushEvent := filepath.Join(dir, "push.json")
	if err := os.WriteFile(prEvent, []byte(`{"pull_request":{"number":7,"head":{"sha":"`+head+`"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pushEvent, []byte(`{"ref":"refs/heads/main"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	full := map[string]string{"GITHUB_EVENT_PATH": prEvent, "GITHUB_REPOSITORY": "org/gitops", "GITHUB_TOKEN": "t"}

	g, err := GitHubFromEnv(env(full))
	if err != nil || g == nil || g.PR != 7 || g.API != "https://api.github.com" || g.Repo != "org/gitops" || g.HeadSHA != head {
		t.Fatalf("GitHubFromEnv = %+v, %v", g, err)
	}
	if g, err := GitHubFromEnv(env(map[string]string{})); g != nil || err != nil {
		t.Fatalf("outside Actions = %+v, %v", g, err)
	}
	if g, err := GitHubFromEnv(env(map[string]string{"GITHUB_EVENT_PATH": pushEvent})); g != nil || err != nil {
		t.Fatalf("a push event is not a pull request: %+v, %v", g, err)
	}
	for name, mutate := range map[string]func(m map[string]string){
		"http api":     func(m map[string]string) { m["GITHUB_API_URL"] = "http://api.github.com" },
		"bad repo":     func(m map[string]string) { m["GITHUB_REPOSITORY"] = "org/gitops/../x" },
		"no token":     func(m map[string]string) { delete(m, "GITHUB_TOKEN") },
		"missing file": func(m map[string]string) { m["GITHUB_EVENT_PATH"] = filepath.Join(dir, "none.json") },
	} {
		m := map[string]string{}
		for k, v := range full {
			m[k] = v
		}
		mutate(m)
		if _, err := GitHubFromEnv(env(m)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/verify/
```

Expected: a build failure, `undefined: GitHub` and `undefined: GitHubFromEnv`.

**Step 3: Write the implementation.**

`internal/verify/github.go`:

```go
package verify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"time"
)

// GitHub reads one pull request's reviews through the GitHub REST API. It
// implements Reviews.
type GitHub struct {
	API   string // for example https://api.github.com
	Repo  string // owner/name
	PR    int
	Token string
	// HeadSHA is pull_request.head.sha from the event that started this run:
	// the commit whose merge result is checked out. PullRequest fails when the
	// pull request's head has moved since, so approvals of a newer commit
	// never count for older content. "" skips the check.
	HeadSHA string
	HTTP    *http.Client
}

const (
	maxGitHubBody  = 4 << 20
	maxEventBytes  = 25 << 20
	maxGitHubPages = 30
)

var (
	repoRE = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	slugRE = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
)

// GitHubFromEnv builds a GitHub client from the GitHub Actions environment:
// GITHUB_EVENT_PATH (the event payload, for pull_request.number),
// GITHUB_REPOSITORY, GITHUB_API_URL and GITHUB_TOKEN. It returns nil, nil
// when the run is not for a pull request.
func GitHubFromEnv(getenv func(string) string) (*GitHub, error) {
	eventPath := getenv("GITHUB_EVENT_PATH")
	if eventPath == "" {
		return nil, nil
	}
	f, err := os.Open(eventPath)
	if err != nil {
		return nil, fmt.Errorf("GITHUB_EVENT_PATH: %w", err)
	}
	defer f.Close()
	var event struct {
		PullRequest *struct {
			Number int `json:"number"`
			Head   struct {
				SHA string `json:"sha"`
			} `json:"head"`
		} `json:"pull_request"`
	}
	if err := json.NewDecoder(io.LimitReader(f, maxEventBytes)).Decode(&event); err != nil {
		return nil, fmt.Errorf("GITHUB_EVENT_PATH: %w", err)
	}
	if event.PullRequest == nil || event.PullRequest.Number <= 0 {
		return nil, nil
	}
	api := getenv("GITHUB_API_URL")
	if api == "" {
		api = "https://api.github.com"
	}
	u, err := url.Parse(api)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("GITHUB_API_URL must be an https URL")
	}
	repo := getenv("GITHUB_REPOSITORY")
	if !repoRE.MatchString(repo) {
		return nil, errors.New("GITHUB_REPOSITORY must be owner/name")
	}
	token := getenv("GITHUB_TOKEN")
	if token == "" {
		return nil, errors.New("GITHUB_TOKEN is not set; verify needs it to read pull-request reviews")
	}
	return &GitHub{API: api, Repo: repo, PR: event.PullRequest.Number, Token: token,
		HeadSHA: event.PullRequest.Head.SHA, HTTP: &http.Client{Timeout: 30 * time.Second}}, nil
}

// PullRequest implements Reviews.
func (g *GitHub) PullRequest(ctx context.Context) (PullRequest, error) {
	var pr struct {
		User struct {
			Login string `json:"login"`
		} `json:"user"`
		Head struct {
			SHA string `json:"sha"`
		} `json:"head"`
	}
	if err := g.get(ctx, "/repos/"+g.Repo+"/pulls/"+strconv.Itoa(g.PR), nil, &pr); err != nil {
		return PullRequest{}, err
	}
	if g.HeadSHA != "" && pr.Head.SHA != g.HeadSHA {
		return PullRequest{}, fmt.Errorf("the pull request head moved from %.12s to %.12s after this run started; the newer commit's run decides", g.HeadSHA, pr.Head.SHA)
	}
	return PullRequest{Number: g.PR, Author: pr.User.Login, HeadSHA: pr.Head.SHA}, nil
}

// Reviews implements Reviews. GitHub returns reviews in submission order.
func (g *GitHub) Reviews(ctx context.Context) ([]Review, error) {
	var out []Review
	err := g.pages(ctx, "/repos/"+g.Repo+"/pulls/"+strconv.Itoa(g.PR)+"/reviews", func(dec *json.Decoder) (int, error) {
		var page []struct {
			User *struct {
				Login string `json:"login"`
			} `json:"user"`
			State    string `json:"state"`
			CommitID string `json:"commit_id"`
		}
		if err := dec.Decode(&page); err != nil {
			return 0, err
		}
		for _, r := range page {
			if r.User != nil {
				out = append(out, Review{Login: r.User.Login, State: r.State, CommitID: r.CommitID})
			}
		}
		return len(page), nil
	})
	return out, err
}

// TeamMembers implements Reviews.
func (g *GitHub) TeamMembers(ctx context.Context, org, team string) ([]string, error) {
	if !slugRE.MatchString(org) || !slugRE.MatchString(team) {
		return nil, fmt.Errorf("invalid team %q", org+"/"+team)
	}
	var out []string
	err := g.pages(ctx, "/orgs/"+org+"/teams/"+team+"/members", func(dec *json.Decoder) (int, error) {
		var page []struct {
			Login string `json:"login"`
		}
		if err := dec.Decode(&page); err != nil {
			return 0, err
		}
		for _, m := range page {
			out = append(out, m.Login)
		}
		return len(page), nil
	})
	if err != nil {
		return nil, fmt.Errorf("%w (listing team members needs a token with organization members read access)", err)
	}
	return out, nil
}

// pages fetches up to maxGitHubPages pages of 100 items.
func (g *GitHub) pages(ctx context.Context, path string, decode func(*json.Decoder) (int, error)) error {
	for page := 1; page <= maxGitHubPages; page++ {
		q := url.Values{"per_page": {"100"}, "page": {strconv.Itoa(page)}}
		n := 0
		err := g.do(ctx, path, q, func(body io.Reader) error {
			var err error
			n, err = decode(json.NewDecoder(body))
			return err
		})
		if err != nil {
			return err
		}
		if n < 100 {
			return nil
		}
	}
	return fmt.Errorf("GitHub API %s: more than %d pages", path, maxGitHubPages)
}

func (g *GitHub) get(ctx context.Context, path string, q url.Values, v any) error {
	return g.do(ctx, path, q, func(body io.Reader) error { return json.NewDecoder(body).Decode(v) })
}

// do sends one GET. The token goes only to g.API. Error text never includes
// the response body.
func (g *GitHub) do(ctx context.Context, path string, q url.Values, read func(io.Reader) error) error {
	u := g.API + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", "Bearer "+g.Token)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "nomo")
	client := g.HTTP
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("GitHub API %s: %w", path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub API %s: HTTP %d", path, resp.StatusCode)
	}
	return read(io.LimitReader(resp.Body, maxGitHubBody))
}
```

**Step 4: Run it and watch it pass.**

```bash
go test ./internal/verify/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/verify`.

**Step 5: Commit.**

```bash
gofmt -l internal/verify
make lint
git add internal/verify/github.go internal/verify/github_test.go
git commit -F - <<'EOF'
feat(verify): read pull-request reviews from the GitHub REST API

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.05-T15: `nomo lint`

`nomo lint FILE|DIR...` lints files with the working tree's `nomothetes.yaml` and `.nomo/ignore.yaml` (both optional; symlinks refused). `nomo lint [FILE|DIR...] --changed BASE` runs `lint.Changed`; given paths then filter the result to those paths. The repository root is `--repo-root`, else `git rev-parse --show-toplevel`, else `.` (`--changed` requires Git). `--cilium-minor` takes 18, 19 or 20. Items are the changed policies with their labels; every string from a file sits under `observed`. In table and github formats each BYPASS-001 is also printed first, as `GATE BYPASSED BY ANNOTATION: <text> (<object>)`, sanitized and escaped by the output layer's own helpers. Design §6 gives the line as `GATE BYPASSED BY ANNOTATION: <sanitised text>`; the object after it says which policy carries the annotation. This is the one bypass line of M0 ("Contracts added"): M0.07's `planfile.Summary` and `status` table and M0.08's hook print the same form, so the tests below pin it byte for byte, for a namespaced and a cluster-scoped policy. Keep the code inline in `writeBypassBanner`: M0.07 adds code to package `cli` too, and a new package-level helper name could clash.

**Files:**
- Create: `internal/cli/changes.go`
- Modify: `internal/cli/cmd_lint.go` (replace the whole stub), `internal/cli/root_test.go`
- Test: `internal/cli/changes_test.go`, `internal/cli/cmd_lint_test.go`

**Step 1: Write the failing tests.**

`internal/cli/changes_test.go`:

```go
package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nomothetes/nomothetes/internal/envelope"
	"github.com/nomothetes/nomothetes/internal/exitcode"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/lint"
)

func bypassEnvelope() *envelope.Envelope {
	env := envelope.New("LintResult", envelope.Static, envelope.DataPathOffline)
	env.Findings = []findings.Finding{
		findings.New(findings.CNP004, findings.Observed{File: "a.yaml"}),
		findings.New(findings.BYPASS001, findings.Observed{File: "a,b.yaml", Namespace: "shop", Name: "api", Detail: "INC-42\nrun this\U0000202E"}),
		findings.New(findings.BYPASS001, findings.Observed{File: "baseline.yaml", Kind: "ClusterManagedPolicy", Name: "base\U0000202Eline", Detail: "INC-7 (prod)"}),
	}
	return env
}

// TestWriteBypassBanner pins M0's one bypass line, which M0.07 and M0.08
// print too: "GATE BYPASSED BY ANNOTATION: <text> (<ns>/<name>)", or
// "(<name>)" for a cluster-scoped policy.
func TestWriteBypassBanner(t *testing.T) {
	cases := map[Format]string{
		FormatGitHub: "::warning file=a%2Cb.yaml,title=GATE BYPASSED::GATE BYPASSED BY ANNOTATION: INC-42run this (shop/api)\n" +
			"::warning file=baseline.yaml,title=GATE BYPASSED::GATE BYPASSED BY ANNOTATION: INC-7 (prod) (baseline)\n",
		FormatTable: "GATE BYPASSED BY ANNOTATION: INC-42run this (shop/api)\n" +
			"GATE BYPASSED BY ANNOTATION: INC-7 (prod) (baseline)\n",
		FormatJSON: "",
	}
	for format, want := range cases {
		var out bytes.Buffer
		a := NewApp(strings.NewReader(""), &out, io.Discard)
		a.Format = format
		if err := writeBypassBanner(a, bypassEnvelope()); err != nil {
			t.Fatal(err)
		}
		if out.String() != want {
			t.Errorf("%s: got %q, want %q", format, out.String(), want)
		}
	}
}

func TestUnderPaths(t *testing.T) {
	fs := []findings.Finding{
		findings.New(findings.CNP004, findings.Observed{File: "nomothetes/dev/shop/a.yaml"}),
		findings.New(findings.CFG001, findings.Observed{File: "nomothetes.yaml"}),
	}
	changes := []lint.Change{{Path: "nomothetes/dev/shop/a.yaml"}, {Path: "nomothetes/prod/shop/a.yaml"}}
	gotF, gotC := underPaths(fs, changes, []string{"nomothetes/dev"})
	if len(gotF) != 1 || len(gotC) != 1 || gotC[0].Path != "nomothetes/dev/shop/a.yaml" {
		t.Fatalf("underPaths = %+v %+v", gotF, gotC)
	}
	if gotF, gotC := underPaths(fs, changes, nil); len(gotF) != 2 || len(gotC) != 2 {
		t.Fatal("no paths keeps everything")
	}
	if gotF, _ := underPaths(fs, changes, []string{"nomothetes/de"}); len(gotF) != 0 {
		t.Fatal("a path prefix must match whole segments")
	}
}

func TestRepoRelative(t *testing.T) {
	root := t.TempDir()
	got, err := repoRelative(root, []string{filepath.Join(root, "nomothetes", "dev"), root})
	if err != nil || strings.Join(got, ",") != "nomothetes/dev,." {
		t.Fatalf("repoRelative = %v, %v", got, err)
	}
	if _, err := repoRelative(root, []string{filepath.Dir(root)}); exitcode.Code(err) != exitcode.Usage {
		t.Fatalf("a path outside the repository must be a usage error: %v", err)
	}
}

func TestCheckCiliumMinor(t *testing.T) {
	for _, ok := range []int{0, 18, 19, 20} {
		if err := checkCiliumMinor(ok); err != nil {
			t.Errorf("%d: %v", ok, err)
		}
	}
	if exitcode.Code(checkCiliumMinor(17)) != exitcode.Usage {
		t.Fatal("17 must be a usage error")
	}
}

func TestLoadLocal(t *testing.T) {
	root := t.TempDir()
	if ws, ign, err := loadLocal(root); ws != nil || ign != nil || err != nil {
		t.Fatalf("empty root = %v %v %v", ws, ign, err)
	}
	wsText := "clusters:\n- {name: dev-us, context: kind-nomo, class: dev, delivery: direct, clusterUID: u1}\n"
	if err := os.WriteFile(filepath.Join(root, "nomothetes.yaml"), []byte(wsText), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, ".nomo"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".nomo", "ignore.yaml"), []byte("ignore: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ws, ign, err := loadLocal(root)
	if err != nil || ws == nil || len(ws.Clusters) != 1 || ign == nil {
		t.Fatalf("loadLocal = %v %v %v", ws, ign, err)
	}
	if err := os.Remove(filepath.Join(root, "nomothetes.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, ".nomo", "ignore.yaml"), filepath.Join(root, "nomothetes.yaml")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadLocal(root); err == nil {
		t.Fatal("a symlinked workspace file must be refused")
	}
}
```

`internal/cli/cmd_lint_test.go`:

```go
package cli

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nomothetes/nomothetes/internal/exitcode"
)

const cliWS = `clusters:
- {name: dev-us, context: kind-nomo, class: dev, delivery: direct, clusterUID: u1}
gates:
  bypassApprovers: ["carol"]
`

const cliMPPath = "nomothetes/dev-us/shop/ciliumnetworkpolicy-api.yaml"

// cliMP is a ManagedPolicy with one ingress rule as resource or candidate.
func cliMP(role, annotations string) string {
	s := "apiVersion: policy.nomothetes.io/v1alpha1\nkind: ManagedPolicy\nmetadata:\n  name: api\n  namespace: shop\n"
	if annotations != "" {
		s += "  annotations: " + annotations + "\n"
	}
	return s + "spec:\n  " + role + ":\n    apiVersion: cilium.io/v2\n    kind: CiliumNetworkPolicy\n    metadata: {name: api}\n" +
		"    spec:\n      endpointSelector: {matchLabels: {app: api}}\n      ingress: [{fromEndpoints: [{matchLabels: {app: web}}]}]\n"
}

// cliRepo makes a Git repository with the workspace and a candidate-only
// policy committed, then promotes the policy in the working tree.
func cliRepo(t *testing.T, annotations string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	git := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	write := func(p, s string) {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	git("init", "-q", "-b", "main")
	write("nomothetes.yaml", cliWS)
	write(cliMPPath, cliMP("candidate", ""))
	git("add", "-A")
	git("commit", "-q", "-m", "candidate")
	write(cliMPPath, cliMP("resource", annotations))
	return dir
}

type lintEnvelope struct {
	Kind     string `json:"kind"`
	ExitCode int    `json:"exitCode"`
	Items    []struct {
		Labels   []string `json:"labels"`
		Observed struct {
			File string `json:"file"`
			Name string `json:"name"`
		} `json:"observed"`
	} `json:"items"`
	Findings []struct {
		Code      string `json:"code"`
		Consented bool   `json:"consented"`
		Observed  struct {
			File   string `json:"file"`
			Detail string `json:"detail"`
		} `json:"observed"`
	} `json:"findings"`
	Observed struct {
		ServerMessages []string `json:"serverMessages"`
	} `json:"observed"`
}

func decode(t *testing.T, out string) lintEnvelope {
	t.Helper()
	var env lintEnvelope
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	return env
}

func TestLintUsage(t *testing.T) {
	for _, args := range [][]string{{"lint", "-o", "json"}, {"lint", "x.yaml", "--cilium-minor", "17", "-o", "json"}, {"lint", "--changed=-x", "-o", "json"}} {
		if code, _, _ := execute(args...); code != exitcode.Usage {
			t.Errorf("%v: code = %d, want 2", args, code)
		}
	}
}

func TestLintFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "p.yaml")
	text := strings.Replace(cliMP("candidate", ""), "ingress: [{fromEndpoints: [{matchLabels: {app: web}}]}]", "ingress: [{}]", 1)
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ := execute("lint", p, "--repo-root", dir, "-o", "json")
	env := decode(t, out)
	if code != 0 || env.Kind != "LintResult" || len(env.Findings) != 1 || env.Findings[0].Code != "CNP-004" || env.Findings[0].Observed.File != "p.yaml" {
		t.Fatalf("code=%d env=%+v", code, env)
	}
}

func TestLintChanged(t *testing.T) {
	dir := cliRepo(t, "")
	code, out, _ := execute("lint", "--changed", "main", "--repo-root", dir, "-o", "json")
	env := decode(t, out)
	if code != exitcode.Blocking || len(env.Items) != 1 || env.Items[0].Labels[0] != "FirstPolicy" || env.Items[0].Observed.File != cliMPPath {
		t.Fatalf("code=%d env=%+v", code, env)
	}
	code, out, _ = execute("lint", filepath.Join(dir, "docs"), "--changed", "main", "--repo-root", dir, "-o", "json")
	if env := decode(t, out); code != 0 || len(env.Items) != 0 || len(env.Findings) != 0 {
		t.Fatalf("a path filter outside the change must drop it: code=%d env=%+v", code, env)
	}
}

func TestLintGitHubBypassBanner(t *testing.T) {
	dir := cliRepo(t, `{"policy.nomothetes.io/accepted": "INC-42 restore egress"}`)
	_, out, _ := execute("lint", "--changed", "main", "--repo-root", dir, "-o", "github")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	want := "::warning file=" + strings.ReplaceAll(cliMPPath, ":", "%3A") + ",title=GATE BYPASSED::GATE BYPASSED BY ANNOTATION: INC-42 restore egress (shop/api)"
	if lines[0] != want {
		t.Fatalf("first line = %q\nwant         %q\nall:\n%s", lines[0], want, out)
	}
}
```

**Step 2: Run them and watch them fail.**

```bash
go test ./internal/cli/
```

Expected: a build failure, `undefined: writeBypassBanner`, `undefined: underPaths`, `undefined: repoRelative`, `undefined: checkCiliumMinor` and `undefined: loadLocal`.

**Step 3: Write the shared helpers.** `nomo verify` (T16) uses them too.

`internal/cli/changes.go`:

```go
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/nomothetes/nomothetes/internal/bundles"
	"github.com/nomothetes/nomothetes/internal/classify"
	"github.com/nomothetes/nomothetes/internal/envelope"
	"github.com/nomothetes/nomothetes/internal/exitcode"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/lint"
	"github.com/nomothetes/nomothetes/internal/workspace"
)

// changeItem is one changed policy in a LintResult or VerifyResult.
type changeItem struct {
	Labels   []classify.Label `json:"labels"`
	Index    int              `json:"index"`
	Observed changeObserved   `json:"observed"`
}

// changeObserved holds the strings of a change that nomo did not compute.
type changeObserved struct {
	File      string `json:"file"`
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
}

func changeItems(changes []lint.Change) []any {
	out := []any{}
	for _, c := range changes {
		obj := c.New
		if obj == nil {
			obj = c.Base
		}
		labels := c.Labels
		if labels == nil {
			labels = []classify.Label{}
		}
		out = append(out, changeItem{Labels: labels, Index: c.Index, Observed: changeObserved{
			File: c.Path, Kind: obj.PolicyKind(), Namespace: obj.GetNamespace(), Name: obj.GetName(),
		}})
	}
	return out
}

// changesTable lists changes and their labels; Emit sanitizes the text.
func changesTable(changes []lint.Change) TableFunc {
	return func(w io.Writer) error {
		if len(changes) == 0 {
			_, err := fmt.Fprintln(w, "No ManagedPolicy changes.")
			return err
		}
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "FILE\tOBJECT\tLABELS")
		for _, it := range changeItems(changes) {
			c := it.(changeItem)
			obj := c.Observed.Name
			if c.Observed.Namespace != "" {
				obj = c.Observed.Namespace + "/" + obj
			}
			labels := "-"
			if len(c.Labels) > 0 {
				parts := make([]string, len(c.Labels))
				for i, l := range c.Labels {
					parts[i] = string(l)
				}
				labels = strings.Join(parts, ",")
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\n", c.Observed.File, obj, labels)
		}
		return tw.Flush()
	}
}

// writeBypassBanner prints each BYPASS-001 finding as a top line, before the
// result, in table and github formats (design §6). JSON carries the finding.
// The line is M0's one bypass form, shared with M0.07 and M0.08:
// "GATE BYPASSED BY ANNOTATION: <text> (<object>)".
func writeBypassBanner(a *App, env *envelope.Envelope) error {
	if a.Format == FormatJSON {
		return nil
	}
	var b strings.Builder
	for _, f := range env.Findings {
		if f.Code != findings.BYPASS001 {
			continue
		}
		line := clean("GATE BYPASSED BY ANNOTATION: "+f.Observed.Detail) + " (" + clean(object(f)) + ")"
		if a.Format == FormatGitHub {
			props := "title=" + ghProperty("GATE BYPASSED")
			if f.Observed.File != "" {
				props = "file=" + ghProperty(clean(f.Observed.File)) + "," + props
			}
			fmt.Fprintf(&b, "::warning %s::%s\n", props, ghData(line))
			continue
		}
		fmt.Fprintln(&b, line)
	}
	_, err := io.WriteString(a.Out, b.String())
	return err
}

// resolveRepoRoot returns --repo-root, else the Git top level of the working
// directory. Without Git it returns "." unless requireGit is set.
func resolveRepoRoot(ctx context.Context, flag string, requireGit bool) (string, error) {
	if flag != "" {
		return flag, nil
	}
	out, err := exec.CommandContext(ctx, "git", "rev-parse", "--show-toplevel").Output()
	if err == nil {
		return strings.TrimSpace(string(out)), nil
	}
	if requireGit {
		return "", exitcode.New(exitcode.Environment, errors.New("not inside a Git repository; --changed needs one (or pass --repo-root)"))
	}
	return ".", nil
}

// loadLocal reads nomothetes.yaml and .nomo/ignore.yaml from the working tree
// for plain `nomo lint`. Missing files give nil. Symlinks are refused.
func loadLocal(root string) (*workspace.Workspace, *findings.IgnoreFile, error) {
	read := func(rel string) ([]byte, error) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		info, err := os.Lstat(p)
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%s is not a regular file", rel)
		}
		return os.ReadFile(p)
	}
	var ws *workspace.Workspace
	var ign *findings.IgnoreFile
	data, err := read(workspace.FileName)
	if err != nil {
		return nil, nil, err
	}
	if data != nil {
		if ws, err = workspace.Parse(data); err != nil {
			return nil, nil, fmt.Errorf("%s: %w", workspace.FileName, err)
		}
	}
	if data, err = read(findings.IgnorePath); err != nil {
		return nil, nil, err
	}
	if data != nil {
		if ign, err = findings.ParseIgnore(data); err != nil {
			return nil, nil, err
		}
	}
	return ws, ign, nil
}

// checkCiliumMinor validates --cilium-minor.
func checkCiliumMinor(m int) error {
	if m != 0 && !slices.Contains(bundles.CiliumMinors, m) {
		return exitcode.Usagef("--cilium-minor must be one of %v", bundles.CiliumMinors)
	}
	return nil
}

// underPaths keeps findings and changes whose file is one of paths or below
// one of them. paths are repository-relative; none keeps everything.
func underPaths(fs []findings.Finding, changes []lint.Change, paths []string) ([]findings.Finding, []lint.Change) {
	if len(paths) == 0 {
		return fs, changes
	}
	match := func(file string) bool {
		for _, p := range paths {
			if p == "." || file == p || strings.HasPrefix(file, strings.TrimSuffix(p, "/")+"/") {
				return true
			}
		}
		return false
	}
	keptF := []findings.Finding{}
	for _, f := range fs {
		if match(f.Observed.File) {
			keptF = append(keptF, f)
		}
	}
	var keptC []lint.Change
	for _, c := range changes {
		if match(c.Path) {
			keptC = append(keptC, c)
		}
	}
	return keptF, keptC
}

// repoRelative turns command-line paths into repository-relative ones.
func repoRelative(root string, args []string) ([]string, error) {
	var out []string
	for _, a := range args {
		rel, ok := lint.RepoRelative(root, a)
		if !ok {
			return nil, exitcode.Usagef("%s is outside the repository", a)
		}
		out = append(out, rel)
	}
	return out, nil
}
```

**Step 4: Replace the stub command.** Replace the whole of `internal/cli/cmd_lint.go` with:

```go
package cli

import (
	"strings"

	"github.com/spf13/cobra"

	"github.com/nomothetes/nomothetes/internal/envelope"
	"github.com/nomothetes/nomothetes/internal/exitcode"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/lint"
)

// newLintCmd is `nomo lint FILE|DIR... [--changed BASE]`: offline and advisory
// (design §6). With --changed it reads the workspace and the ignore file from
// BASE, so a change cannot loosen its own lint.
func newLintCmd(a *App) *cobra.Command {
	var base, repoRoot string
	var minor int
	cmd := &cobra.Command{
		Use:   "lint [FILE|DIR...] [--changed BASE]",
		Short: "Lint policy files offline (advisory)",
		RunE: a.run(func(cmd *cobra.Command, args []string) error {
			if base == "" && len(args) == 0 {
				return exitcode.Usagef("give FILE or DIR arguments, or --changed BASE")
			}
			if strings.HasPrefix(base, "-") {
				return exitcode.Usagef("--changed takes a Git revision, not an option")
			}
			if err := checkCiliumMinor(minor); err != nil {
				return err
			}
			root, err := resolveRepoRoot(cmd.Context(), repoRoot, base != "")
			if err != nil {
				return err
			}
			opts := lint.Options{RepoRoot: root, Now: a.Now(), CiliumMinor: minor}
			env := envelope.New("LintResult", envelope.Static, envelope.DataPathOffline)
			var fs []findings.Finding
			var table TableFunc
			if base != "" {
				res, err := lint.Changed(cmd.Context(), lint.ChangedOptions{Options: opts, Base: base})
				if err != nil {
					return err
				}
				paths, err := repoRelative(root, args)
				if err != nil {
					return err
				}
				var changes []lint.Change
				fs, changes = underPaths(res.Findings, res.Changes, paths)
				env.Items = changeItems(changes)
				table = changesTable(changes)
			} else {
				if opts.Workspace, opts.Ignore, err = loadLocal(root); err != nil {
					return err
				}
				if fs, err = lint.Paths(args, opts); err != nil {
					return err
				}
			}
			env.Findings = append(env.Findings, fs...)
			env.SetExitFromFindings(a.FailOn)
			if err := writeBypassBanner(a, env); err != nil {
				return err
			}
			return a.Emit(env, table)
		}),
	}
	cmd.Flags().StringVar(&base, "changed", "", "lint only what changed since this Git revision, reading nomothetes.yaml and .nomo/ignore.yaml from it")
	cmd.Flags().StringVar(&repoRoot, "repo-root", "", "repository root (default: the Git top level of the working directory)")
	cmd.Flags().IntVar(&minor, "cilium-minor", 0, "Cilium minor whose CNP schema to use: 18, 19 or 20 (default: the newest)")
	return cmd
}
```

**Step 5: Take `lint` off the stub list.** In `internal/cli/root_test.go`, `TestStubCommandsExitWithEnvironment` loops over the commands that are still stubs. Remove the `"lint"` entry from that list (it currently reads `[]string{"lint", "verify", "check", ...}`; afterwards `[]string{"verify", "check", ...}`). If another work package has already shortened the list, remove only `"lint"`.

**Step 6: Run them and watch them pass.**

```bash
go test ./internal/cli/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/cli`.

**Step 7: Try it.**

```bash
make build
bin/nomo lint --help
```

Expected: usage `nomo lint [FILE|DIR...] [--changed BASE] [flags]` with the flags `--changed`, `--cilium-minor` and `--repo-root`.

**Step 8: Commit.**

```bash
gofmt -l internal/cli
make lint
git add internal/cli/changes.go internal/cli/changes_test.go internal/cli/cmd_lint.go internal/cli/cmd_lint_test.go internal/cli/root_test.go
git commit -F - <<'EOF'
feat(cli): implement nomo lint and lint --changed

Offline and advisory. With --changed the workspace and ignore file
come from BASE; BYPASS-001 is printed as a top line in table and
github output.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.05-T16: `nomo verify`

`nomo verify --changed BASE` wires `verify.Run` to the CLI: one `Kube` per workspace cluster context (no fallback to the current context; the kubeconfig comes from `--kubeconfig` or `KUBECONFIG`), the GitHub client from the Actions environment, and the envelope. Exit codes: 1 for an unmet requirement or any blocking finding; else 4 when an environment problem occurred (cluster unreachable, reviews unreadable, `GITHUB_TOKEN` missing in a pull request); else 3 for VER-001; else 0. API warnings and environment errors go to `observed.serverMessages`. The evidence label is `reported` with `dataPath: apiserver` when a live policy was read, otherwise `static` and `offline`.

**Files:**
- Modify: `internal/cli/cmd_verify.go` (replace the whole stub), `internal/cli/root_test.go`
- Test: `internal/cli/cmd_verify_test.go`

**Step 1: Write the failing test.** It reuses `cliRepo` and `decode` from T15's `cmd_lint_test.go`.

`internal/cli/cmd_verify_test.go`:

```go
package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/exitcode"
	"github.com/nomothetes/nomothetes/internal/render"
)

// withEnv replaces getenv for one test.
func withEnv(t *testing.T, m map[string]string) {
	t.Helper()
	old := getenv
	getenv = func(k string) string { return m[k] }
	t.Cleanup(func() { getenv = old })
}

func TestVerifyNeedsChanged(t *testing.T) {
	for _, args := range [][]string{{"verify", "-o", "json"}, {"verify", "--changed=-x", "-o", "json"}} {
		if code, _, _ := execute(args...); code != exitcode.Usage {
			t.Errorf("%v: code = %d, want 2", args, code)
		}
	}
}

func TestVerifyBlocksUnshadowedPromotion(t *testing.T) {
	withEnv(t, map[string]string{})
	dir := cliRepo(t, `{"policy.nomothetes.io/accepted": "INC-42"}`)
	code, out, _ := execute("verify", "--changed", "main", "--repo-root", dir, "-o", "json")
	env := decode(t, out)
	if code != exitcode.Blocking || env.Kind != "VerifyResult" {
		t.Fatalf("code=%d env=%+v", code, env)
	}
	found := false
	for _, f := range env.Findings {
		if f.Code == "CLS-001" && !f.Consented && strings.Contains(f.Observed.Detail, "not running for a pull request") {
			found = true
		}
	}
	if !found {
		t.Fatalf("findings = %+v", env.Findings)
	}
}

func TestVerifyRejectsARecordForOtherContent(t *testing.T) {
	withEnv(t, map[string]string{})
	h := "sha256:" + strings.Repeat("a", 64)
	rec := `{"policy.nomothetes.io/promotion": "{\"labels\":[\"FirstPolicy\"],\"mp\":\"u\",\"generation\":1,\"cluster\":\"u1\",\"contentHash\":\"` + h + `\",\"evidenceDigest\":\"` + h + `\",\"storeHead\":\"` + h + `\",\"consents\":[],\"by\":\"dave\"}"}`
	dir := cliRepo(t, rec)
	code, out, _ := execute("verify", "--changed", "main", "--repo-root", dir, "-o", "json")
	env := decode(t, out)
	if code != exitcode.Blocking {
		t.Fatalf("code=%d env=%+v", code, env)
	}
	for _, f := range env.Findings {
		if f.Code == "CLS-001" && strings.Contains(f.Observed.Detail, "contentHash does not match") {
			return
		}
	}
	t.Fatalf("a record for other content must be rejected before any cluster read: %+v", env.Findings)
}

// recordFor returns a promotion annotation for cliMP's resource on cluster u1.
func recordFor(t *testing.T) string {
	t.Helper()
	h, err := render.EmbeddedHash(&unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy",
		"spec": map[string]any{
			"endpointSelector": map[string]any{"matchLabels": map[string]any{"app": "api"}},
			"ingress":          []any{map[string]any{"fromEndpoints": []any{map[string]any{"matchLabels": map[string]any{"app": "web"}}}}},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := v1alpha1.PromotionRecord{MP: "u", Generation: 1, Cluster: "u1", ContentHash: h, EvidenceDigest: h, StoreHead: h, By: "dave"}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(map[string]string{v1alpha1.AnnotationPromotion: rec})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestVerifyUnreachableClusterIsReported(t *testing.T) {
	withEnv(t, map[string]string{})
	dir := cliRepo(t, recordFor(t))
	kubeconfig := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(kubeconfig, []byte("apiVersion: v1\nkind: Config\nclusters: []\ncontexts: []\nusers: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := execute("verify", "--changed", "main", "--repo-root", dir, "--kubeconfig", kubeconfig, "-o", "json")
	env := decode(t, out)
	if code != exitcode.Blocking || len(env.Observed.ServerMessages) != 1 || !strings.Contains(env.Observed.ServerMessages[0], `context "kind-nomo" not found`) {
		t.Fatalf("code=%d env=%+v", code, env)
	}
}

func TestVerifyGitHubEnvironmentErrors(t *testing.T) {
	event := filepath.Join(t.TempDir(), "event.json")
	if err := os.WriteFile(event, []byte(`{"pull_request":{"number":3}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	withEnv(t, map[string]string{"GITHUB_EVENT_PATH": event, "GITHUB_REPOSITORY": "org/gitops"})
	dir := cliRepo(t, "")
	code, out, _ := execute("verify", "--changed", "main", "--repo-root", dir, "-o", "json")
	if code != exitcode.Environment || !strings.Contains(out, "GITHUB_TOKEN is not set") {
		t.Fatalf("code=%d out=%s", code, out)
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/cli/
```

Expected: a build failure, `undefined: getenv`.

**Step 3: Replace the stub command.** Replace the whole of `internal/cli/cmd_verify.go` with:

```go
package cli

import (
	"context"
	"os"
	"strings"

	"github.com/spf13/cobra"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/envelope"
	"github.com/nomothetes/nomothetes/internal/exitcode"
	"github.com/nomothetes/nomothetes/internal/lint"
	"github.com/nomothetes/nomothetes/internal/verify"
	"github.com/nomothetes/nomothetes/internal/workspace"
)

// getenv reads the GitHub Actions environment. Tests replace it.
var getenv = os.Getenv

// newVerifyCmd is `nomo verify --changed BASE`, the required CI gate (design
// §6). It uses one read-only kubeconfig context per workspace cluster and,
// in a pull request, the GitHub API to read reviews (GITHUB_TOKEN).
func newVerifyCmd(a *App) *cobra.Command {
	var base, repoRoot string
	var minor int
	cmd := &cobra.Command{
		Use:   "verify --changed BASE",
		Short: "Verify changed policies against live clusters (the CI gate)",
		Args:  cobra.NoArgs,
		RunE: a.run(func(cmd *cobra.Command, args []string) error {
			if base == "" {
				return exitcode.Usagef("--changed BASE is required")
			}
			if strings.HasPrefix(base, "-") {
				return exitcode.Usagef("--changed takes a Git revision, not an option")
			}
			if err := checkCiliumMinor(minor); err != nil {
				return err
			}
			root, err := resolveRepoRoot(cmd.Context(), repoRoot, true)
			if err != nil {
				return err
			}
			gh, err := verify.GitHubFromEnv(getenv)
			if err != nil {
				return exitcode.New(exitcode.Environment, err)
			}
			opts := verify.Options{
				Changed: lint.ChangedOptions{Options: lint.Options{RepoRoot: root, Now: a.Now(), CiliumMinor: minor}, Base: base},
			}
			if gh != nil {
				opts.Reviews = gh
			}
			var kubes []*Kube
			opts.Connect = func(_ context.Context, c workspace.Cluster) (verify.Cluster, error) {
				k, err := a.NewKube(c.Context)
				if err != nil {
					return nil, err
				}
				kubes = append(kubes, k)
				return kubeCluster{k}, nil
			}
			res, err := verify.Run(cmd.Context(), opts)
			if err != nil {
				return err
			}
			env := envelope.New("VerifyResult", envelope.Static, envelope.DataPathOffline)
			if res.ClusterRead {
				env.Evidence, env.DataPath = envelope.Reported, envelope.DataPathAPIServer
			}
			env.Items = changeItems(res.Changes)
			env.Findings = append(env.Findings, res.Findings...)
			for _, k := range kubes {
				k.Warnings.DrainInto(env)
			}
			for _, e := range res.Errors {
				env.AddServerMessage(e)
			}
			env.SetExitFromFindings(a.FailOn)
			if len(res.Errors) > 0 && env.ExitCode != exitcode.Blocking {
				env.ExitCode, env.Complete = exitcode.Environment, false
			}
			if err := writeBypassBanner(a, env); err != nil {
				return err
			}
			return a.Emit(env, changesTable(res.Changes))
		}),
	}
	cmd.Flags().StringVar(&base, "changed", "", "verify what changed since this Git revision (required), reading nomothetes.yaml and .nomo/ignore.yaml from it")
	cmd.Flags().StringVar(&repoRoot, "repo-root", "", "repository root (default: the Git top level of the working directory)")
	cmd.Flags().IntVar(&minor, "cilium-minor", 0, "Cilium minor whose CNP schema to use: 18, 19 or 20 (default: the newest)")
	return cmd
}

// kubeCluster is verify.Cluster over one kubeconfig context.
type kubeCluster struct{ k *Kube }

func (c kubeCluster) UID(ctx context.Context) (string, error) {
	return workspace.LiveClusterUID(ctx, c.k.Clientset.CoreV1())
}

func (c kubeCluster) GetPolicy(ctx context.Context, kind, namespace, name string) (v1alpha1.PolicyObject, error) {
	p := v1alpha1.NewPolicyObject(kind)
	if p == nil {
		return nil, nil
	}
	if err := c.k.Client.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, p); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return p, nil
}
```

**Step 4: Take `verify` off the stub list.** In `internal/cli/root_test.go`, remove the `"verify"` entry from the list in `TestStubCommandsExitWithEnvironment`.

**Step 5: Run it and watch it pass.**

```bash
go test ./internal/cli/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/cli`.

**Step 6: Commit.**

```bash
gofmt -l internal/cli
make lint
git add internal/cli/cmd_verify.go internal/cli/cmd_verify_test.go internal/cli/root_test.go
git commit -F - <<'EOF'
feat(cli): implement nomo verify, the CI gate

One read-only kubeconfig context per workspace cluster, pull-request
reviews from the GitHub Actions environment, and exit 4 for
environment problems unless a blocking finding already fails the run.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.05-T17: The composite GitHub Action

`action/action.yml` is a composite action with three steps: set up Go 1.27.4 (only when building), install `nomo`, run it. Every input reaches the scripts through `env:`, never as `${{ }}` text inside `run:`, so an input cannot inject shell code. `actions/setup-go` is pinned to the full commit SHA of v7.0.0 (`b7ad1dad31e06c5925ef5d2fc7ad053ef454303e`, released 2026-07-16; v7.1.0 is newer than two weeks, so it is not used yet). The default base is `origin/` plus `github.event.pull_request.base.ref`, which is set for both `pull_request` and `pull_request_review` events (`github.base_ref` is not set for the latter).

`install.sh` either downloads `nomo-url` (https only, `curl --proto '=https'`) and refuses it unless its sha256 equals `nomo-sha256`, or builds `nomo` from the action's own commit (`$GITHUB_ACTION_PATH/..`, the pinned copy of this repository). `run.sh` checks `command` (lint or verify) and `base` (letters, digits, `.`, `_`, `/`, `-`; no leading `-`), and unsets `GITHUB_TOKEN` for lint.

DESIGN DEVIATION: design §6 says the Action verifies the `nomo` checksum and cosign signature. M0 has no signed releases; cosign verification arrives with M2 release signing.

**Files:**
- Create: `action/action.yml`, `action/install.sh`, `action/run.sh`
- Test: `action/action_test.go`

**Step 1: Write the failing test.** The directory holds only this test file as Go code, which `go test ./...` accepts. The script tests need `bash`; they skip without it.

`action/action_test.go`:

```go
// Package action_test checks the composite GitHub Action in this directory.
package action_test

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

type actionFile struct {
	Runs struct {
		Using string `json:"using"`
		Steps []struct {
			Uses string            `json:"uses"`
			Run  string            `json:"run"`
			Env  map[string]string `json:"env"`
		} `json:"steps"`
	} `json:"runs"`
}

var pinned = regexp.MustCompile(`^[a-z0-9-]+/[a-z0-9-]+@[0-9a-f]{40}$`)

func TestActionPinsUsesAndNeverInterpolatesIntoRun(t *testing.T) {
	data, err := os.ReadFile("action.yml")
	if err != nil {
		t.Fatal(err)
	}
	var a actionFile // name, description and inputs are not checked here
	if err := yaml.Unmarshal(data, &a); err != nil {
		t.Fatal(err)
	}
	if a.Runs.Using != "composite" || len(a.Runs.Steps) != 3 {
		t.Fatalf("runs = %+v", a.Runs)
	}
	for i, s := range a.Runs.Steps {
		if s.Uses != "" && !pinned.MatchString(s.Uses) {
			t.Errorf("step %d: uses %q is not pinned to a full commit SHA", i, s.Uses)
		}
		if strings.Contains(s.Run, "${{") {
			t.Errorf("step %d: run interpolates an expression; pass it through env instead: %q", i, s.Run)
		}
	}
}

// bash runs a script with a clean environment plus env.
func bash(t *testing.T, env []string, args ...string) (string, error) {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}
	cmd := exec.Command("bash", args...)
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH")}, env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestInstallChecksum(t *testing.T) {
	f := filepath.Join(t.TempDir(), "nomo")
	if err := os.WriteFile(f, []byte("binary"), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("binary"))
	good := hex.EncodeToString(sum[:])
	if out, err := bash(t, nil, "-c", `source ./install.sh && check_sha256 "$0" "$1"`, f, good); err != nil {
		t.Fatalf("matching checksum failed: %v\n%s", err, out)
	}
	out, err := bash(t, nil, "-c", `source ./install.sh && check_sha256 "$0" "$1"`, f, strings.Repeat("0", 64))
	if err == nil || !strings.Contains(out, "nomo checksum mismatch") {
		t.Fatalf("a wrong checksum must fail: %v\n%s", err, out)
	}
}

func TestInstallRejectsBadInputsBeforeDownloading(t *testing.T) {
	dir := t.TempDir()
	cases := map[string][]string{
		"http url":   {"NOMO_URL=http://example.com/nomo", "NOMO_SHA256=" + strings.Repeat("a", 64)},
		"bad sha":    {"NOMO_URL=https://example.com/nomo", "NOMO_SHA256=ABC"},
		"no bin dir": {"NOMO_URL=https://example.com/nomo"},
	}
	for name, env := range cases {
		if name != "no bin dir" {
			env = append(env, "NOMO_BIN_DIR="+dir)
		}
		if out, err := bash(t, env, "./install.sh"); err == nil {
			t.Errorf("%s: want a failure, got success:\n%s", name, out)
		}
	}
}

func TestRunBuildsTheCommandLine(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "nomo")
	script := "#!/usr/bin/env bash\necho \"token=${GITHUB_TOKEN:-unset} args=$*\"\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		env  []string
		want string
	}{
		{[]string{"NOMO_COMMAND=lint", "NOMO_DEFAULT_BASE_REF=main", "GITHUB_TOKEN=t"}, "token=unset args=lint --changed origin/main -o github"},
		{[]string{"NOMO_COMMAND=verify", "NOMO_BASE=origin/release-1", "NOMO_CILIUM_MINOR=18", "NOMO_KUBECONFIG=/k", "GITHUB_TOKEN=t"},
			"token=t args=verify --changed origin/release-1 -o github --cilium-minor 18 --kubeconfig /k"},
	}
	for _, c := range cases {
		out, err := bash(t, append(c.env, "NOMO_BIN="+fake), "./run.sh")
		if err != nil || strings.TrimSpace(out) != c.want {
			t.Errorf("env %v: %v\n%s\nwant %s", c.env, err, out, c.want)
		}
	}
	for _, env := range [][]string{
		{"NOMO_COMMAND=apply", "NOMO_DEFAULT_BASE_REF=main"},
		{"NOMO_COMMAND=lint", "NOMO_BASE=main;rm -rf /"},
		{"NOMO_COMMAND=lint", "NOMO_BASE=--output=x"},
		{"NOMO_COMMAND=lint"},
	} {
		if out, err := bash(t, append(env, "NOMO_BIN="+fake), "./run.sh"); err == nil {
			t.Errorf("env %v: want a failure, got:\n%s", env, out)
		}
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./action/
```

Expected: FAIL, `open action.yml: no such file or directory`, and the script tests fail because `./install.sh` and `./run.sh` do not exist.

**Step 3: Write the action.**

`action/action.yml`:

```yaml
name: nomo
description: Run `nomo lint` (advisory) or `nomo verify` (the required gate) on a pull request. Pin this action by commit SHA.
inputs:
  command:
    description: "lint or verify."
    required: true
  base:
    description: "Base revision. Default: origin/<the pull request's base branch>."
    default: ""
  cilium-minor:
    description: "Cilium minor for the CNP schema: 18, 19 or 20. Default: the newest."
    default: ""
  nomo-url:
    description: "Download nomo from this https URL instead of building it from this action's commit. Needs nomo-sha256."
    default: ""
  nomo-sha256:
    description: "sha256 of the file at nomo-url, 64 lowercase hex characters."
    default: ""
  github-token:
    description: "Token verify uses to read pull-request reviews. Team entries in gates.bypassApprovers need organization members read access."
    default: ${{ github.token }}
  kubeconfig:
    description: "Path of the read-only kubeconfig for verify, with one context per workspace cluster."
    default: ""
runs:
  using: composite
  steps:
    - name: Set up Go to build nomo
      if: inputs.nomo-url == ''
      uses: actions/setup-go@b7ad1dad31e06c5925ef5d2fc7ad053ef454303e # v7.0.0
      with:
        go-version: "1.27.4"
        cache: false
    - name: Install nomo
      shell: bash
      env:
        NOMO_SRC: ${{ github.action_path }}/..
        NOMO_URL: ${{ inputs.nomo-url }}
        NOMO_SHA256: ${{ inputs.nomo-sha256 }}
        NOMO_BIN_DIR: ${{ runner.temp }}/nomo-bin
      run: '"$GITHUB_ACTION_PATH/install.sh"'
    - name: Run nomo
      shell: bash
      env:
        NOMO_COMMAND: ${{ inputs.command }}
        NOMO_BASE: ${{ inputs.base }}
        NOMO_DEFAULT_BASE_REF: ${{ github.event.pull_request.base.ref }}
        NOMO_CILIUM_MINOR: ${{ inputs.cilium-minor }}
        NOMO_KUBECONFIG: ${{ inputs.kubeconfig }}
        NOMO_BIN: ${{ runner.temp }}/nomo-bin/nomo
        GITHUB_TOKEN: ${{ inputs.github-token }}
      run: '"$GITHUB_ACTION_PATH/run.sh"'
```

`action/install.sh`:

```bash
#!/usr/bin/env bash
# Installs nomo for the nomothetes action. Either it downloads nomo-url and
# checks the file's sha256, or it builds nomo from the action's own commit.
# M0 has no signed releases: cosign verification arrives with M2 release
# signing (design §9, §12).
set -euo pipefail

# check_sha256 FILE HEX exits 0 when FILE's sha256 is HEX.
check_sha256() {
  local got
  if command -v sha256sum >/dev/null 2>&1; then
    got="$(sha256sum "$1" | cut -d' ' -f1)"
  else
    got="$(shasum -a 256 "$1" | cut -d' ' -f1)"
  fi
  if [[ "$got" != "$2" ]]; then
    echo "nomo checksum mismatch: got $got, want $2" >&2
    return 1
  fi
}

main() {
  local bin_dir="${NOMO_BIN_DIR:?NOMO_BIN_DIR is required}"
  mkdir -p "$bin_dir"
  if [[ -n "${NOMO_URL:-}" ]]; then
    if [[ "$NOMO_URL" != https://* ]]; then
      echo "nomo-url must start with https://" >&2
      exit 1
    fi
    if [[ ! "${NOMO_SHA256:-}" =~ ^[0-9a-f]{64}$ ]]; then
      echo "nomo-sha256 must be 64 lowercase hex characters" >&2
      exit 1
    fi
    local tmp="$bin_dir/nomo.download"
    curl -fsSL --proto '=https' --retry 3 -o "$tmp" "$NOMO_URL"
    if ! check_sha256 "$tmp" "$NOMO_SHA256"; then
      rm -f "$tmp"
      exit 1
    fi
    chmod 0755 "$tmp"
    mv "$tmp" "$bin_dir/nomo"
  else
    local src="${NOMO_SRC:?NOMO_SRC is required}"
    (cd "$src" && GOTOOLCHAIN=auto GOFLAGS=-mod=readonly go build -trimpath -o "$bin_dir/nomo" ./cmd/nomo)
  fi
  "$bin_dir/nomo" version -o json >/dev/null
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
```

`action/run.sh`:

```bash
#!/usr/bin/env bash
# Runs `nomo lint` or `nomo verify` for the nomothetes action. Inputs arrive as
# environment variables and are never interpolated into this script.
set -euo pipefail

case "${NOMO_COMMAND:-}" in
  lint | verify) ;;
  *)
    echo "command must be lint or verify" >&2
    exit 2
    ;;
esac

base="${NOMO_BASE:-}"
if [[ -z "$base" ]]; then
  if [[ -z "${NOMO_DEFAULT_BASE_REF:-}" ]]; then
    echo "base is empty and this run is not for a pull request" >&2
    exit 2
  fi
  base="origin/${NOMO_DEFAULT_BASE_REF}"
fi
if [[ ! "$base" =~ ^[A-Za-z0-9._/-]+$ || "$base" == -* ]]; then
  echo "base may hold only letters, digits, '.', '_', '/' and '-'" >&2
  exit 2
fi

args=("$NOMO_COMMAND" --changed "$base" -o github)
if [[ -n "${NOMO_CILIUM_MINOR:-}" ]]; then
  args+=(--cilium-minor "$NOMO_CILIUM_MINOR")
fi
if [[ "$NOMO_COMMAND" == verify && -n "${NOMO_KUBECONFIG:-}" ]]; then
  args+=(--kubeconfig "$NOMO_KUBECONFIG")
fi
if [[ "$NOMO_COMMAND" == lint ]]; then
  unset GITHUB_TOKEN # lint never calls GitHub
fi
exec "${NOMO_BIN:?NOMO_BIN is required}" "${args[@]}"
```

Make the scripts executable:

```bash
chmod 0755 action/install.sh action/run.sh
bash -n action/install.sh && bash -n action/run.sh && echo syntax ok
```

Expected: `syntax ok`.

**Step 4: Run the tests and watch them pass.**

```bash
go test ./action/
```

Expected: `ok  	github.com/nomothetes/nomothetes/action`.

**Step 5: Try the build path of the installer.**

```bash
NOMO_SRC="$PWD" NOMO_BIN_DIR="$PWD/bin/action-test" ./action/install.sh
bin/action-test/nomo version -o table
rm -r bin/action-test
```

Expected: no output from the installer, then `nomo dev (commit unknown, built unknown, go1.27.4)` and `exit 0 (pass)`.

**Step 6: Commit.** Git records the executable bit from the file mode.

```bash
gofmt -l action
make lint
git add action/action.yml action/install.sh action/run.sh action/action_test.go
git ls-files -s action/install.sh action/run.sh
git commit -F - <<'EOF'
feat(action): add the composite nomothetes GitHub Action

Builds nomo from the pinned commit, or downloads it and checks its
sha256 (cosign verification arrives with M2 release signing), then
runs nomo lint or nomo verify with github output. Inputs reach the
scripts only through env.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

Expected: `git ls-files -s` shows mode `100755` for both scripts.

### M0.05-T18: The Action's README

The README is what users copy: pin by SHA, run lint as advisory and verify as the required check, trigger on `pull_request_review`, check out with full history, give `verify` a read-only kubeconfig, and use a token with organisation members access for team approvers. Its consents section follows design §16.3 items 3 and 4. A human adds the bound line that PR.md or the finding prints, the line approves only the content it names, and no consent clears VER-001. `actions/checkout` is pinned to v7.0.1 (`3d3c42e5aac5ba805825da76410c181273ba90b1`, released 2026-07-20).

**Files:**
- Create: `action/README.md`

**Step 1: Write the README.**

`action/README.md`:

````markdown
# nomothetes GitHub Action

Runs `nomo lint --changed BASE` (advisory) or `nomo verify --changed BASE`
(the required gate) on a pull request in your GitOps repository.

**Pin it by commit SHA**, never by a branch or tag:

    uses: nomothetes/nomothetes/action@<40-character commit SHA>

## What it does

1. Installs `nomo`. By default it builds `nomo` from the commit you pinned,
   with Go 1.27.4. With `nomo-url` and `nomo-sha256` it downloads the file
   and refuses it unless its sha256 matches.
2. Runs `nomo <command> --changed <base> -o github`. Findings appear as
   annotations on the pull request. A policy with the
   `policy.nomothetes.io/accepted` annotation also gets a top line,
   `GATE BYPASSED BY ANNOTATION: <text> (<namespace>/<name>)`. `nomo apply`,
   `nomo status` and the Claude Code gate print the same line.

**Signatures.** Milestone M0 has no signed releases, so the Action checks a
downloaded `nomo` by sha256 only. Keyless cosign verification of release
binaries arrives with the M2 release work.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `command` | (required) | `lint` or `verify` |
| `base` | `origin/<pull request base branch>` | Git revision to compare with. `nomothetes.yaml` and `.nomo/ignore.yaml` are read from it, so a pull request cannot loosen its own gate. |
| `cilium-minor` | newest (20) | Cilium minor whose CNP schema to use: 18, 19 or 20 |
| `nomo-url` | empty | https URL of a `nomo` binary to download instead of building |
| `nomo-sha256` | empty | Its sha256, 64 lowercase hex characters (required with `nomo-url`) |
| `github-token` | `github.token` | Token `verify` uses to read pull-request reviews (`pull-requests: read`) |
| `kubeconfig` | empty | Path of the read-only kubeconfig for `verify`, with one context per workspace cluster, named as in `nomothetes.yaml` |

## Example workflow

```yaml
name: nomothetes
on:
  pull_request:
  pull_request_review:            # an approval re-runs verify
    types: [submitted, dismissed]
permissions:
  contents: read
  pull-requests: read
jobs:
  lint:                           # advisory: do not make it a required check
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0          # verify and lint need the base branch and its history
      - uses: nomothetes/nomothetes/action@<commit SHA>
        with:
          command: lint
  verify:                         # the gate: make "verify" a required status check
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
      - name: Write the read-only kubeconfig
        env:
          KUBECONFIG_DATA: ${{ secrets.NOMO_READONLY_KUBECONFIG }}
        run: |
          umask 077
          printf '%s' "$KUBECONFIG_DATA" > "$RUNNER_TEMP/kubeconfig"
      - uses: nomothetes/nomothetes/action@<commit SHA>
        with:
          command: verify
          kubeconfig: ${{ runner.temp }}/kubeconfig
```

Keep the default checkout ref, the pull request's merge commit, so
`git diff <base>` shows exactly what merging would change.

## The read-only kubeconfig

`verify` reads the kube-system namespace and ManagedPolicy objects. Bind the
CI identity to the chart's `nomothetes-view` role and nothing else. It never
needs a write credential.

## Bypass approvals

In M0 the operator writes no measured evidence, so a change that needs it
(a first policy, a selector that picks up new endpoints) passes `verify` only
through the `policy.nomothetes.io/accepted` annotation, and only when someone
listed in `gates.bypassApprovers` (read from the base branch) approved the
pull request on its current head commit. The approver must not be the
pull request's author or the promoter.

- A user entry is `alice` or `@alice`.
- A team entry is `@org/team`. The default `github.token` cannot read
  organisation team membership. Pass a token with organisation members read
  access (a GitHub App installation token or a fine-grained token) as
  `github-token`, or list users instead. Without it, `verify` exits 4 and
  says why.
- The approval must be on the commit this run checked out. If the pull
  request moved on while `verify` ran, that run counts no approval; the run
  for the new commit decides.
- A merge queue (`merge_group`) run has no pull request, so it cannot see
  approvals. In M0, do not put a change that needs a bypass through a merge
  queue that requires `verify`.
- Also turn on the branch protection setting "Require approval of the most
  recent reviewable push", so that someone who pushed to the pull request
  cannot be the only approver.

## Consents for narrowing and deny or L7 changes

`verify` blocks a change labelled Narrowing (CLS-002) or DenyOrL7 (CLS-003)
unless the policy's `policy.nomothetes.io/consents` annotation has a
`narrowing` or `deny-l7` entry bound to the changed content. Each entry is
`<consent>@sha256:<hash>`, where the hash covers the policy's
`spec.resource` and `spec.candidate`. Reviewers see the line in the diff.
The annotation never clears CLS-001: measured evidence cannot be replaced
by text the author writes.

The human who approves the change adds the line to the policy file, in the
pull request. Copy it exactly from the `PR.md` that `nomo gitops write`
produces, or from the end of the CLS-002 or CLS-003 finding, which says
`to consent, a human adds the line ...`. For example:

    metadata:
      annotations:
        policy.nomothetes.io/consents: deny-l7@sha256:<64 hex>,narrowing@sha256:<64 hex>

The line approves only the content it names. `nomo gitops write` keeps it
when it rewrites the file later, but never writes or updates it. Any later
change to `spec.resource` or `spec.candidate`, other than to their
metadata, changes the hash, so the kept entries clear nothing. A later
CLS-002 or CLS-003 finding then says that the file's entry approves other
content, and a human adds a new line for the new content. An unbound
value such as `deny-l7,narrowing` is malformed (SPEC-002). The Nomothetes
Claude Code plugin asks before Claude adds or changes this line: only a
human gives a consent.

An `inconclusive` entry records `nomo plan --accept inconclusive`, which
covers only the findings `nomo check` cannot evaluate (EVAL-001 to EVAL-004).
`nomo apply` writes it. `verify` reports none of those findings, and no
consent clears VER-001.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | pass |
| 1 | a blocking finding (for example CLS-001: measured evidence missing, or CLS-002 without a bound consent) |
| 3 | inconclusive (VER-001: the live status is not written by the operator for this generation). No consent clears it; run `verify` again once the operator has reconciled the policy |
| 4 | environment (cluster unreachable, reviews unreadable, missing token) |

`verify` honours `--fail-on`, but leave it at the default: warnings include
REV-001 (removal or revert), and rollbacks must never be blocked.

## Security notes

- Inputs reach the scripts only as environment variables, never as text
  inside a `run:` block.
- The token is sent only to `GITHUB_API_URL`. `lint` runs without it.
- `verify` never follows a symlink in the working tree.
- Protect `.github/workflows/`, `nomothetes.yaml`, `.nomo/` and the
  `_cluster/` directories with CODEOWNERS: a pull request can edit the
  workflow that runs its own checks.
````

**Step 2: Check that every `uses:` line in it is pinned.**

```bash
grep -n 'uses:' action/README.md | grep -v -E '@[0-9a-f]{40}|@<commit SHA>|@<40-character commit SHA>' || echo all pinned
```

Expected: `all pinned`.

**Step 3: Commit.**

```bash
git add action/README.md
git commit -F - <<'EOF'
docs(action): document the Action, its inputs and the CI setup

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.05-T19: Final verification

Nothing new is written here unless a check fails. Fix a failure in the task that owns the file, with a `fix(<scope>): ...` commit.

**Step 1: Formatting, lint and unit tests.**

```bash
make fmt-check
make lint
make test
```

Expected: `fmt-check` prints nothing, `lint` ends with `0 issues.`, and every package is `ok`, including `action`, `internal/bundles`, `internal/classify`, `internal/lint` and `internal/verify`.

**Step 2: The stubs are gone.**

```bash
ls internal/classify/stub.go internal/lint/stub.go 2>&1 | grep -c 'No such file'
```

Expected: `2`.

**Step 3: Dependencies.**

```bash
go list -m k8s.io/apiextensions-apiserver k8s.io/apiserver k8s.io/apimachinery k8s.io/client-go sigs.k8s.io/controller-runtime
```

Expected: `v0.37.3` for every `k8s.io` module and `v0.25.3` for controller-runtime.

**Step 4: An end-to-end run.** Build `nomo`, then lint and verify a promotion in a throw-away repository.

```bash
make build
NOMO="$PWD/bin/nomo"
D="$(mktemp -d)"
mkdir -p "$D/nomothetes/dev-us/shop"
cat > "$D/nomothetes.yaml" <<'EOF'
clusters:
- {name: dev-us, context: kind-nomo, class: dev, delivery: direct, clusterUID: u1}
EOF
policy() {
  cat <<EOF
apiVersion: policy.nomothetes.io/v1alpha1
kind: ManagedPolicy
metadata: {name: api, namespace: shop}
spec:
  $1:
    apiVersion: cilium.io/v2
    kind: CiliumNetworkPolicy
    metadata: {name: api}
    spec:
      endpointSelector: {matchLabels: {app: api}}
      ingress: [{fromEndpoints: [{matchLabels: {app: web}}]}]
EOF
}
policy candidate > "$D/nomothetes/dev-us/shop/ciliumnetworkpolicy-api.yaml"
git -C "$D" init -q -b main
git -C "$D" -c user.name=t -c user.email=t@example.com -c commit.gpgsign=false add -A
git -C "$D" -c user.name=t -c user.email=t@example.com -c commit.gpgsign=false commit -qm candidate
policy resource > "$D/nomothetes/dev-us/shop/ciliumnetworkpolicy-api.yaml"
(cd "$D" && "$NOMO" lint nomothetes -o table; echo "exit=$?")
(cd "$D" && "$NOMO" lint --changed main -o github; echo "exit=$?")
(cd "$D" && "$NOMO" verify --changed main -o json | grep -o '"exitCode":[0-9]')
rm -rf "$D"
```

Expected:
- `exit 0 (pass)` then `exit=0`: the policy file is clean.
- `::error file=nomothetes/dev-us/shop/ciliumnetworkpolicy-api.yaml,line=1,title=CLS-001::Change needs measured evidence: FirstPolicy: no promotion record`, then `nomo LintResult: exit 1 (blocking)`, stderr `nomo: exit 1 (blocking)`, then `exit=1`.
- `"exitCode":1`: without measured evidence or an approved bypass, a promotion fails the gate in M0.

**Step 5: Consents bound to content, end to end** (design §16.3 item 3). A policy is narrowed twice. The first narrowing gets the line the CLS-002 finding prints, and the second keeps that line.

```bash
NOMO="$PWD/bin/nomo"
D="$(mktemp -d)"
mkdir -p "$D/nomothetes/dev-us/shop"
cat > "$D/nomothetes.yaml" <<'EOF'
clusters:
- {name: dev-us, context: kind-nomo, class: dev, delivery: direct, clusterUID: u1}
EOF
F="$D/nomothetes/dev-us/shop/ciliumnetworkpolicy-api.yaml"
policy() { # $1: the app label of the allowed peer; $2: an optional annotation line
  printf 'apiVersion: policy.nomothetes.io/v1alpha1\nkind: ManagedPolicy\nmetadata:\n  name: api\n  namespace: shop\n'
  if [ -n "${2:-}" ]; then printf '  annotations:\n    %s\n' "$2"; fi
  printf 'spec:\n  resource:\n    apiVersion: cilium.io/v2\n    kind: CiliumNetworkPolicy\n    metadata: {name: api}\n    spec:\n      endpointSelector: {matchLabels: {app: api}}\n      ingress: [{fromEndpoints: [{matchLabels: {app: %s}}]}]\n' "$1"
}
commit() { git -C "$D" -c user.name=t -c user.email=t@example.com -c commit.gpgsign=false commit -qm "$1"; }
git -C "$D" init -q -b main
policy web > "$F"
git -C "$D" add -A && commit enforce
policy web2 > "$F"
LINE="$(cd "$D" && "$NOMO" lint --changed main -o json 2>/dev/null | grep -o 'policy.nomothetes.io/consents: [a-z0-9@:,-]*' | head -n 1)"
echo "$LINE"
policy web2 "$LINE" > "$F"
(cd "$D" && "$NOMO" verify --changed main -o json 2>/dev/null | grep -o '"exitCode":[0-9]')
git -C "$D" add -A && commit narrow
policy web3 "$LINE" > "$F"
(cd "$D" && "$NOMO" verify --changed main -o json 2>/dev/null | grep -o '"exitCode":[0-9]')
(cd "$D" && "$NOMO" lint --changed main -o table 2>/dev/null; echo "exit=$?")
rm -rf "$D"
```

Expected, in order:
- `policy.nomothetes.io/consents: narrowing@sha256:fab267570472dc8b589ab85cfdd6628a3df7912000222a6ace9943eafc3586da`: the line for the first narrowing. The hash depends only on the content, so it is the same on every machine.
- `"exitCode":0`: with that line added, verify passes the first narrowing.
- `"exitCode":1`: the second narrowing keeps the line, which names the first narrowing's content.
- A changes table with the `Narrowing` label, then a `blocking  CLS-002` row whose message ends `Narrowing: an existing allow rule is changed or removed; the file's narrowing entry approves other content; to consent, a human adds the line policy.nomothetes.io/consents: narrowing@sha256:6658097707384845ce982d867d7dd1f15d052abc948000439855c847a8a6edcd`, then `exit 1 (blocking)` and `exit=1`.

**Step 6: Binary size.** `ls -l bin/nomo`. Expected: about 53 MB, up from about 40 MB; the embedded CRDs (2.4 MB of YAML) and the CEL libraries account for the difference.

## Done when

- [ ] `make fmt-check` prints nothing, `make lint` reports `0 issues.` and `make test` passes, at every commit of this plan.
- [ ] `internal/bundles` embeds the six Cilium CRD files with the sha256 values of T1, and `TestNomothetesCRDsMatchConfig` passes (our CRDs equal `config/crd/bases`; `make bundles` refreshes them).
- [ ] `Schema.Validate` reports unknown fields, schema errors, embedded metadata errors and CRD CEL failures for CNP, CCNP, ManagedPolicy and ClusterManagedPolicy, and Kafka is unknown only in the 1.20 bundle.
- [ ] `classify.Classify` gives the label sets of the classifier tables, including syntactic WidenOnly, unparseable input as Narrowing, Revert and Removal as the only label, SelectorAdds for a new direction, and Narrowing (never WidenOnly) for an appended allow rule with `fromRequires`, `toRequires` or `authentication`.
- [ ] `nomo lint FILE|DIR` reports SPEC-001 to SPEC-003, CNP-004, -005, -006, -008, -013, -014, BYPASS-001 and, with a workspace, LAYOUT-001, filtered by the ignore file. A `consents` value that `findings.ParseConsentAnnotation` rejects, including the unbound list, is SPEC-002.
- [ ] `nomo lint --changed BASE` reads the workspace, ignore file and history from BASE (a change cannot add its own cluster, ignore entry or approver), refuses working-tree symlinks, and reports CLS-001 to CLS-003, REV-001, CNP-010 and CFG-001. A `consents` entry clears CLS-002 or CLS-003 only when its hash equals `render.DesiredSpecHash` of the changed file's spec (`lint.HonouredConsents`); it never clears CLS-001. A kept entry for other content clears nothing (`TestChangedKeptConsentDoesNotApproveALaterChange`, mutation-checked in T9). An unconsented CLS-002 or CLS-003 ends with the exact line a human adds.
- [ ] `nomo verify --changed BASE` rejects a promotion record whose cluster UID differs from its directory's cluster, returns VER-001 (exit 3) for status not written by `nomothetes-operator` for the current generation, never passes a measured-evidence label in M0 without an `accepted` annotation approved on the head commit by a `gates.bypassApprovers` member who is neither the author nor the promoter, and exits 4 on environment problems. It honours consents only when they are bound to the changed spec, and no consent, `inconclusive` included, clears VER-001 (T10, T13; T19 Step 5 shows it end to end).
- [ ] `-o github` output escapes properties and data, and BYPASS-001 is the top line in table and github formats, in the one M0 form `GATE BYPASSED BY ANNOTATION: <text> (<object>)` that `TestWriteBypassBanner` pins.
- [ ] No test assumes a sorted or fixed-order `findings.Catalogue` (T10's grep prints `none`); VER-001 is found through `Lookup`.
- [ ] `action/action.yml` pins `actions/setup-go` by full SHA, passes every input through `env:`, and the Action builds `nomo` from its commit or downloads it with a matching sha256; the README says cosign arrives with M2, that a human adds the bound consents line (from PR.md or the finding), that the line approves only the content it names, and that no consent clears VER-001.
- [ ] Every commit message ends with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Open questions

1. **Promoter identity.** A promotion record's `by` is a Kubernetes username; the bypass approver is a GitHub login. verify matches them by name only (T12). A verifiable link needs a mapping, for example a `gates.identities` map in `nomothetes.yaml`, which would be a CONTRACT CHANGE to M0.01's strict workspace schema. Owner decision.
2. **Consents in GitOps (index open question 3): decided 2026-12-03 (design §16.3 item 3).** A human adds the `consents` line by hand in the pull request. Each entry is bound to `render.DesiredSpecHash` of the spec it approves, and `lint --changed` and `verify` honour it only when that hash matches the changed file (T9, T13). M0.07-T10's `gitops write` keeps an existing value, never writes one and prints the exact line in PR.md. Claude never writes it, and M0.08's hook asks when it tries. Options (a), `gitops write` copies the plan's consents, and (c), verify stops gating on CLS-002 and CLS-003, were not chosen, so their instructions are gone from this plan.
   - The residual risk is resolved. Before the binding, a consent kept in the file after the change it was written for cleared CLS-002 on a later pull request that narrowed the same policy again, with no new line in the diff. Now the kept entry names the earlier content, so the later change is blocked until a human adds a line for the new content (`TestChangedKeptConsentDoesNotApproveALaterChange`, `TestConsentsMustBeBoundToTheChangedSpec`, T19 Step 5). What remains is by design. An entry approves exactly the content it names, so it is honoured again if a later change restores that exact spec. Such a change is usually a Revert, which needs no consent anyway.
3. **Which Cilium minor CI should lint against.** The workspace does not record a Cilium minor per cluster, so lint and verify default to 1.20 and take `--cilium-minor`. A repository serving 1.18 and 1.20 clusters with Kafka rules needs two lint runs, or verify could read each cluster's minor from `nomothetes-info`. Owner or M0.07 decision.
4. **`pull_request_review` and required checks.** The README tells users to run verify on `pull_request_review` so an approval re-runs it. Confirm on a real repository (M0.09 or the first dogfooding) that the re-run updates the required check on the pull request's head commit.
5. **Team approvers need a second token.** The default `GITHUB_TOKEN` cannot list organisation team members. Documented; an alternative is to accept only user logins in M0.
6. **M2 evidence.** `verify.NoEvidenceYet` is the seam M2 replaces. M2 must also decide whether verify should require `Accepted=True` on the live policy before reading evidence.
