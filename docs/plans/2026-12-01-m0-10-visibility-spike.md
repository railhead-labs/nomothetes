# Nomothetes M0.10 Visibility Spike Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** On kind with Cilium 1.18, 1.19 and 1.20 plus Hubble Relay, measure whether the `nmt-visibility` candidate makes Cilium emit policy verdicts without allowing or flipping anything, whether shadow candidates widen and bypass L7 exactly as design principle 5 says, and whether the probe's unsatisfiable selector is validated yet selects nothing; then record the results and set `nomoinfo.VisibilityTested` per minor from them. Optionally (T12), run the same cases on the k3s floor host, the arm64 floor cluster (single-node k3s v1.33.13+k3s2 with Cilium 1.18.17 and Hubble Relay; by default a local, disposable Lima VM on the workstation), and record them next to the kind runs without letting them decide anything.

**Architecture:** A time-boxed experiment under `hack/spikes/visibility/`: bash scripts (bash 3.2 compatible) create one kind cluster per Cilium minor, apply fixed workloads, apply children rendered by the real `internal/render` (through a small spike-only Go command), and judge each case by new connections (curl, dig), the CNP `Valid` condition and Hubble flows read through Relay. Every case is a JSON line; `summarize.sh` turns a run into a committed results file per minor. The only product change is the `VisibilityTested` table in `internal/nomoinfo`, which a unit test ties to the committed results. The same scripts have a second target, the k3s floor host (`SPIKE_TARGET=k3s`), which they check but never install: `run-k3s.sh` (T12) reaches it through the kubeconfig that M0.09's `hack/k3s` scripts write and puts its results in `results/k3s/`, which the nomoinfo test does not read.

**Tech Stack:** bash 3.2+, jq 1.6+, kubectl, helm 3.13+, Docker; kind v0.30.0 with `kindest/node:v1.33.4@sha256:25a6018e48dfcaee478f4a59af81157a437f15e6e140bf103f85a2e7cd0cbbf2` (Kubernetes 1.33, the floor: design §16.3 item 1); Cilium Helm charts 1.18.17, 1.19.11 and 1.20.5 from `oci://quay.io/cilium/charts/cilium` (digests pinned); Hubble CLI v1.20.4 (sha256 pinned); `registry.k8s.io/e2e-test-images/agnhost:2.66.1` (index digest pinned; the one agnhost pin in M0, shared with M0.09); Go toolchain go1.27.4 for `spikerender`, which imports `internal/render` (M0.02) and `internal/manifest` (M0.01). No new Go module dependencies. Optional (T12): the k3s floor host, single-node k3s v1.33.13+k3s2 with Cilium 1.18.17 and Hubble Relay on arm64, as M0.09-T17's `hack/k3s` pins it. By default it is a Lima VM on the workstation (Lima v2.3.1 from its pinned macOS arm64 tarball in `bin/lima/`, vmType `vz`, Ubuntu 24.04 aarch64; verified on this Mac by the spike of 2026-12-11), which the executing workflow may create, rebuild and delete; another ssh-reachable single-node arm64 k3s machine is one more host profile (`NOMO_K3S_HOST`).

**Depends on:** `2026-12-01-m0-01-foundation.md` (T4 `api/v1alpha1` names, T16 `internal/manifest`, T19 `internal/nomoinfo`, T21 the render contract); `2026-12-01-m0-02-render.md` (all of it: `Render`, `Probe`, the shadow transform, `ProbeSelectorKey`); `2026-12-01-m0-04-admission-chart.md` T9 (`internal/nomoinfo/visibility.go`) and T10 (`internal/nomoinfo/publisher_test.go`, two tests of which T9 here adjusts). It does not need M0.09: the spike brings its own cluster script (see "Design deviations", item 3). The one exception is the optional T12, which needs M0.09's k3s floor host scripts (M0.09-T17, `hack/k3s/`): `vm.sh` to start the Lima VM, `rebuild.sh` to bring it to the pinned k3s and Cilium, and `lib.sh` for the tunnel and the floor host's kubeconfig. It does not wait for M0.09's floor run (M0.09-T18): T12 rebuilds the floor host itself before it runs (step 5), so it never depends on what T18 left there.

**Design refs:** `docs/plans/2026-12-01-nomothetes-design.md` §1 (principle 5: `widening`, `l7-bypass`; principle 6: refuse rather than guess), §3 ("Cilium candidate", "Cilium probe", reconcile step 5), §4 (transition window), §6 (`observe enable`; `evidence` would-drop rule), §8 walkthrough 2 (visibility after the spike, or a NEW-trace fallback), §11 (kind e2e probe test; zero lost events in a window is a precondition; the arm64 floor cluster "needs Relay for the visibility spike"), §12 (floors: Kubernetes 1.33, tested on kind and on the arm64 floor cluster; maintenance: rerun visibility conformance per Cilium minor), §14 (M0: visibility spike, 0.5 weeks), §16.2 item 7 ("Visibility is opt-in, after the spike"), §16.3 items 1 (Kubernetes floor 1.33; an arm64 floor cluster that gates nothing), 2 (a probe that times out holds the update), 7 (first-policy L7 reduction stays) and 8 (`ShadowUnsafe` deletes candidates). The design wrote §11, §12 and §16.3 item 1 of the DGX Spark; since 2026-12-11 that cluster is the k3s floor host (next paragraph).

**Owner decision of 2026-12-11 (the floor host).** The DGX Spark was wiped and left M0; nothing may reach it. The owner's words: "revise the go forward plan with that new information. do not remove functionality". Everything the Spark gave this plan stays, on a k3s floor host instead: by default a local, disposable Lima VM with exactly the Spark's pins (M0.09-T17, `hack/k3s/`). T12 keeps every step and every safety check; its steps that needed the Spark now run on the VM, which the executing workflow may create, rebuild and delete without the owner. A rebuild of any host that is not the Lima VM still needs the owner's go-ahead. Later on 2026-12-11 an owner-approved spike ran that VM on this Mac (macOS 27, Apple M3, Lima v2.3.1, vmType `vz`) with the Spark's pins and M0.09's own `node.sh` and tunnel, and passed: k3s, Cilium with Hubble Relay, the tunnel, the `Valid` condition, the image import and the rebuild with its reboot all worked (appendix, the rows marked "verified on this Mac on 2026-12-11 (spike)"). Records dated 2026-12-03 below are history: where they would now mislead they say "superseded 2026-12-11", and the new facts are separate dated rows.

---

## Read this first

### What this work package is

A spike, not product code. Time box: **0.5 build weeks (2.5 days)**. Suggested split: day 1 for T1 to T3 and the first cluster; day 2 for T4 to T7 on Cilium 1.20; the last half day for T8 to T11, plus T12 on the k3s floor host. T12 no longer waits for a machine that may be down: its floor host is a Lima VM the workflow brings up itself (T12 step 5). It is still optional and still the first thing to cut when the time box runs short, and it is done without a k3s result if the VM cannot run on the workstation (M0.09-T18's record says why). If the box runs out, stop. A minor without a complete results file stays untested (`VisibilityTested` false), which is the safe default, and RESULTS.md says why.

**Task order.** T1 to T8, then T12 (optional: the k3s floor host run), then T9, T10 and T11. T12 needs T7's `summarize.sh` and runs after the kind runs of T8, so all four runs come from the same scripts. It changes no file T9 touches, so it may also run after T9, but it must run before T10, which fills the k3s column of RESULTS.md (or writes "not run").

The scripts are tools for one engineer on a disposable cluster. They are reviewed for correctness, not polished for users. The one product change (T9) follows TDD.

### The three questions, for a reader new to Cilium

A **CiliumNetworkPolicy (CNP)** selects pods ("endpoints") with `endpointSelector` and lists allows per direction (`ingress`, `egress`). Normally, once any policy with rules in a direction selects an endpoint, that direction becomes **default-deny**: everything not allowed is dropped. `enableDefaultDeny: {ingress: false, egress: false}` makes a policy add allows without turning on default-deny. Nomothetes renders every **candidate** (a policy under evaluation) that way, next to the enforced **primary**, and reads Cilium's **policy verdicts** from Hubble to learn what the candidate would have done. Hubble is Cilium's flow log; **Hubble Relay** merges every node's flows behind one gRPC API.

- **A. Visibility.** `nomo observe enable` (M1) will plan a candidate-only MP named `nmt-visibility` whose CNP is `endpointSelector: {}`, `ingress: [{}]`, `egress: [{}]` with default-deny off. `[{}]` is one empty rule: it turns the direction on but allows nothing. The design claims this allows nothing, flips nothing, and still makes Cilium emit verdicts for every endpoint in the namespace (design §6). The source agrees: with only non-default-deny rules, Cilium marks the direction "policy enabled" and inserts a synthesized allow-all rule, and verdict events are emitted only for policy-enabled directions. The spike checks it on a live cluster, per minor.
- **B. Shadow semantics.** Principle 5 says a candidate still has two side effects. `widening`: on an endpoint that is already default-deny because of another policy, the candidate's allows apply at once, including L7 allows, which combine with L7 rules on the same port. `l7-bypass`: if the candidate has an L4-only or DNS `matchPattern: "*"` rule on a port where an enforcing policy has L7 rules, that L7 filtering switches off. `nomo check` (M0.06) reports both, and each needs a plan consent, so they must be real.
- **C. Probe.** For a Cilium update, the operator first writes a throw-away **probe** `<name>-nmt-probe`: the new rules with every selector ANDed with `policy.nomothetes.io/probe In [x]` and `policy.nomothetes.io/probe DoesNotExist`. No label set meets both, so the probe selects nothing, yet Cilium's operator still validates its syntax and writes a `Valid` condition (design §3; M0.02 deviation 5). M0.03 trusts that condition before it touches the live child; a probe that Cilium has not marked valid within 2 minutes holds the update (`Accepted=Unknown Pending`, retried), so the live child is never changed unvalidated (design §16.3 item 2). The spike proves Cilium validates the probe (True for valid rules, False for invalid ones) and that a pod labelled `policy.nomothetes.io/probe=x` is not selected.

### Test design: how the spike avoids fooling itself

- **Controls.** A test that cannot fail proves nothing. Each experiment has a control that must show the effect the gates look for: A3 turns `enable-non-default-deny-policies` off, so the same visibility candidate must flip everything to deny-all; C1 applies a satisfiable selector on the probe key, which must cut off `target-x`; B1 to B6 first show the enforcing policy dropping or filtering. If a control fails, the harness or the setup is wrong. Fix that.
- **A failed gate is a result, not a bug.** If the controls pass and a gate fails, record it. Never edit an expectation or a script to make a gate pass.
- **One variable per check.** HTTP checks connect to pod IPs, so DNS never decides an HTTP result. B6 asks a CoreDNS pod directly, so Service translation never decides a DNS result. All three minors run on the same node image, so the Cilium minor is the only thing that changes. The k3s floor host run (T12) is the exception on purpose: against kind 1.18 it changes several things at once (k3s, one node, arm64 with its own kernel, kube-proxy replacement, a VXLAN tunnel, M0.09's Cilium values; on the Lima VM also Apple's Virtualization.framework, Ubuntu 24.04's 6.8 kernel and Lima's user-mode network), so a difference there says the floor environment matters, not which part of it (decision D12).
- **New connections only.** Every check is a fresh curl or dig. Cilium judges policy on the first packet of a connection; reused connections would hide changes.
- **Timing.** A change is detected by polling (`wait_http`, `wait_dns`, `wait_valid`), and the time is recorded. "Nothing changes" is checked only after a sentinel shows the policy is in effect: Valid=True plus the first verdict (A1), or a settle time of at least three times what the C1 control took (C2, C3, C4).
- **Infrastructure failures stop the run.** If `curl` or `dig` did not run at all (a missing pod, a failed `kubectl exec`), the run stops with a `FATAL` line. It is never recorded as a dropped connection or a failed gate.
- **Clocks.** Hubble windows use the kind node's clock (`docker exec <node> date`), not the workstation's. The k3s floor host is one node, so a spike pod's clock is the node's clock: there `node_now` reads `date` in `spike-vis/client`, and no run needs SSH to the floor host. So no window ever mixes the node's clock with the workstation's, whatever the two read. On the Lima VM, Lima's guest agent started its clock sync: verified on this Mac on 2026-12-11 (spike), whose start logged `[hostagent] Time sync: guest agent is alive, starting time synchronization` (`lima.yaml` does not use plain mode, which would turn that off, and plain mode was not tested). The spike did not measure the guest clock's skew against the workstation, at start or after the Mac sleeps; M0.09-T18 step 1 (a) measures it first. Whatever it is, it cannot shift a window, for the reason above.
- **No lost flows.** A window whose start has left Hubble's ring buffer would hide drops and verdicts (design §11 makes zero lost events a precondition). kind runs size the buffer for a whole run (`cilium-values.yaml`). The k3s floor host keeps M0.09's Cilium values and shares its one buffer with everything else on the node, so there every window is checked (`buffer_covers`) and a run whose window was cut stops with `FATAL`.
- **The exact product content.** Candidates and probes are rendered by `internal/render` (through `spikerender`), so the cluster sees what the operator would write. Only the ownerReferences are removed, because no MP exists in the spike cluster and the garbage collector deletes children whose owner is missing.

### Rules this plan follows

From M0.01 "Rules every M0 plan follows":
- Never run `gofmt -w` on a directory. Check with `gofmt -l FILE...` and format only the files a task created or changed.
- Conventional commit messages; every message ends with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Use `git commit -F -` with a heredoc.
- `go list -m` keeps every `k8s.io/*` module at v0.37.3. This plan adds no dependency.
- Run every command from the repository root.

Spike rules:
- The scripts never touch `~/.kube/config`. Each kind cluster has its own kubeconfig at `bin/spike-visibility/kubeconfig-<minor>`; `bin/` is git-ignored (M0.01 T1). The k3s floor host's kubeconfig is the file `K3S_KUBECONFIG` names, which M0.09's `hack/k3s/lib.sh` writes (`bin/k3s/<host>/kubeconfig`, context `nomo-k3s-<host>`); `KUBECONFIG` is never left empty, so kubectl cannot fall back to `~/.kube/config`.
- The scripts never exec into Cilium pods. Debugging uses Hubble, `kubectl get`, and `kubectl logs`.
- A3 changes `cilium-config` on the spike's cluster only, restores it, and every later run's preflight restores it again if a run was aborted.
- On the k3s floor host the spike scripts install, upgrade and delete nothing but the spike's four namespaces (with their pods and CNPs), the spike's one CCNP and A3's temporary `cilium-config` change. Before each experiment `k3s_checks` stops the run unless the floor host is the floor cluster `versions.env` describes, Nomothetes is not installed there (its children-guard would deny the spike's rendered children, and A3 would make its operator delete candidates), and no policy outside the spike relies on non-default-deny or carries `managed-by=nomothetes`. `run-k3s.sh` removes everything the spike created when it finishes. Creating, rebuilding and deleting the floor host is M0.09's `hack/k3s` (T12 step 5 calls it); the spike scripts never do it.
- No CI job runs T12 or reads `results/k3s/`; the floor host gates nothing (design §16.3 item 1).

### What this work package produces

```
hack/spikes/visibility/
  README.md            how to run, how to read results, safety, adding a minor
  RESULTS.md           cross-minor results and decisions (template in T7, filled in T10)
  versions.env         every pinned version and digest, and the k3s floor host's expected versions
  kind-config.yaml     1 control plane, 2 workers, no default CNI
  cilium-values.yaml   Helm values (Hubble Relay on, non-default-deny on, correlation on)
  workloads.yaml       4 namespaces, 12 pods
  lib.sh               shared helpers (sourced); targets kind and k3s
  cluster.sh           up|down MINOR (kind only)
  exp-a.sh             experiment A (visibility)
  exp-b.sh             experiment B (shadow semantics)
  exp-c.sh             experiment C (probe)
  summarize.sh         one run -> results/cilium-1.MINOR.{json,md} (a k3s run -> results/k3s/)
  selftest.sh          checks summarize.sh offline with synthetic runs
  run.sh               the whole spike for one minor on a fresh kind cluster
  run-k3s.sh           the whole spike on the k3s floor host (T12, optional)
  spikerender/main.go  renders one child with internal/render (spike tooling)
  mp/                  10 MP and CMP inputs for spikerender
  policies/            7 plain CNPs (enforcing policies and controls)
  results/             committed results, one JSON and one Markdown file per minor
  results/k3s/         the k3s floor host run, if T12 ran (never read by the nomoinfo test)
internal/nomoinfo/visibility.go       VisibilityTested contents (M0.10 owns them)
internal/nomoinfo/visibility_test.go  ties the table to results/
internal/nomoinfo/publisher_test.go   two tests adjusted (owned by M0.04)
```

### Pinned versions

| Thing | Version | Why |
|---|---|---|
| kind | v0.30.0 | Installed locally; ships the 1.33.4 node image |
| Node image | `kindest/node:v1.33.4@sha256:25a6018e48dfcaee478f4a59af81157a437f15e6e140bf103f85a2e7cd0cbbf2` | Kubernetes 1.33 is the only minor Cilium 1.18, 1.19 and 1.20 all test (1.18: 1.30 to 1.33; 1.19: 1.31 to 1.34; 1.20: 1.33 to 1.36), and it is the Kubernetes floor (design §16.3 item 1; `version.KubernetesFloor`), so every kind run is a floor run. M0.09's `floor` profile pins the same image |
| Cilium 1.18 | chart 1.18.17, `sha256:46a9b2187941442fd62825f8cbb6597dc6a73c714721a9ff039d0c75ebb64c7f` | Oldest maintained minor (2026-11-17) |
| Cilium 1.19 | chart 1.19.11, `sha256:e9e0e95fa728c3f3b6dcf718bfaa085fe53d6f3d8e5c57154c577c7624b096e6` | Middle minor |
| Cilium 1.20 | chart 1.20.5, `sha256:873a782bf1064b08fbb05f64c4ed50fcb66d6f05f981f817bddd91f038b69935` | Newest minor |
| Hubble CLI | v1.20.4 (2026-11-06), sha256 per OS and arch in `versions.env` | Newest CLI release older than two weeks; its JSON output uses proto field names (`traffic_direction`, `ingress_allowed_by`, `policy_log`) |
| agnhost | 2.66.1 (2026-07-29), index `sha256:6e2eef87d0dc77e070a7549bc5fdfa290c0fefe3359eb33c2ad1eda692fe66a4` | Has `curl`, `dig` (bind-tools) and `netexec`, an HTTP server that answers 200 on every path; multi-arch (its linux/arm64 image is Alpine 3.21, so busybox `date` is there for the k3s floor host's clock) |
| k3s floor host (T12, optional; checked, not pinned by the spike) | single-node k3s `v1.33.13+k3s2`, Cilium 1.18.17 (`CILIUM_18`), arm64 | The arm64 floor cluster (design §11, §12 and §16.3 item 1). M0.09-T17's `hack/k3s/k3s.env` pins it (`K3S_VERSION`, `CILIUM_VERSION`) and its `rebuild.sh` sets it up; `versions.env` holds the values `k3s_checks` expects, and a change there is a dedicated commit like any pin |
| Lima (T12's default floor host; pinned by M0.09, not by the spike) | v2.3.1, macOS arm64 tarball by sha256 (`LIMA_VERSION`, `LIMA_SHA256` in `hack/k3s/k3s.env`); VM template `hack/k3s/lima.yaml` (vmType `vz`, arch `aarch64`, Ubuntu 24.04 image `release-20261017` by digest, 4 CPUs, 8GiB, 40GiB, no mounts, no containerd of Lima's own, the catch-all ignore rule so nothing but ssh is forwarded; no `plain` key: plain mode was not tested) | Lets the workflow create a disposable floor host on the workstation. Verified on this Mac on 2026-12-11 (spike), with this template at 3 CPUs, 5GiB and 30GiB (the 4 CPUs, 8GiB and 40GiB for the floor runs are an estimate, not measured); M0.09-T18 step 1 re-checks it on the executing machine, because the dated image pin can rot (`hack/k3s/README.md`, "The Lima VM", says how to re-pin it) (appendix) |

**One agnhost pin for M0.** M0.09's e2e suites use agnhost too. The cross-plan review found M0.09 on 2.61 (`sha256:101f3357...d2e6`) and this plan on 2.66.1, each by its own index digest. The resolution keeps one pin: this plan's 2.66.1 reference above. M0.09 moves to the same reference: its Tech Stack line, the `agnhost` constant in `test/e2e/workload_test.go` (M0.09-T5) and any pins test that names the image. This plan's pin does not change. Both index digests were re-read from registry.k8s.io on 2026-12-01 (appendix). Change the pin only in one commit that updates `versions.env` and M0.09's constant together, then rerun every minor. T11 step 2 checks that the two agree. The Cilium chart digests and the `kindest/node:v1.33.4` digest already match M0.09's profiles. Since 2026-12-03 M0.09 has one `floor` profile, which replaced its separate `floor` and `cilium-1.18` profiles: Kubernetes 1.33 on kind v0.30.0 with this `kindest/node:v1.33.4` digest, and Cilium 1.18.17. So the floor job runs the same kind release, node image and Cilium chart as this spike's 1.18 run; only the cluster shape and the Cilium values differ (M0.09 keeps Hubble Relay off until M1).

The chart digests are the OCI manifest digests `helm pull` printed on 2026-12-01. `helm template` with `cilium-values.yaml` was run against all three charts; each rendered `enable-non-default-deny-policies: "true"`, `enable-policy: "default"`, `enable-hubble: "true"`, `hubble-event-buffer-capacity: "65535"`, `hubble-network-policy-correlation-enabled: "true"` and `enable-l7-proxy: "true"`, plus DaemonSets `cilium` and `cilium-envoy` and Deployments `cilium-operator` and `hubble-relay` (Relay Service port 80).

The k3s floor host's Cilium 1.18.17 is installed by Helm by M0.09's `hack/k3s/rebuild.sh`, with M0.09's values (`hack/k3s/cilium-values.yaml`: Relay on, kube-proxy replacement with socket LB, VXLAN tunnel, `k8sServiceHost` 127.0.0.1 port 6443), not with this spike's `cilium-values.yaml`. Those are the values the DGX Spark ran with after its rebuild of 2026-12-03 (history, appendix). Its chart's defaults render the same `enable-policy`, `enable-hubble`, `hubble-network-policy-correlation-enabled`, `enable-l7-proxy` and `enable-non-default-deny-policies` values, which `k3s_checks` and `preflight` read live; they do not set `hubble-event-buffer-capacity`, so the agent keeps its default buffer of 4095 flows, which `buffer_covers` guards (appendix).

## Experiment design

### Cluster and workloads

One kind cluster per minor, named `nmt-vis-<minor>` (context `kind-nmt-vis-<minor>`), with one control plane and two workers, so some traffic crosses nodes. Hubble Relay is port-forwarded to `localhost:42<minor>` (4218, 4219, 4220).

The optional k3s floor host run (T12) uses the floor host's one node (no traffic crosses nodes), the context of `K3S_KUBECONFIG` (or `K3S_CONTEXT`), and Relay on `localhost:4318`. k3s deploys CoreDNS as `kube-system/coredns` with `k8s-app=kube-dns`, the Service `kube-dns` and the domain `cluster.local`, so the workloads, policies and DNS names below serve both targets unchanged.

| Namespace | Pods (all agnhost) | Used by |
|---|---|---|
| `spike-vis` | `client` (`app=client`), `server` (`app=server`, HTTP 8080) | A |
| `spike-peer` | `peer-client`, `peer-server` (HTTP 8080); never has a policy | A |
| `spike-shadow` | `api` (`app=api`, HTTP 8080 and 9090), `client-a`, `client-b`, `dns-client` | B |
| `spike-probe` | `target-x` (`app=target`, `policy.nomothetes.io/probe=x`), `target-y` (`...=y`), `target-none` (no probe key), `probe-client` | C |

### Case catalogue

`gate` cases answer the questions; `control` cases prove the harness can see the effect; `record` cases only write a fact down. Expectations come from the Cilium source at the pinned tags (see the appendix); "unknown" means the source did not settle it.

| ID | Kind | What happens | Expected |
|---|---|---|---|
| A0.baseline | control | No policy. Matrix: client to server, client to peer-server, peer-client to server, server to peer-server, peer-client to peer-server, client DNS | all 200, DNS NOERROR |
| A1.valid | gate | Apply the rendered `nmt-visibility` candidate | Valid=True |
| A1.connectivity | gate | Three matrix rounds after the first verdict | unchanged from A0 |
| A1.verdicts-ingress, -egress | gate | Hubble verdicts (event type 5) into and out of `spike-vis` | at least 1 each |
| A1.no-policy-drops, all-forwarded | gate | Hubble, any event touching `spike-vis` | 0 policy drops, 0 verdicts other than FORWARDED |
| A1.scope | gate | Verdicts for peer-client to peer-server | 0 (the candidate is namespaced) |
| A2.visibility-allows-nothing | gate | Add two enforcing CNPs: server allows ingress only from client; client allows egress only to server | peer-client to server and client to peer-server still dropped (000); client to server 200 |
| A2.visibility-alone-open | gate | Remove both enforcing CNPs | peer-client to server and client to peer-server 200 again |
| A3.negative-control | control | Set `enable-non-default-deny-policies=false`, restart agents | every spike-vis path 000, DNS TIMEOUT, peer-peer 200 |
| A3.restored | control | Set it back to true, restart agents | matrix as A0 |
| B1.setup / widening / revert | control / gate / gate | Enforcing: api allows client-a on 8080. Candidate allows client-b on 8080 | client-b 000, then 200 at once, then 000 after delete |
| B2.setup / l7-widening / revert | control / gate / gate | Enforcing: client-a may GET /public only. Update candidate adds GET /admin (HTTP kept verbatim) | /admin 403; then /admin 200 and /other 403; then /admin 403 |
| B3.l4-bypass / revert | gate / gate | First-policy candidate with HTTP for client-a, rendered as L4-only | /other and /admin 200 (L7 off); then /other 403 |
| B4.overlap | record | L4-only candidate from every endpoint in the namespace (overlaps client-a) | 1.20: bypass; 1.18, 1.19: unknown |
| B5.l3-only | record | L3-only candidate (no `toPorts`) from client-a | unknown |
| B6.setup / dns-bypass / revert | control / gate / gate | Enforcing egress DNS rule allows `*.default.svc.cluster.local`. First-policy DNS candidate rendered as `matchPattern: "*"` | other name REFUSED; then NOERROR; then REFUSED |
| B7.default-allow-l7 | record | Hand-written non-default-deny CNP with HTTP GET /public for client-a; nothing else selects api | every request 200 (L7 allow-all on default-allow endpoints since 1.18.0); `B7.proxied` true |
| C0.identity-labels | control | CiliumEndpoint identity labels | x has `k8s:policy.nomothetes.io/probe=x`, y has `=y`, none has no probe key |
| C1.control-selects | control | Satisfiable selector `probe In [x]` with an ingress rule from nobody | x 000, y and none 200 |
| C2.valid / selects-nothing / no-verdicts | gate | Rendered probe of a valid CNP update | Valid=True; x, y, none all 200; 0 verdicts into spike-probe |
| C3.invalid / selects-nothing | gate | Rendered probe of an update with HTTP rules on a UDP port | Valid=False (message names L7 on UDP); all 200 after the settle time |
| C4.valid / selects-nothing / no-verdicts | gate | Rendered probe of a valid CCNP update | as C2 |

Recorded facts (no pass or fail): `A0.verdictsWithoutPolicy`, `A1.validSeconds`, `A1.firstVerdictSeconds`, `A1.verdictCount`, `A1.matchTypes`, `A1.ingressAllowedBy`, `A1.egressAllowedBy`, `A1.policyLog`, `A3.deniedVerdicts`, `B1.allowedBy`, `B1.policyLog`, `<case>.seconds` for every timed change, `B4.overlapBypass`, `B5.l3OnlyBypass`, `B7.proxied`, `C0.targetXLabels`, `C1.selectSeconds`, `C1.settleSeconds`, `C2/C3/C4.validSeconds`, `C3.message`.

### Verdicts

`summarize.sh` computes three verdicts per minor. Each is true only when the run is complete (all 36 required case IDs present, none twice) and every `gate` and `control` case of its group passed:

- `visibility` (group A) decides `VisibilityTested[minor]` (T9).
- `shadowSemantics` (group B) and `probe` (group C) feed decisions D5 to D10, not the flag.

The visibility verdict includes the A3 controls. If the harness cannot see a flip with the setting off, it cannot claim "no flip" with it on (principle 6).

The k3s floor host run gets the same three verdicts, computed the same way, but they decide nothing on their own: they go to `results/k3s/`, which `VisibilityTested` never reads (design §16.3 item 1: the arm64 floor cluster gates nothing), and decision D12 says what a difference from kind 1.18 means.

## Contracts added

No new exported Go identifiers. Three contracts other work packages rely on:

1. **Results file** `hack/spikes/visibility/results/cilium-1.<minor>.json`, schema `nomothetes.io/spike/visibility/v1`:
   ```text
   {schema, ciliumMinor, env{target, cilium, ciliumMinor, kubernetes, kind, nodeImage, nodes, nodeArch,
                             kernel, ciliumImage, hubbleCLI, agnhost, date},
    complete, missing[], verdict{visibility, shadowSemantics, probe},
    cases[{id, group, kind, expected, observed, pass}], recorded{<key>: <json>}}
   ```
   `env.target` is `kind` or `k3s`; on the k3s floor host `kind` and `nodeImage` are null. A k3s run is written to `results/k3s/cilium-1.<minor>.json` with the same schema. `internal/nomoinfo/visibility_test.go` reads `schema`, `ciliumMinor`, `complete` and `verdict.visibility` of `results/cilium-1.*.json` only; it never reads `results/k3s/`. (Until 2026-12-11 the second target was named `spark` and wrote `results/spark/`; no such result was ever committed.)
2. **`nomoinfo.VisibilityTested` contents.** M0.04 created the empty map and publishes `Capabilities.VisibilityTested = VisibilityTested[CiliumMinor(version)]`. M0.10 fills it; a minor is true only if its results file says so. M1's `observe enable` refuses a minor whose flag is false unless the human gives `--accept untested` (design §6).
3. **Cross-package edit (M0.04 owns the file):** in `internal/nomoinfo/publisher_test.go`, `TestPublishOnceWritesInfo` changes from "VisibilityTested is false" to "VisibilityTested equals the table for minor 20", and `TestVisibilityTestedFollowsTheCiliumMinor` restores the entry it sets instead of deleting it, because the table is no longer empty (T9).

How other work packages use the spike:
- **M0.09 (kind e2e):** keeps the probe regression tests of design §11 (its T6). Its `TestCandidateL7Bypass` logs L3-only bypass per minor; once D8 is recorded, that subtest asserts the recorded result. When M1 turns Relay on in `hack/kind`, a Go version of experiment A can join its suites; `workloads.yaml`, `policies/` and the case catalogue here are the reference. It uses the same agnhost reference as `versions.env` (see "Pinned versions").
- **M0.09 (k3s floor host scripts, `hack/k3s/`):** T12 uses them and needs only this from M0.09: `hack/k3s/vm.sh up` to create or start the Lima VM (the default host profile, `hack/k3s/hosts/lima.env`) and `hack/k3s/vm.sh down` to delete it; `hack/k3s/rebuild.sh --destroy=<hostname>` to bring the floor host to the pinned k3s and Cilium with nothing else on it, also on a new VM that never had k3s; a kubeconfig file on the workstation that reaches the floor host's API server while a tunnel is open (M0.09-T17's `hack/k3s/lib.sh`: `require_floor`, then `tunnel_up` writes `bin/k3s/<host>/kubeconfig` (`$KUBECONFIG_PATH`), context `$FLOOR_CONTEXT`, `nomo-k3s-<host>`, and forwards `127.0.0.1:$FLOOR_API_PORT`, 16443 on the Lima VM, until the shell exits); Hubble Relay left on (design §11: the arm64 floor cluster "needs Relay for the visibility spike"); and no M0.09 run on the floor host while T12 runs. M0.09-T18 leaves the chart installed, as on kind, and `k3s_checks` refuses while Nomothetes is installed, so T12 step 5 rebuilds the floor host before it runs (see T12, "Order with M0.09-T18"). If M0.09 moves the floor host to other versions, `versions.env` changes in the same commit.
- **M0.06 (`check`):** decisions D7 and D8 confirm or narrow its l7-bypass rules.
- **M0.02 (render):** design §16.3 item 7 keeps the first-policy L7 reduction; decision D9 records the evidence behind it (B7).
- **M1:** `observe enable` (D1 to D3); the transition window (D11).
- **M2:** the would-drop attribution rule (D4).

## Design deviations

Items 1 and 2 are also marked "DESIGN DEVIATION:" in the task that implements them.

1. **`observe enable` must also refuse when `enable-non-default-deny-policies` is not true** (design §6: the visibility candidate "allows and flips nothing"). That holds only while the agent option is true; when false, Cilium forces `enableDefaultDeny` to true and `nmt-visibility` becomes deny-all for the whole namespace (verified in source; M0.01 Appendix A.5, row 10). A3 demonstrates it on each minor. Design §16.3 item 8 now covers the operator's side: when the option is false, missing or unreadable (all three unsafe), the operator deletes existing candidate children (`ShadowUnsafe`), the visibility candidate included. The refusal in `observe enable` before anything is planned is still not in the design. Decision D3 records that M1 refuses unless `nomoinfo.CiliumConfig.ShadowSafe()` is true. (T4)
2. **The spike also measures L3-only and overlapping-selector bypass, and verbatim first-policy L7** (principle 5 names only "L4-only or DNS-`*`"). M0.06 already counts L3-only allows and peer overlap (its deviation 2), and M0.02 keeps the first-policy L7 reduction, which design §16.3 item 7 confirms. B4 and B5 are record cases that settle M0.06's choices; B7 records the evidence behind §16.3 item 7 (D9). (T5)
3. **Not a design deviation, but a plan-level one:** M0.10 depends on M0.01, M0.02 and M0.04-T9/T10, not on M0.09. The index `2026-12-01-m0-plan.md` is authoritative for dependencies and lists exactly that; the M0.01 work-package table, which first said "02 and 09", was corrected to "01, 02, 04-T9/T10" to match. M0.04-T9 and T10 are needed only from this plan's T9 on; T1 to T8 can run as soon as M0.02 lands. M0.09 is not needed: M0.09's kind profiles keep Hubble Relay off until M1, and the spike needs Relay plus a `cilium-config` it can change and restore. So it brings its own `cluster.sh` and can run before M0.09 exists; M0.09's plan agrees. M0.09 keeps the probe regression tests of design §11 (`TestProbeCatchesInvalidUpdate`, `TestProbeSelectorSelectsNothing`) and a datapath l7-bypass test (`TestCandidateL7Bypass`) on the CI path. The optional T12 is the one task that uses M0.09: its k3s floor host scripts (M0.09-T17) provide the Lima VM, the rebuild, the tunnel and the floor host's kubeconfig (see "How other work packages use the spike"). T12 rebuilds the floor host itself, so it needs no M0.09 run. Skipping T12 leaves every other task, and the kind results, unchanged.

## Tasks


### M0.10-T1: Pinned versions, shared helpers and the cluster script

This task builds the harness and one cluster (Cilium 1.20). Nothing is tested yet except the helpers' offline behaviour and the cluster's configuration. `lib.sh` also carries the second target, the k3s floor host (`SPIKE_TARGET=k3s`), which only T12 uses. kind is the default, and no k3s branch runs on kind, so every run, kind or k3s, comes from the same scripts.

**Files:**
- Create: `hack/spikes/visibility/versions.env`, `hack/spikes/visibility/kind-config.yaml`, `hack/spikes/visibility/cilium-values.yaml`, `hack/spikes/visibility/lib.sh`, `hack/spikes/visibility/cluster.sh`

**Step 1: Record where the work package starts.** T11 compares `go.mod` with this commit. `bin/` is git-ignored.

```bash
mkdir -p bin/spike-visibility
git rev-parse HEAD >bin/spike-visibility/base-commit
```

**Step 2: Pin the versions and the cluster shape.**

`hack/spikes/visibility/versions.env`:

```bash
# Pinned versions for the visibility spike (M0.10). Change them only in a
# dedicated commit, and rerun every minor afterwards.

# kind and the node image. Kubernetes 1.33 is the only minor that Cilium 1.18,
# 1.19 and 1.20 all test, so every minor runs on the same node image. It is
# also the Kubernetes floor (design section 16.3 item 1).
KIND_VERSION=v0.30.0
KIND_NODE_IMAGE=kindest/node:v1.33.4@sha256:25a6018e48dfcaee478f4a59af81157a437f15e6e140bf103f85a2e7cd0cbbf2

# Cilium Helm charts (oci://quay.io/cilium/charts/cilium) and the OCI manifest
# digests that `helm pull` printed for them on 2026-12-01.
CILIUM_18=1.18.17
CILIUM_18_CHART_DIGEST=sha256:46a9b2187941442fd62825f8cbb6597dc6a73c714721a9ff039d0c75ebb64c7f
CILIUM_19=1.19.11
CILIUM_19_CHART_DIGEST=sha256:e9e0e95fa728c3f3b6dcf718bfaa085fe53d6f3d8e5c57154c577c7624b096e6
CILIUM_20=1.20.5
CILIUM_20_CHART_DIGEST=sha256:873a782bf1064b08fbb05f64c4ed50fcb66d6f05f981f817bddd91f038b69935

# Hubble CLI (github.com/cilium/hubble releases) and the sha256 of each archive.
HUBBLE_CLI_VERSION=v1.20.4
HUBBLE_SHA256_DARWIN_ARM64=f84c46cf861804b4269e5cc4b6aaf138c742c5bc09b06e49840fc99b58b72e25
HUBBLE_SHA256_DARWIN_AMD64=c921ac12e36efaaa87c47c48a01c3532ff34520d6c04671971e59d491009b42b
HUBBLE_SHA256_LINUX_AMD64=78ed68bd56d244bf2691ae4ba186d78e87e6814df58573d6de6089d0e5d7ddd8
HUBBLE_SHA256_LINUX_ARM64=cccecf20e204c0bcbb2635c5efc9672fea0e33a58d01f04e94324caddb572250

# Test workload image: agnhost has curl, dig and an HTTP server (netexec) that
# answers 200 on every path. Multi-arch index digest. This is the one agnhost
# pin in M0: M0.09's e2e suites (test/e2e/workload_test.go) use the same
# reference, so change both in one commit.
AGNHOST_IMAGE=registry.k8s.io/e2e-test-images/agnhost:2.66.1@sha256:6e2eef87d0dc77e070a7549bc5fdfa290c0fefe3359eb33c2ad1eda692fe66a4

# The k3s floor host (design section 16.3 item 1), used only by run-k3s.sh
# (T12): single-node k3s on the Kubernetes floor with Cilium 1.18 and Hubble
# Relay, on arm64; by default a Lima VM on the workstation. M0.09's hack/k3s
# sets it up (K3S_VERSION in hack/k3s/k3s.env must equal K3S_FLOOR_VERSION);
# the spike checks these values and never installs or upgrades anything
# there. Its Cilium version is CILIUM_18 above.
K3S_FLOOR_VERSION=v1.33.13+k3s2
K3S_FLOOR_CILIUM_MINOR=18
K3S_FLOOR_NODE_ARCH=arm64
```

`hack/spikes/visibility/kind-config.yaml`:

```yaml
# kind cluster for the visibility spike: no default CNI, so Cilium is the CNI.
# Two workers, so some test traffic crosses nodes.
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
nodes:
- role: control-plane
- role: worker
- role: worker
```

`hack/spikes/visibility/cilium-values.yaml`:

```yaml
# Helm values for the visibility spike. The same file serves Cilium 1.18, 1.19
# and 1.20. Defaults that the spike depends on are set explicitly.
image:
  pullPolicy: IfNotPresent
ipam:
  mode: kubernetes
operator:
  replicas: 1
# Shadow candidates and nmt-visibility rely on this (design section 3).
# exp-a.sh flips it to false in the negative control and back.
enableNonDefaultDenyPolicies: true
policyEnforcementMode: default
hubble:
  enabled: true
  # Room for a whole run in each node's ring buffer (must be 2^n - 1).
  eventBufferCapacity: "65535"
  # Fills ingress_allowed_by and egress_allowed_by on policy verdicts.
  networkPolicyCorrelation:
    enabled: true
  relay:
    enabled: true
```

**Step 3: Write the shared helpers.** Every other script sources this file. Points to notice while reading it:
- `set -euo pipefail` applies to every script that sources it. Two pipelines that could end early (`grep -q`, `head`) are written so a reader that exits early cannot fail the script.
- `http_code` and `dns_status` stop the run when the tool did not run at all (for example a missing pod), so an infrastructure failure is never mistaken for a dropped connection.
- They mostly run inside a command substitution, `"$(http_code ...)"`. Bash clears `set -e` there, and `exit` ends only that subshell, so a plain `die` would let the script carry on and record a false gate failure. `die` therefore also sends TERM to the script itself; a TERM trap turns that into a normal exit, so the EXIT trap still stops the port-forward. Polling loops (`wait_http`, `wait_dns`) end at once with `|| exit 1` instead of polling until their timeout.
- `record_case` and `record_value` are the only writers of results.
- `SPIKE_TARGET` picks the cluster: `kind` (the default) or `k3s`. Only `use_minor`, `node_now`, `hubble_flows` (through `buffer_covers`), `preflight`, `write_env` and `setup_run` look at it, and the `k3s_*` helpers serve T12. `install_hubble` lives here rather than in `cluster.sh`, because a k3s run creates no kind cluster but still needs the pinned Hubble CLI.
- shellcheck checks this file on its own (M0.09-T14's `make shellcheck` lists every `hack/spikes/visibility/*.sh`). Four variables are set here but read only by the scripts that source it: `CILIUM_CHART_DIGEST` by `cluster.sh`, and the flow filters `F_VERDICT`, `F_L7` and `F_DENIED` by the `exp-*.sh` scripts (T4 to T6). shellcheck v0.11.0 reports each as unused (SC2034). The first line therefore turns SC2034 off for the whole file and the next comment line says why, as M0.09's `hack/kind/lib.sh` and `hack/k3s/lib.sh` do. The directive must stay on the first line, before any command, to cover the file. Step 5 runs shellcheck.

`hack/spikes/visibility/lib.sh`:

```bash
# shellcheck shell=bash disable=SC2034
# SC2034 (unused variable) is off for this file: the scripts that source it
# read CILIUM_CHART_DIGEST (cluster.sh) and F_VERDICT, F_L7 and F_DENIED
# (exp-a.sh, exp-b.sh and exp-c.sh).
# lib.sh: shared helpers for the visibility spike (M0.10). Source it from the
# other scripts; do not run it. It works with bash 3.2 (macOS /bin/bash).
#
# Nothing here touches ~/.kube/config: every cluster has its own kubeconfig
# under bin/spike-visibility/, which is git-ignored.

set -euo pipefail

SPIKE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SPIKE_DIR/../../.." && pwd)"
STATE_DIR="$REPO_ROOT/bin/spike-visibility"
# shellcheck source=versions.env
source "$SPIKE_DIR/versions.env"
HUBBLE="$STATE_DIR/hubble-$HUBBLE_CLI_VERSION"
SPIKERENDER="$STATE_DIR/spikerender"

log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }

# die stops the run. Helpers such as http_code mostly run inside a command
# substitution, where exit alone ends only that subshell (bash clears set -e
# there), so die also sends TERM to the script that sourced this file. The
# TERM trap turns that into a normal exit, so the EXIT trap still runs.
SPIKE_PID=$$
trap 'exit 1' TERM
die() {
	log "FATAL: $*"
	kill -TERM "$SPIKE_PID" 2>/dev/null || true
	exit 1
}
need() {
	local c
	for c in "$@"; do
		command -v "$c" >/dev/null 2>&1 || die "missing tool: $c"
	done
}

# SPIKE_TARGET picks the cluster: "kind" (default), a cluster that cluster.sh
# creates per Cilium minor, or "k3s", the k3s floor host that M0.09's hack/k3s
# sets up (run-k3s.sh). For k3s, K3S_KUBECONFIG names the kubeconfig that
# hack/k3s/lib.sh writes, and K3S_CONTEXT overrides its current context.
SPIKE_TARGET="${SPIKE_TARGET:-kind}"
case "$SPIKE_TARGET" in
kind | k3s) ;;
*) die "unknown SPIKE_TARGET '$SPIKE_TARGET' (want kind or k3s)" ;;
esac

# use_minor MINOR selects one Cilium minor and sets MINOR, CILIUM_VERSION,
# CILIUM_CHART_DIGEST, CLUSTER, KCTX, HUBBLE_PORT, RUN_PREFIX and KUBECONFIG.
# On the k3s floor host only its own minor is valid, and k3s_context sets KCTX.
use_minor() {
	case "$1" in
	18) CILIUM_VERSION="$CILIUM_18" CILIUM_CHART_DIGEST="$CILIUM_18_CHART_DIGEST" ;;
	19) CILIUM_VERSION="$CILIUM_19" CILIUM_CHART_DIGEST="$CILIUM_19_CHART_DIGEST" ;;
	20) CILIUM_VERSION="$CILIUM_20" CILIUM_CHART_DIGEST="$CILIUM_20_CHART_DIGEST" ;;
	*) die "unsupported Cilium minor '$1' (want 18, 19 or 20)" ;;
	esac
	MINOR="$1"
	if [[ "$SPIKE_TARGET" == k3s ]]; then
		[[ "$1" == "$K3S_FLOOR_CILIUM_MINOR" ]] || die "the k3s floor host runs Cilium 1.$K3S_FLOOR_CILIUM_MINOR, not 1.$1"
		CLUSTER=k3s
		KCTX="${K3S_CONTEXT:-}"
		HUBBLE_PORT="43$1"
		RUN_PREFIX="k3s-1.$1"
		# Never empty: with an empty KUBECONFIG, kubectl would read ~/.kube/config.
		export KUBECONFIG="${K3S_KUBECONFIG:-$STATE_DIR/k3s-kubeconfig-not-set}"
	else
		CLUSTER="nmt-vis-$1"
		KCTX="kind-$CLUSTER"
		HUBBLE_PORT="42$1"
		RUN_PREFIX="1.$1"
		export KUBECONFIG="$STATE_DIR/kubeconfig-$1"
	fi
}

# k runs kubectl against the selected cluster only.
k() { kubectl --context "$KCTX" "$@"; }

# sha256 FILE prints the file's sha256 in hex.
sha256() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | awk '{print $1}'
	else
		shasum -a 256 "$1" | awk '{print $1}'
	fi
}

# node_now prints the cluster's clock in RFC 3339. Hubble stamps flows with
# node time, so windows use this clock. On kind it is read from the
# control-plane node. The k3s floor host is one node, so every pod shares its
# clock: there it is read in spike-vis/client, and a run needs no SSH to it.
node_now() {
	if [[ "$SPIKE_TARGET" == k3s ]]; then
		k exec -n spike-vis client -- date -u +%Y-%m-%dT%H:%M:%SZ
	else
		docker exec "$CLUSTER-control-plane" date -u +%Y-%m-%dT%H:%M:%SZ
	fi
}

# pod_ip NS POD prints the pod's IP.
pod_ip() { k get pod -n "$1" "$2" -o jsonpath='{.status.podIP}'; }

# http_code NS POD URL prints the HTTP status of one GET from the pod, or 000
# when the connection fails or times out. It stops the run if curl did not run.
http_code() {
	local out
	out="$(k exec -n "$1" "$2" -- curl -s -o /dev/null -w '%{http_code}' --connect-timeout 2 --max-time 4 "$3" 2>/dev/null)" || true
	[[ "$out" =~ ^[0-9]{3}$ ]] || die "curl did not run in $1/$2 (output: '$out')"
	printf '%s' "$out"
}

# dns_status NS POD NAME [SERVER] prints the rcode of one lookup from the pod
# (NOERROR, NXDOMAIN, REFUSED, SERVFAIL) or TIMEOUT. Without SERVER, dig uses
# the pod's resolv.conf. It stops the run if dig did not run.
dns_status() {
	local out st
	out="$(k exec -n "$1" "$2" -- dig +time=2 +tries=1 ${4:+"@$4"} "$3" 2>/dev/null)" || true
	# A here-string, not a pipeline: with pipefail, an early-exiting reader
	# could fail the assignment and stop the script.
	st="$(sed -n 's/.*status: \([A-Z]*\).*/\1/p' <<<"$out")"
	st="${st%%$'\n'*}"
	if [[ -n "$st" ]]; then
		printf '%s' "$st"
	elif [[ "$out" == *"timed out"* || "$out" == *"no servers could be reached"* ]]; then
		printf 'TIMEOUT'
	else
		die "dig did not run in $1/$2 (output: '$out')"
	fi
}

# wait_http NS POD URL WANT TIMEOUT polls until the status is WANT and prints
# the seconds it took. It returns 1 after TIMEOUT seconds.
wait_http() {
	local start=$SECONDS got
	while ((SECONDS - start <= $5)); do
		# Stop polling at once if http_code stopped the run.
		got="$(http_code "$1" "$2" "$3")" || exit 1
		if [[ "$got" == "$4" ]]; then
			printf '%s' "$((SECONDS - start))"
			return 0
		fi
		sleep 1
	done
	return 1
}

# wait_dns NS POD NAME WANT TIMEOUT [SERVER] is wait_http for dns_status.
wait_dns() {
	local start=$SECONDS got
	while ((SECONDS - start <= $5)); do
		got="$(dns_status "$1" "$2" "$3" "${6:-}")" || exit 1
		if [[ "$got" == "$4" ]]; then
			printf '%s' "$((SECONDS - start))"
			return 0
		fi
		sleep 1
	done
	return 1
}

# valid_field KIND NAME NS FIELD prints one field (status, message) of the
# object's Valid condition, or nothing. NS is "-" for a cluster-scoped kind.
valid_field() {
	local path="{.status.conditions[?(@.type==\"Valid\")].$4}"
	if [[ "$3" == "-" ]]; then
		k get "$1" "$2" -o "jsonpath=$path" 2>/dev/null || true
	else
		k get "$1" "$2" -n "$3" -o "jsonpath=$path" 2>/dev/null || true
	fi
}

# wait_valid KIND NAME NS WANT TIMEOUT polls until Valid has status WANT and
# prints the seconds it took. It returns 1 after TIMEOUT seconds.
wait_valid() {
	local start=$SECONDS
	while ((SECONDS - start <= $5)); do
		if [[ "$(valid_field "$1" "$2" "$3" status)" == "$4" ]]; then
			printf '%s' "$((SECONDS - start))"
			return 0
		fi
		sleep 1
	done
	return 1
}

# render_child MP ROLE renders mp/MP.yaml with spikerender and prints the path
# of the JSON file it wrote under $RUN_DIR/rendered.
render_child() {
	local out="$RUN_DIR/rendered/$1-$2.json"
	mkdir -p "$RUN_DIR/rendered"
	"$SPIKERENDER" -role "$2" -minor "$MINOR" "$SPIKE_DIR/mp/$1.yaml" >"$out"
	printf '%s' "$out"
}

# name_of FILE prints metadata.name of a rendered child.
name_of() { jq -r .metadata.name "$1"; }

apply_file() { k apply -f "$1" >/dev/null; }
delete_file() { k delete -f "$1" --ignore-not-found --wait=true >/dev/null; }

# hubble_up port-forwards Hubble Relay to localhost:$HUBBLE_PORT and waits
# until Relay reports every node connected. hubble_down stops the forward.
hubble_up() {
	local nodes start=$SECONDS
	k -n kube-system port-forward svc/hubble-relay "$HUBBLE_PORT:80" >"$RUN_DIR/port-forward.log" 2>&1 &
	HUBBLE_PF_PID=$!
	nodes="$(k get nodes --no-headers | wc -l | tr -d ' ')"
	# grep without -q reads all input, so hubble never gets SIGPIPE.
	until "$HUBBLE" status --server "localhost:$HUBBLE_PORT" 2>/dev/null | grep "Connected Nodes: $nodes/$nodes" >/dev/null; do
		((SECONDS - start < 120)) || die "Hubble Relay did not report $nodes/$nodes nodes within 120s"
		sleep 2
	done
}
hubble_down() {
	if [[ -n "${HUBBLE_PF_PID:-}" ]]; then
		kill "$HUBBLE_PF_PID" 2>/dev/null || true
		HUBBLE_PF_PID=""
	fi
}

# hubble_flows SINCE UNTIL OUT NS... writes the policy-verdict, drop and L7
# events that touch the namespaces to OUT, one GetFlowsResponse JSON per line.
# Events reach Relay a moment late, so it waits 3 seconds first. On the k3s
# floor host it then checks that no flow of the window was lost (buffer_covers).
hubble_flows() {
	local since="$1" until="$2" out="$3" ns
	shift 3
	local args=()
	for ns in "$@"; do
		args+=(--namespace "$ns")
	done
	sleep 3
	"$HUBBLE" observe --server "localhost:$HUBBLE_PORT" --since "$since" --until "$until" \
		--type policy-verdict --type drop --type l7 "${args[@]}" -o jsonpb >"$out"
	if [[ "$SPIKE_TARGET" == k3s ]]; then
		buffer_covers "$since"
	fi
}

# buffer_covers SINCE stops the run when Hubble may have lost flows of the
# window that starts at SINCE: its ring buffer is full and its oldest flow is
# newer than SINCE. Design section 11 makes zero lost events a precondition.
# kind runs size the buffer for a whole run (cilium-values.yaml); the k3s
# floor host keeps M0.09's values, whose buffer is Cilium's default of 4095
# flows and is shared with everything on its one node. With one node, --first 1 is that
# node's oldest flow. Call it after reading the window: the buffer only moves
# forward, so a window covered now was covered when it was read.
buffer_covers() {
	local st cur max oldest
	st="$("$HUBBLE" status --server "localhost:$HUBBLE_PORT" 2>&1)" || die "hubble status failed: $st"
	read -r cur max <<<"$(sed -n 's|^Current/Max Flows: \([0-9,]*\)/\([0-9,]*\).*|\1 \2|p' <<<"$st" | tr -d ,)"
	[[ -n "${cur:-}" && -n "${max:-}" ]] || die "hubble status printed no Current/Max Flows line: $st"
	if ((cur < max)); then
		return 0
	fi
	oldest="$("$HUBBLE" observe --server "localhost:$HUBBLE_PORT" --first 1 -o jsonpb |
		jq -rs '[.[] | select(.flow != null) | .flow.time] | first // ""')"
	[[ -n "$oldest" ]] || die "Hubble's buffer is full but --first 1 returned no flow"
	jq -en --arg o "$oldest" --arg s "$1" \
		'($o | sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601) <= ($s | fromdateiso8601)' >/dev/null ||
		die "Hubble's ring buffer ($max flows) no longer reaches back to $1 (oldest flow $oldest): flows of the window were lost"
}

# count FILE FILTER prints how many flows in a hubble_flows file match the jq
# FILTER, which is evaluated with the flow as input.
count() { jq -s "[.[] | select(.flow != null) | .flow | select($2)] | length" "$1"; }

# distinct FILE FILTER EXPR prints, as a JSON array, the distinct values of
# EXPR over the flows that match FILTER.
distinct() { jq -cs "[.[] | select(.flow != null) | .flow | select($2) | $3] | unique" "$1"; }

# Common flow filters (jq, the flow is the input).
F_VERDICT='.event_type.type == 5'
F_L7='.event_type.type == 129'
F_DENIED='(.verdict == "DROPPED" and (.event_type.type == 5 or .drop_reason_desc == "POLICY_DENIED" or .drop_reason_desc == "POLICY_DENY"))'

# record_case ID GROUP KIND EXPECTED OBSERVED PASS appends one case to
# $RUN_DIR/cases.jsonl. KIND is gate or control (both decide a verdict) or
# record (informational; PASS is null). PASS is true, false or null.
record_case() {
	jq -cn --arg id "$1" --arg group "$2" --arg kind "$3" --arg expected "$4" \
		--arg observed "$5" --argjson pass "$6" \
		'{id: $id, group: $group, kind: $kind, expected: $expected, observed: $observed, pass: $pass}' \
		>>"$RUN_DIR/cases.jsonl"
	log "case $1 [$3]: pass=$6 expected='$4' observed='$5'"
}

# record_value KEY JSON appends one recorded fact to $RUN_DIR/recorded.jsonl.
record_value() {
	jq -cn --arg key "$1" --argjson value "$2" '{key: $key, value: $value}' >>"$RUN_DIR/recorded.jsonl"
	log "recorded $1 = $2"
}

# is A B prints true when A equals B, else false.
is() { if [[ "$1" == "$2" ]]; then echo true; else echo false; fi; }

# positive N prints true when the integer N is greater than 0, else false.
positive() { if (($1 > 0)); then echo true; else echo false; fi; }

# set_ndd true|false sets cilium-config enable-non-default-deny-policies and
# restarts the agents, which read it only at start.
set_ndd() {
	k -n kube-system patch configmap cilium-config --type merge \
		-p "{\"data\":{\"enable-non-default-deny-policies\":\"$1\"}}" >/dev/null
	k -n kube-system rollout restart ds/cilium >/dev/null
	k -n kube-system rollout status ds/cilium --timeout=10m >/dev/null
}

SPIKE_NAMESPACES="spike-vis spike-peer spike-shadow spike-probe"

# clean_policies deletes every CNP in the spike namespaces and every rendered
# CCNP, so each experiment starts from no policy.
clean_policies() {
	local ns
	for ns in $SPIKE_NAMESPACES; do
		k delete cnp --all -n "$ns" --wait=true >/dev/null || die "could not delete the CNPs in $ns"
	done
	k delete ccnp -l app.kubernetes.io/managed-by=nomothetes --ignore-not-found --wait=true >/dev/null
}

# wait_cep NS POD waits until the pod's CiliumEndpoint has an identity.
wait_cep() {
	local start=$SECONDS
	until [[ -n "$(k get cep -n "$1" "$2" -o jsonpath='{.status.identity.id}' 2>/dev/null || true)" ]]; do
		((SECONDS - start < 120)) || die "no CiliumEndpoint identity for $1/$2 after 120s"
		sleep 2
	done
}

# workloads_up applies workloads.yaml and waits until every pod is Ready and
# has a CiliumEndpoint identity.
workloads_up() {
	local ns pod
	sed "s|AGNHOST_IMAGE|$AGNHOST_IMAGE|g" "$SPIKE_DIR/workloads.yaml" | k apply -f - >/dev/null
	for ns in $SPIKE_NAMESPACES; do
		k wait --for=condition=Ready pod --all -n "$ns" --timeout=5m >/dev/null
		for pod in $(k get pods -n "$ns" -o jsonpath='{.items[*].metadata.name}'); do
			wait_cep "$ns" "$pod"
		done
	done
}

# cilium_image prints the image of the cilium-agent container.
cilium_image() {
	k -n kube-system get ds cilium -o json |
		jq -r '.spec.template.spec.containers[] | select(.name == "cilium-agent") | .image'
}

# ndd_value prints cilium-config's enable-non-default-deny-policies, or nothing.
ndd_value() {
	k -n kube-system get configmap cilium-config -o json |
		jq -r '.data["enable-non-default-deny-policies"] // ""'
}

# preflight stops the run unless the cluster is in the state every experiment
# assumes. It restores enable-non-default-deny-policies after an aborted run.
preflight() {
	local img ndd ip
	img="$(cilium_image)"
	[[ "$img" == *":v$CILIUM_VERSION@"* || "$img" == *":v$CILIUM_VERSION" ]] ||
		die "cluster runs $img, not Cilium $CILIUM_VERSION"
	ndd="$(ndd_value)"
	if [[ "$ndd" != "true" ]]; then
		log "enable-non-default-deny-policies is '$ndd'; restoring true (an earlier run was aborted)"
		set_ndd true
	fi
	k exec -n spike-vis client -- sh -c 'command -v curl && command -v dig' >/dev/null ||
		die "the agnhost image has no curl or dig"
	for ip in "$(pod_ip spike-vis server)" "$(pod_ip spike-peer peer-server)" \
		"$(pod_ip spike-shadow api)" "$(pod_ip spike-probe target-x)" \
		"$(pod_ip spike-probe target-y)" "$(pod_ip spike-probe target-none)"; do
		wait_http spike-vis client "http://$ip:8080/" 200 60 >/dev/null || die "no HTTP answer from $ip:8080"
	done
	wait_http spike-vis client "http://$(pod_ip spike-shadow api):9090/" 200 60 >/dev/null ||
		die "no HTTP answer from api:9090"
	if [[ "$SPIKE_TARGET" == k3s ]]; then
		[[ "$(node_now)" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] ||
			die "cannot read the clock in spike-vis/client"
	fi
}

# install_hubble downloads the pinned Hubble CLI once and checks its sha256.
install_hubble() {
	[[ -x "$HUBBLE" ]] && return 0
	local os arch want tmp
	os="$(uname -s | tr '[:upper:]' '[:lower:]')"
	case "$(uname -m)" in
	x86_64 | amd64) arch=amd64 ;;
	arm64 | aarch64) arch=arm64 ;;
	*) die "no pinned Hubble CLI for $(uname -m)" ;;
	esac
	case "$os-$arch" in
	darwin-arm64) want="$HUBBLE_SHA256_DARWIN_ARM64" ;;
	darwin-amd64) want="$HUBBLE_SHA256_DARWIN_AMD64" ;;
	linux-amd64) want="$HUBBLE_SHA256_LINUX_AMD64" ;;
	linux-arm64) want="$HUBBLE_SHA256_LINUX_ARM64" ;;
	*) die "no pinned Hubble CLI for $os-$arch" ;;
	esac
	mkdir -p "$STATE_DIR"
	tmp="$(mktemp -d)"
	curl -sSfL -o "$tmp/hubble.tgz" \
		"https://github.com/cilium/hubble/releases/download/$HUBBLE_CLI_VERSION/hubble-$os-$arch.tar.gz"
	[[ "$(sha256 "$tmp/hubble.tgz")" == "$want" ]] || die "Hubble CLI archive checksum mismatch"
	tar -xzf "$tmp/hubble.tgz" -C "$tmp" hubble
	install -m 0755 "$tmp/hubble" "$HUBBLE"
	rm -rf "$tmp"
}

# k3s_context checks that K3S_KUBECONFIG names a kubeconfig file and sets
# KCTX to K3S_CONTEXT or, by default, that file's current context.
k3s_context() {
	[[ -n "${K3S_KUBECONFIG:-}" && -f "$K3S_KUBECONFIG" ]] ||
		die "set K3S_KUBECONFIG to the k3s floor host kubeconfig that M0.09's hack/k3s/lib.sh writes"
	KCTX="${K3S_CONTEXT:-$(kubectl config current-context 2>/dev/null || true)}"
	[[ -n "$KCTX" ]] || die "$K3S_KUBECONFIG has no current context; set K3S_CONTEXT"
}

# k3s_checks stops a k3s floor host run unless the cluster is the floor cluster
# that versions.env describes and nothing else on it can be disturbed: A3
# turns enable-non-default-deny-policies off for the whole cluster, so no
# other CNP or CCNP may rely on it; clean_policies deletes every CCNP
# labelled managed-by=nomothetes, so only the spike's own may exist; and
# Nomothetes' VAPs would deny the spike's rendered children. Nomothetes' CRDs
# may stay after an uninstall (helm.sh/resource-policy: keep), so it looks for
# its VAPs and Deployments instead. It changes nothing.
k3s_checks() {
	local gv arch found cfg got want
	gv="$(k version -o json | jq -r .serverVersion.gitVersion)"
	[[ "$gv" == "$K3S_FLOOR_VERSION" ]] || die "the k3s floor host runs Kubernetes $gv, not $K3S_FLOOR_VERSION (versions.env)"
	arch="$(k get nodes -o json | jq -c '[.items[].status.nodeInfo.architecture]')"
	[[ "$arch" == "[\"$K3S_FLOOR_NODE_ARCH\"]" ]] || die "want one $K3S_FLOOR_NODE_ARCH node; the k3s floor host's nodes are $arch"
	found="$(k get validatingadmissionpolicies -o json |
		jq -r '[.items[].metadata.name | select(startswith("nomothetes")) | " vap/\(.)"] | join("")')"
	found="$found$(k get deployments -A -o json |
		jq -r '[.items[] | select(.metadata.name | startswith("nomothetes")) | " deployment/\(.metadata.namespace)/\(.metadata.name)"] | join("")')"
	[[ -z "$found" ]] || die "Nomothetes is installed on the k3s floor host:$found; rebuild the floor host or uninstall it first"
	found="$(k get cnp,ccnp -A -o json | jq -r --arg spike "$SPIKE_NAMESPACES" '
		($spike | split(" ")) as $ns
		| [.items[]
		| (.metadata.namespace // "") as $n
		| select(any($ns[]; . == $n) | not)
		| select(.metadata.name != "probe-cluster-nmt-probe")
		| select(([.spec, (.specs // [])[]] | map(select(. != null))
				| any(.[]; .enableDefaultDeny.ingress == false or .enableDefaultDeny.egress == false))
			or (.kind == "CiliumClusterwideNetworkPolicy"
				and (.metadata.labels["app.kubernetes.io/managed-by"] // "") == "nomothetes"))
		| " \(.kind)/\(if $n == "" then "-" else $n end)/\(.metadata.name)"] | join("")')"
	[[ -z "$found" ]] || die "policies outside the spike that A3 or clean_policies would change:$found"
	cfg="$(k -n kube-system get configmap cilium-config -o json)"
	got="$(jq -c '.data | {"enable-policy", "enable-hubble", "hubble-network-policy-correlation-enabled", "enable-l7-proxy"}' <<<"$cfg")"
	want='{"enable-policy":"default","enable-hubble":"true","hubble-network-policy-correlation-enabled":"true","enable-l7-proxy":"true"}'
	[[ "$got" == "$want" ]] || die "the k3s floor host's cilium-config has $got; the spike needs $want"
	k -n kube-system rollout status ds/cilium --timeout=5m >/dev/null || die "the cilium DaemonSet is not ready"
	k -n kube-system rollout status deploy/cilium-operator --timeout=5m >/dev/null || die "cilium-operator is not ready"
	k -n kube-system rollout status deploy/hubble-relay --timeout=5m >/dev/null ||
		die "Hubble Relay is not ready (the k3s floor host needs hubble.relay.enabled=true)"
	k -n kube-system rollout status deploy/coredns --timeout=5m >/dev/null || die "CoreDNS is not ready"
}

# k3s_clean leaves the k3s floor host as the spike found it: it deletes the
# spike namespaces (with every spike pod and CNP) and the spike's CCNP, and
# makes sure enable-non-default-deny-policies is true.
k3s_clean() {
	local ns ndd
	for ns in $SPIKE_NAMESPACES; do
		k delete namespace "$ns" --ignore-not-found --wait=true >/dev/null
	done
	k delete ccnp probe-cluster-nmt-probe --ignore-not-found --wait=true >/dev/null
	ndd="$(ndd_value)"
	if [[ "$ndd" != "true" ]]; then
		log "enable-non-default-deny-policies is '$ndd'; restoring true"
		set_ndd true
	fi
	log "the k3s floor host is clean: spike namespaces deleted, enable-non-default-deny-policies=true"
}

# write_env records the versions and the cluster this run used in
# $RUN_DIR/env.json. On the k3s floor host, kind and nodeImage are null.
write_env() {
	[[ -f "$RUN_DIR/env.json" ]] && return 0
	local kindv="" image="" nodes
	if [[ "$SPIKE_TARGET" == kind ]]; then
		kindv="$(kind version | awk '{print $2}')"
		image="$KIND_NODE_IMAGE"
	fi
	nodes="$(k get nodes -o json | jq -c '[.items[].status.nodeInfo | {architecture, kernelVersion}]')"
	jq -n --arg target "$SPIKE_TARGET" --arg cilium "$CILIUM_VERSION" --argjson minor "$MINOR" \
		--arg kubernetes "$(k version -o json | jq -r .serverVersion.gitVersion)" \
		--arg kind "$kindv" --arg nodeImage "$image" --argjson nodes "$nodes" \
		--arg ciliumImage "$(cilium_image)" \
		--arg hubbleCLI "$HUBBLE_CLI_VERSION" --arg agnhost "$AGNHOST_IMAGE" \
		--arg date "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
		'{target: $target, cilium: $cilium, ciliumMinor: $minor, kubernetes: $kubernetes,
		  kind: (if $kind == "" then null else $kind end),
		  nodeImage: (if $nodeImage == "" then null else $nodeImage end),
		  nodes: ($nodes | length), nodeArch: ($nodes | map(.architecture) | unique | join(",")),
		  kernel: ($nodes | map(.kernelVersion) | unique | join(",")), ciliumImage: $ciliumImage,
		  hubbleCLI: $hubbleCLI, agnhost: $agnhost, date: $date}' >"$RUN_DIR/env.json"
}

# setup_run MINOR prepares an experiment: selects the minor, checks the
# cluster (on the k3s floor host with k3s_checks, before it changes anything),
# creates $RUN_DIR (unless set), builds spikerender, applies the workloads,
# deletes leftover policies, runs the preflight checks and starts the Hubble
# port-forward, which stops when the script exits.
setup_run() {
	use_minor "$1"
	if [[ "$SPIKE_TARGET" == k3s ]]; then
		need kubectl jq go curl tar
		k3s_context
		install_hubble
	else
		need kubectl kind docker jq go
		[[ -f "$KUBECONFIG" ]] || die "no cluster for Cilium 1.$MINOR; run: $SPIKE_DIR/cluster.sh up $MINOR"
		[[ -x "$HUBBLE" ]] || die "no Hubble CLI at $HUBBLE; run: $SPIKE_DIR/cluster.sh up $MINOR"
	fi
	RUN_DIR="${RUN_DIR:-$STATE_DIR/runs/$RUN_PREFIX-$(date -u +%Y%m%dT%H%M%SZ)}"
	export RUN_DIR
	mkdir -p "$RUN_DIR"
	(cd "$REPO_ROOT" && GOTOOLCHAIN=auto go build -o "$SPIKERENDER" ./hack/spikes/visibility/spikerender)
	if [[ "$SPIKE_TARGET" == k3s ]]; then
		k3s_checks
	fi
	workloads_up
	clean_policies
	preflight
	write_env
	trap hubble_down EXIT
	hubble_up
	log "run directory: $RUN_DIR"
}
```

**Step 4: Write the cluster script.**

`hack/spikes/visibility/cluster.sh`:

```bash
#!/usr/bin/env bash
# cluster.sh up|down MINOR: create or delete the kind cluster for one Cilium
# minor (18, 19 or 20), with Hubble Relay, and install the pinned Hubble CLI
# (install_hubble in lib.sh). The kubeconfig goes to
# bin/spike-visibility/kubeconfig-MINOR. It never touches the k3s floor host.
source "$(dirname "$0")/lib.sh"

usage() { die "usage: $0 up|down 18|19|20"; }

# fetch_chart prints the path of the pinned Cilium chart, pulling it once and
# checking the OCI manifest digest that helm prints.
fetch_chart() {
	local dir="$STATE_DIR/charts" out digest tgz
	tgz="$dir/cilium-$CILIUM_VERSION.tgz"
	mkdir -p "$dir"
	if [[ ! -f "$tgz" || "$(cat "$tgz.digest" 2>/dev/null)" != "$CILIUM_CHART_DIGEST" ]]; then
		rm -f "$tgz" "$tgz.digest"
		out="$(helm pull oci://quay.io/cilium/charts/cilium --version "$CILIUM_VERSION" -d "$dir" 2>&1)" ||
			die "helm pull failed: $out"
		digest="$(sed -n 's/^Digest: //p' <<<"$out")"
		if [[ "$digest" != "$CILIUM_CHART_DIGEST" ]]; then
			rm -f "$tgz"
			die "chart $CILIUM_VERSION has digest '$digest', want $CILIUM_CHART_DIGEST"
		fi
		printf '%s' "$digest" >"$tgz.digest"
	fi
	printf '%s' "$tgz"
}

cluster_up() {
	local chart
	mkdir -p "$STATE_DIR"
	[[ "$(kind version | awk '{print $2}')" == "$KIND_VERSION" ]] ||
		die "kind $KIND_VERSION is required (found: $(kind version))"
	if kind get clusters 2>/dev/null | grep -x "$CLUSTER" >/dev/null; then
		die "cluster $CLUSTER already exists; run: $0 down $MINOR"
	fi
	chart="$(fetch_chart)"
	install_hubble
	kind create cluster --name "$CLUSTER" --image "$KIND_NODE_IMAGE" \
		--config "$SPIKE_DIR/kind-config.yaml" --kubeconfig "$KUBECONFIG"
	helm install cilium "$chart" --kube-context "$KCTX" -n kube-system -f "$SPIKE_DIR/cilium-values.yaml"
	k -n kube-system rollout status ds/cilium --timeout=10m
	k -n kube-system rollout status ds/cilium-envoy --timeout=5m
	k -n kube-system rollout status deploy/cilium-operator --timeout=5m
	k -n kube-system rollout status deploy/hubble-relay --timeout=5m
	k -n kube-system rollout status deploy/coredns --timeout=5m
	k wait --for=condition=Ready nodes --all --timeout=5m >/dev/null
	log "cluster $CLUSTER is ready: Cilium $CILIUM_VERSION; KUBECONFIG=$KUBECONFIG"
}

cluster_down() {
	kind delete cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG"
	rm -f "$KUBECONFIG"
}

[[ $# -eq 2 ]] || usage
[[ "$SPIKE_TARGET" == kind ]] || die "cluster.sh manages kind clusters only; M0.09's hack/k3s sets up the k3s floor host"
use_minor "$2"
need kind kubectl helm docker jq curl tar
case "$1" in
up) cluster_up ;;
down) cluster_down ;;
*) usage ;;
esac
```

```bash
chmod +x hack/spikes/visibility/cluster.sh
```

**Step 5: Check the syntax with the oldest bash the scripts support, then run shellcheck.**

```bash
for f in hack/spikes/visibility/lib.sh hack/spikes/visibility/cluster.sh; do /bin/bash -n "$f" && echo "$f ok"; done
```

Expected:

```text
hack/spikes/visibility/lib.sh ok
hack/spikes/visibility/cluster.sh ok
```

On Linux `/bin/bash` is bash 4 or 5; on macOS it is 3.2. Either is fine.

Then shellcheck. M0.09 pins v0.11.0: its `make shellcheck` (M0.09-T14) installs it as `bin/shellcheck-v0.11.0` and runs it in CI on every `hack/spikes/visibility/*.sh`, with the options below. The command uses that binary if it is there (M0.09-T14 merged first), otherwise the `shellcheck` on your `PATH`:

```bash
SC=bin/shellcheck-v0.11.0; [ -x "$SC" ] || SC=shellcheck
"$SC" --version | sed -n 2p
"$SC" --external-sources --source-path=SCRIPTDIR hack/spikes/visibility/lib.sh hack/spikes/visibility/cluster.sh; echo "exit=$?"
```

Expected:

```text
version: 0.11.0
exit=0
```

Without the directive on `lib.sh`'s first line, v0.11.0 reports SC2034 for `CILIUM_CHART_DIGEST`, `F_VERDICT`, `F_L7` and `F_DENIED` and ends with `exit=1` (seen on 2026-12-03). Fix any other finding in the code. As in M0.09-T14, a directive is only for a finding that is wrong for the script, with the reason on the next comment line. Another shellcheck version may report other findings; v0.11.0 decides. If the second command prints `shellcheck: command not found`, skip the check: T11 step 1 runs it again, and M0.09-T14 runs it in CI.

**Step 6: Check the helpers offline.**

```bash
bash -c 'source hack/spikes/visibility/lib.sh; use_minor 20; echo "$CLUSTER $KCTX $HUBBLE_PORT $CILIUM_VERSION ${KUBECONFIG#"$PWD/"}"; is a a; is a b; positive 3; positive 0'
bash -c 'source hack/spikes/visibility/lib.sh; use_minor 21'; echo "exit=$?"
```

Expected (the timestamp differs):

```text
nmt-vis-20 kind-nmt-vis-20 4220 1.20.5 bin/spike-visibility/kubeconfig-20
true
false
true
false
10:00:00 FATAL: unsupported Cilium minor '21' (want 18, 19 or 20)
exit=1
```

Then the k3s floor host target, which T12 uses. None of these commands reaches a cluster or a VM:

```bash
SPIKE_TARGET=k3s K3S_KUBECONFIG=/nonexistent/k3s.yaml bash -c 'source hack/spikes/visibility/lib.sh; use_minor 18; echo "$CLUSTER $HUBBLE_PORT $RUN_PREFIX $CILIUM_VERSION $KUBECONFIG"'
SPIKE_TARGET=k3s bash -c 'source hack/spikes/visibility/lib.sh; use_minor 18; echo "${KUBECONFIG#"$PWD/"}"'
SPIKE_TARGET=k3s bash -c 'source hack/spikes/visibility/lib.sh; use_minor 20'; echo "exit=$?"
SPIKE_TARGET=k3s bash -c 'source hack/spikes/visibility/lib.sh; use_minor 18; k3s_context'; echo "exit=$?"
SPIKE_TARGET=minikube bash -c 'source hack/spikes/visibility/lib.sh'; echo "exit=$?"
SPIKE_TARGET=k3s hack/spikes/visibility/cluster.sh up 18; echo "exit=$?"
```

Expected (the timestamps differ). The second line shows that an unset `K3S_KUBECONFIG` never leaves `KUBECONFIG` empty, so kubectl cannot fall back to `~/.kube/config`:

```text
k3s 4318 k3s-1.18 1.18.17 /nonexistent/k3s.yaml
bin/spike-visibility/k3s-kubeconfig-not-set
10:00:00 FATAL: the k3s floor host runs Cilium 1.18, not 1.20
exit=1
10:00:00 FATAL: set K3S_KUBECONFIG to the k3s floor host kubeconfig that M0.09's hack/k3s/lib.sh writes
exit=1
10:00:00 FATAL: unknown SPIKE_TARGET 'minikube' (want kind or k3s)
exit=1
10:00:00 FATAL: cluster.sh manages kind clusters only; M0.09's hack/k3s sets up the k3s floor host
exit=1
```

Last, `buffer_covers`, with a stand-in for the Hubble CLI whose buffer is full (unless `STUB_CUR` says otherwise) and whose oldest flow is at 10:00:30.25:

```bash
mkdir -p bin/spike-visibility/stub
cat >bin/spike-visibility/stub/hubble <<'EOF'
#!/bin/sh
# Stand-in for the Hubble CLI (M0.10-T1 step 6).
case "$1" in
status) echo "Current/Max Flows: ${STUB_CUR:-4,095}/4,095 (100.00%)" ;;
observe) echo '{"flow":{"time":"2026-12-03T10:00:30.250Z"}}' ;;
esac
EOF
chmod +x bin/spike-visibility/stub/hubble
bash -c 'source hack/spikes/visibility/lib.sh; HUBBLE=bin/spike-visibility/stub/hubble HUBBLE_PORT=1; buffer_covers 2026-12-03T10:00:31Z && echo covered'
STUB_CUR=12 bash -c 'source hack/spikes/visibility/lib.sh; HUBBLE=bin/spike-visibility/stub/hubble HUBBLE_PORT=1; buffer_covers 2026-12-03T10:00:29Z && echo covered'
bash -c 'source hack/spikes/visibility/lib.sh; HUBBLE=bin/spike-visibility/stub/hubble HUBBLE_PORT=1; buffer_covers 2026-12-03T10:00:29Z && echo covered'; echo "exit=$?"
```

Expected: the window from 10:00:31 is covered; a buffer that is not full covers any window; a full buffer whose oldest flow is newer than the window's start stops the run:

```text
covered
covered
10:00:00 FATAL: Hubble's ring buffer (4095 flows) no longer reaches back to 2026-12-03T10:00:29Z (oldest flow 2026-12-03T10:00:30.250Z): flows of the window were lost
exit=1
```

**Step 7: Bring up the Cilium 1.20 cluster.** Docker must be running with at least 4 CPUs and 8 GB of memory. The first run pulls the node image, the chart, the Hubble CLI and the Cilium images; allow 15 minutes. Later runs take about 5.

```bash
hack/spikes/visibility/cluster.sh up 20
```

Expected: kind's progress lines, `NAME: cilium ... STATUS: deployed`, five `successfully rolled out` lines, and last:

```text
10:12:00 cluster nmt-vis-20 is ready: Cilium 1.20.5; KUBECONFIG=<repo>/bin/spike-visibility/kubeconfig-20
```

If `helm pull` reports another digest, stop: the chart behind the tag changed. Do not edit the pinned digest without the owner's agreement.

**Step 8: Observe the configuration the experiments depend on.**

```bash
export KUBECONFIG=$PWD/bin/spike-visibility/kubeconfig-20
kubectl --context kind-nmt-vis-20 -n kube-system get configmap cilium-config -o json |
  jq -c '.data | {"enable-non-default-deny-policies", "enable-policy", "enable-hubble", "hubble-network-policy-correlation-enabled", "enable-l7-proxy"}'
kubectl --context kind-nmt-vis-20 -n kube-system port-forward svc/hubble-relay 4220:80 >/dev/null 2>&1 &
sleep 3
bin/spike-visibility/hubble-v1.20.4 status --server localhost:4220
kill %1
```

Expected:

```text
{"enable-non-default-deny-policies":"true","enable-policy":"default","enable-hubble":"true","hubble-network-policy-correlation-enabled":"true","enable-l7-proxy":"true"}
Healthcheck (via localhost:4220): Ok
Current/Max Flows: ...
Flows/s: ...
Connected Nodes: 3/3
```

Leave the cluster running for T2 to T6.

**Step 9: Commit.**

```bash
git add hack/spikes/visibility/versions.env hack/spikes/visibility/kind-config.yaml hack/spikes/visibility/cilium-values.yaml hack/spikes/visibility/lib.sh hack/spikes/visibility/cluster.sh
git commit -F - <<'EOF'
chore(spike): add the visibility spike cluster script and helpers

Pin kind v0.30.0 with the Kubernetes 1.33.4 node image (the Kubernetes
floor), the Cilium 1.18.17, 1.19.11 and 1.20.5 charts by digest, Hubble
CLI v1.20.4 by sha256 and agnhost 2.66.1 by digest. cluster.sh creates
one kind cluster per Cilium minor with Hubble Relay and its own
kubeconfig. lib.sh also knows the k3s floor host as a second target
that it checks but never installs, and guards its Hubble windows
against a full ring buffer. It turns off shellcheck's SC2034 for the
variables that only the scripts sourcing it read.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.10-T2: Workloads and preflight

**Files:**
- Create: `hack/spikes/visibility/workloads.yaml`

**Step 1: Write the workloads.** `lib.sh` replaces `AGNHOST_IMAGE` with the pinned image, so the digest lives in one place.

`hack/spikes/visibility/workloads.yaml`:

```yaml
# Test workloads for the visibility spike. lib.sh replaces AGNHOST_IMAGE with
# the pinned image from versions.env. Plain Pods keep the names fixed.
apiVersion: v1
kind: Namespace
metadata:
  name: spike-vis
---
apiVersion: v1
kind: Namespace
metadata:
  name: spike-peer
---
apiVersion: v1
kind: Namespace
metadata:
  name: spike-shadow
---
apiVersion: v1
kind: Namespace
metadata:
  name: spike-probe
---
# Experiment A: nmt-visibility in spike-vis; spike-peer has no policy.
apiVersion: v1
kind: Pod
metadata:
  name: client
  namespace: spike-vis
  labels:
    app: client
spec:
  containers:
  - name: agnhost
    image: AGNHOST_IMAGE
    args: ["pause"]
---
apiVersion: v1
kind: Pod
metadata:
  name: server
  namespace: spike-vis
  labels:
    app: server
spec:
  containers:
  - name: agnhost
    image: AGNHOST_IMAGE
    args: ["netexec", "--http-port=8080", "--udp-port=-1"]
---
apiVersion: v1
kind: Pod
metadata:
  name: peer-client
  namespace: spike-peer
  labels:
    app: peer-client
spec:
  containers:
  - name: agnhost
    image: AGNHOST_IMAGE
    args: ["pause"]
---
apiVersion: v1
kind: Pod
metadata:
  name: peer-server
  namespace: spike-peer
  labels:
    app: peer-server
spec:
  containers:
  - name: agnhost
    image: AGNHOST_IMAGE
    args: ["netexec", "--http-port=8080", "--udp-port=-1"]
---
# Experiment B: shadow semantics. api serves HTTP on 8080 (the port the L7
# rules cover) and on 9090 (a port no rule names, used as a sentinel).
apiVersion: v1
kind: Pod
metadata:
  name: api
  namespace: spike-shadow
  labels:
    app: api
spec:
  containers:
  - name: agnhost
    image: AGNHOST_IMAGE
    args: ["netexec", "--http-port=8080", "--udp-port=-1"]
  - name: agnhost-alt
    image: AGNHOST_IMAGE
    args: ["netexec", "--http-port=9090", "--udp-port=-1"]
---
apiVersion: v1
kind: Pod
metadata:
  name: client-a
  namespace: spike-shadow
  labels:
    app: client-a
spec:
  containers:
  - name: agnhost
    image: AGNHOST_IMAGE
    args: ["pause"]
---
apiVersion: v1
kind: Pod
metadata:
  name: client-b
  namespace: spike-shadow
  labels:
    app: client-b
spec:
  containers:
  - name: agnhost
    image: AGNHOST_IMAGE
    args: ["pause"]
---
apiVersion: v1
kind: Pod
metadata:
  name: dns-client
  namespace: spike-shadow
  labels:
    app: dns-client
spec:
  containers:
  - name: agnhost
    image: AGNHOST_IMAGE
    args: ["pause"]
---
# Experiment C: the probe selector. The three targets cover the three states
# of the probe key: the In value, another value, and absent.
apiVersion: v1
kind: Pod
metadata:
  name: target-x
  namespace: spike-probe
  labels:
    app: target
    policy.nomothetes.io/probe: x
spec:
  containers:
  - name: agnhost
    image: AGNHOST_IMAGE
    args: ["netexec", "--http-port=8080", "--udp-port=-1"]
---
apiVersion: v1
kind: Pod
metadata:
  name: target-y
  namespace: spike-probe
  labels:
    app: target
    policy.nomothetes.io/probe: y
spec:
  containers:
  - name: agnhost
    image: AGNHOST_IMAGE
    args: ["netexec", "--http-port=8080", "--udp-port=-1"]
---
apiVersion: v1
kind: Pod
metadata:
  name: target-none
  namespace: spike-probe
  labels:
    app: target
spec:
  containers:
  - name: agnhost
    image: AGNHOST_IMAGE
    args: ["netexec", "--http-port=8080", "--udp-port=-1"]
---
apiVersion: v1
kind: Pod
metadata:
  name: probe-client
  namespace: spike-probe
  labels:
    app: probe-client
spec:
  containers:
  - name: agnhost
    image: AGNHOST_IMAGE
    args: ["pause"]
```

**Step 2: Apply them and run the preflight checks.**

```bash
bash -c 'source hack/spikes/visibility/lib.sh; use_minor 20; workloads_up; clean_policies; preflight; echo preflight-ok'
```

Expected: `preflight-ok` and no `FATAL` line. The first apply pulls agnhost; allow 2 minutes.

**Step 3: Observe the probe key in the identities.** Experiment C is meaningless if Cilium's identity-label filter drops `policy.nomothetes.io/probe`. The default filter only drops keys matching `io.kubernetes`, `kubernetes.io`, `k8s.io` and a few others, so the key should stay.

```bash
export KUBECONFIG=$PWD/bin/spike-visibility/kubeconfig-20
for p in target-x target-y target-none; do
  kubectl --context kind-nmt-vis-20 get cep -n spike-probe "$p" -o json | jq -c '[.status.identity.labels[] | select(contains("probe") or startswith("k8s:app="))]'
done
```

Expected:

```text
["k8s:app=target","k8s:policy.nomothetes.io/probe=x"]
["k8s:app=target","k8s:policy.nomothetes.io/probe=y"]
["k8s:app=target"]
```

If the probe key is missing, carry on: C0 will fail as a control, the probe verdict will be false for this minor, and decision D10 applies. Write the observation down for RESULTS.md.

**Step 4: Commit.**

```bash
git add hack/spikes/visibility/workloads.yaml
git commit -F - <<'EOF'
chore(spike): add the visibility spike workloads

Four namespaces with agnhost clients and servers: spike-vis and
spike-peer for the visibility candidate, spike-shadow for shadow
semantics, spike-probe with the three states of the probe key.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.10-T3: Render spike children with internal/render

`spikerender` is spike tooling. It runs `render.Render` exactly as the operator will, so the cluster sees the real candidate and probe content, then prints one child as JSON without ownerReferences.

**Files:**
- Create: `hack/spikes/visibility/spikerender/main.go`
- Create: `hack/spikes/visibility/mp/a-visibility.yaml`, `b1-widen.yaml`, `b2-l7-update.yaml`, `b3-l4-reduced.yaml`, `b4-overlap.yaml`, `b5-l3-only.yaml`, `b6-dns-star.yaml`, `c2-probe-valid.yaml`, `c3-probe-invalid.yaml`, `c4-probe-ccnp.yaml`
- Create: `hack/spikes/visibility/policies/a2-server-allow-client.yaml`, `a2-client-allow-server.yaml`, `b1-api-allow-a.yaml`, `b2-api-http-public.yaml`, `b6-dns-client-egress.yaml`, `b7-verbatim-l7.yaml`, `c1-probe-control.yaml`

**Step 1: Write the command.**

`hack/spikes/visibility/spikerender/main.go`:

```go
// Command spikerender prints, as JSON, one child that internal/render produces
// for a ManagedPolicy or ClusterManagedPolicy file. The visibility spike (M0.10)
// uses it so the cluster sees exactly what the operator would write.
//
// It is spike tooling, not product code. It sets a fixed owner uid, so names
// and spec.log.value are the same on every run, and it removes the
// ownerReferences: the spike cluster has no ManagedPolicy objects, and the
// garbage collector deletes a child whose owner does not exist.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"k8s.io/apimachinery/pkg/types"

	"github.com/nomothetes/nomothetes/internal/manifest"
	"github.com/nomothetes/nomothetes/internal/render"
)

// spikeUID stands in for the owner uid. Candidates get spec.log.value
// "nmt:c:5917e000".
const spikeUID = types.UID("5917e000-0000-4000-8000-000000000010")

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "spikerender:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("spikerender", flag.ContinueOnError)
	role := fs.String("role", "candidate", "child to print: primary, candidate or probe")
	minor := fs.Int("minor", 0, "Cilium minor: 18, 19 or 20")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: spikerender -role primary|candidate|probe -minor N FILE")
	}
	docs, err := manifest.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	if len(docs) != 1 || docs[0].Err != nil || docs[0].Policy == nil {
		return fmt.Errorf("%s: want exactly one valid ManagedPolicy or ClusterManagedPolicy", fs.Arg(0))
	}
	p := docs[0].Policy
	p.SetUID(spikeUID)
	res, err := render.Render(render.OwnerOf(p), p.PolicySpec(), render.Options{CiliumMinor: *minor})
	if err != nil {
		return err
	}
	var child *render.Child
	switch *role {
	case "primary":
		child = res.Primary
	case "candidate":
		child = res.Candidate
	case "probe":
		if res.Primary == nil {
			return errors.New("a probe needs spec.resource")
		}
		if child, err = render.Probe(res.Primary); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown -role %q", *role)
	}
	if child == nil {
		return fmt.Errorf("%s: the policy has no %s", fs.Arg(0), *role)
	}
	obj := child.Object.DeepCopy()
	obj.SetOwnerReferences(nil)
	b, err := json.MarshalIndent(obj.Object, "", "  ")
	if err != nil {
		return err
	}
	_, err = out.Write(append(b, '\n'))
	return err
}
```

**Step 2: Build, vet, format-check and lint it.**

```bash
go build -o bin/spike-visibility/spikerender ./hack/spikes/visibility/spikerender
go vet ./hack/spikes/visibility/spikerender
gofmt -l hack/spikes/visibility/spikerender/main.go
make lint
```

Expected: `go build`, `go vet` and `gofmt -l` print nothing (if `gofmt -l` prints the file, run `gofmt -w hack/spikes/visibility/spikerender/main.go`); `make lint` ends with `0 issues.`

**Step 3: Write the MP and CMP inputs.** Each file is one ManagedPolicy or ClusterManagedPolicy; the comment says which case uses it.

`hack/spikes/visibility/mp/a-visibility.yaml`:

```yaml
# The MP `nomo observe enable` will plan (design section 6): a candidate-only
# CNP that selects every endpoint in the namespace and allows nothing.
apiVersion: policy.nomothetes.io/v1alpha1
kind: ManagedPolicy
metadata:
  name: nmt-visibility
  namespace: spike-vis
spec:
  candidate:
    apiVersion: cilium.io/v2
    kind: CiliumNetworkPolicy
    metadata:
      name: nmt-visibility
    spec:
      endpointSelector: {}
      ingress:
      - {}
      egress:
      - {}
```

`hack/spikes/visibility/mp/b1-widen.yaml`:

```yaml
# B1: a first-policy candidate that allows client-b to reach api on 8080.
apiVersion: policy.nomothetes.io/v1alpha1
kind: ManagedPolicy
metadata:
  name: api-widen
  namespace: spike-shadow
spec:
  candidate:
    apiVersion: cilium.io/v2
    kind: CiliumNetworkPolicy
    metadata:
      name: api-widen
    spec:
      endpointSelector:
        matchLabels:
          app: api
      ingress:
      - fromEndpoints:
        - matchLabels:
            app: client-b
        toPorts:
        - ports:
          - port: "8080"
            protocol: TCP
```

`hack/spikes/visibility/mp/b2-l7-update.yaml`:

```yaml
# B2: an update. The candidate adds GET /admin next to GET /public. Update
# candidates keep HTTP rules verbatim (design section 3).
apiVersion: policy.nomothetes.io/v1alpha1
kind: ManagedPolicy
metadata:
  name: api-l7
  namespace: spike-shadow
spec:
  resource:
    apiVersion: cilium.io/v2
    kind: CiliumNetworkPolicy
    metadata:
      name: api-l7
    spec:
      endpointSelector:
        matchLabels:
          app: api
      ingress:
      - fromEndpoints:
        - matchLabels:
            app: client-a
        toPorts:
        - ports:
          - port: "8080"
            protocol: TCP
          rules:
            http:
            - method: GET
              path: /public
  candidate:
    apiVersion: cilium.io/v2
    kind: CiliumNetworkPolicy
    metadata:
      name: api-l7
    spec:
      endpointSelector:
        matchLabels:
          app: api
      ingress:
      - fromEndpoints:
        - matchLabels:
            app: client-a
        toPorts:
        - ports:
          - port: "8080"
            protocol: TCP
          rules:
            http:
            - method: GET
              path: /public
            - method: GET
              path: /admin
```

`hack/spikes/visibility/mp/b3-l4-reduced.yaml`:

```yaml
# B3: a first policy with an HTTP rule for the same peer. The renderer reduces
# it to an L4-only allow (design section 3), which is the l7-bypass case.
apiVersion: policy.nomothetes.io/v1alpha1
kind: ManagedPolicy
metadata:
  name: api-first
  namespace: spike-shadow
spec:
  candidate:
    apiVersion: cilium.io/v2
    kind: CiliumNetworkPolicy
    metadata:
      name: api-first
    spec:
      endpointSelector:
        matchLabels:
          app: api
      ingress:
      - fromEndpoints:
        - matchLabels:
            app: client-a
        toPorts:
        - ports:
          - port: "8080"
            protocol: TCP
          rules:
            http:
            - method: GET
              path: /other
```

`hack/spikes/visibility/mp/b4-overlap.yaml`:

```yaml
# B4: like B3, but the peer selector is every endpoint in the namespace, a
# different selector that overlaps client-a.
apiVersion: policy.nomothetes.io/v1alpha1
kind: ManagedPolicy
metadata:
  name: api-first-all
  namespace: spike-shadow
spec:
  candidate:
    apiVersion: cilium.io/v2
    kind: CiliumNetworkPolicy
    metadata:
      name: api-first-all
    spec:
      endpointSelector:
        matchLabels:
          app: api
      ingress:
      - fromEndpoints:
        - {}
        toPorts:
        - ports:
          - port: "8080"
            protocol: TCP
          rules:
            http:
            - method: GET
              path: /other
```

`hack/spikes/visibility/mp/b5-l3-only.yaml`:

```yaml
# B5: an L3-only allow (no toPorts) from the peer the enforcing policy filters
# at L7.
apiVersion: policy.nomothetes.io/v1alpha1
kind: ManagedPolicy
metadata:
  name: api-first-l3
  namespace: spike-shadow
spec:
  candidate:
    apiVersion: cilium.io/v2
    kind: CiliumNetworkPolicy
    metadata:
      name: api-first-l3
    spec:
      endpointSelector:
        matchLabels:
          app: api
      ingress:
      - fromEndpoints:
        - matchLabels:
            app: client-a
```

`hack/spikes/visibility/mp/b6-dns-star.yaml`:

```yaml
# B6: a first policy with a DNS rule. The renderer turns it into
# matchPattern "*" (design section 3), the DNS-* l7-bypass case.
apiVersion: policy.nomothetes.io/v1alpha1
kind: ManagedPolicy
metadata:
  name: dns-first
  namespace: spike-shadow
spec:
  candidate:
    apiVersion: cilium.io/v2
    kind: CiliumNetworkPolicy
    metadata:
      name: dns-first
    spec:
      endpointSelector:
        matchLabels:
          app: dns-client
      egress:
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
          rules:
            dns:
            - matchName: kube-dns.kube-system.svc.cluster.local
```

`hack/spikes/visibility/mp/c2-probe-valid.yaml`:

```yaml
# C2: the probe of a valid update. If the probe selected the target pods, its
# rule would make them default-deny on ingress and the client would be cut off.
apiVersion: policy.nomothetes.io/v1alpha1
kind: ManagedPolicy
metadata:
  name: probe-api
  namespace: spike-probe
spec:
  resource:
    apiVersion: cilium.io/v2
    kind: CiliumNetworkPolicy
    metadata:
      name: probe-api
    spec:
      endpointSelector:
        matchLabels:
          app: target
      ingress:
      - fromEndpoints:
        - matchLabels:
            app: nobody
        toPorts:
        - ports:
          - port: "8080"
            protocol: TCP
```

`hack/spikes/visibility/mp/c3-probe-invalid.yaml`:

```yaml
# C3: the probe of an invalid update. The API server accepts the object, but
# Cilium's Sanitize rejects HTTP rules on a UDP port, so Valid must be False.
apiVersion: policy.nomothetes.io/v1alpha1
kind: ManagedPolicy
metadata:
  name: probe-bad
  namespace: spike-probe
spec:
  resource:
    apiVersion: cilium.io/v2
    kind: CiliumNetworkPolicy
    metadata:
      name: probe-bad
    spec:
      endpointSelector:
        matchLabels:
          app: target
      ingress:
      - fromEndpoints:
        - matchLabels:
            app: nobody
        toPorts:
        - ports:
          - port: "8081"
            protocol: UDP
          rules:
            http:
            - method: GET
```

`hack/spikes/visibility/mp/c4-probe-ccnp.yaml`:

```yaml
# C4: the probe of a CCNP update, which has cluster-wide reach.
apiVersion: policy.nomothetes.io/v1alpha1
kind: ClusterManagedPolicy
metadata:
  name: probe-cluster
spec:
  resource:
    apiVersion: cilium.io/v2
    kind: CiliumClusterwideNetworkPolicy
    metadata:
      name: probe-cluster
    spec:
      endpointSelector:
        matchLabels:
          app: target
      ingress:
      - fromEndpoints:
        - matchLabels:
            app: nobody
        toPorts:
        - ports:
          - port: "8080"
            protocol: TCP
```

**Step 4: Render the visibility candidate and read it.**

```bash
bin/spike-visibility/spikerender -role candidate -minor 20 hack/spikes/visibility/mp/a-visibility.yaml
```

Expected, exactly, with M0.02 as planned (the six hex characters after `-nmt-c` come from `render.ContentHash`; if only they differ, M0.02's hashing changed and the rest must still match):

```json
{
  "apiVersion": "cilium.io/v2",
  "kind": "CiliumNetworkPolicy",
  "metadata": {
    "labels": {
      "app.kubernetes.io/managed-by": "nomothetes",
      "policy.nomothetes.io/owner": "spike-vis.nmt-visibility"
    },
    "name": "nmt-visibility-nmt-c78e82f",
    "namespace": "spike-vis"
  },
  "spec": {
    "egress": [
      {}
    ],
    "enableDefaultDeny": {
      "egress": false,
      "ingress": false
    },
    "endpointSelector": {},
    "ingress": [
      {}
    ],
    "log": {
      "value": "nmt:c:5917e000"
    }
  }
}
```

Check the parts the experiment depends on: `enableDefaultDeny` false both ways, `ingress` and `egress` each one empty rule, `endpointSelector: {}`, `log.value` `nmt:c:5917e000`, and no `ownerReferences`.

**Step 5: Render every input and check the names and the shapes the experiments assert.**

```bash
for x in a-visibility:candidate b1-widen:candidate b2-l7-update:candidate b3-l4-reduced:candidate \
  b4-overlap:candidate b5-l3-only:candidate b6-dns-star:candidate \
  c2-probe-valid:probe c3-probe-invalid:probe c4-probe-ccnp:probe; do
  bin/spike-visibility/spikerender -role "${x#*:}" -minor 20 "hack/spikes/visibility/mp/${x%%:*}.yaml" | jq -r '.kind + " " + .metadata.name'
done
bin/spike-visibility/spikerender -role candidate -minor 20 hack/spikes/visibility/mp/b3-l4-reduced.yaml | jq -c '.spec.ingress[0].toPorts'
bin/spike-visibility/spikerender -role candidate -minor 20 hack/spikes/visibility/mp/b6-dns-star.yaml | jq -c '.spec.egress[0].toPorts[0].rules'
bin/spike-visibility/spikerender -role probe -minor 20 hack/spikes/visibility/mp/c2-probe-valid.yaml | jq -c '.spec.endpointSelector'
bin/spike-visibility/spikerender -role probe -minor 20 hack/spikes/visibility/mp/a-visibility.yaml; echo "exit=$?"
```

Expected:

```text
CiliumNetworkPolicy nmt-visibility-nmt-c78e82f
CiliumNetworkPolicy api-widen-nmt-c2b6b50
CiliumNetworkPolicy api-l7-nmt-c61f0bb
CiliumNetworkPolicy api-first-nmt-c58990b
CiliumNetworkPolicy api-first-all-nmt-c4657e5
CiliumNetworkPolicy api-first-l3-nmt-c4d8e86
CiliumNetworkPolicy dns-first-nmt-ca3913a
CiliumNetworkPolicy probe-api-nmt-probe
CiliumNetworkPolicy probe-bad-nmt-probe
CiliumClusterwideNetworkPolicy probe-cluster-nmt-probe
[{"ports":[{"port":"8080","protocol":"TCP"}]}]
{"dns":[{"matchPattern":"*"}]}
{"matchExpressions":[{"key":"policy.nomothetes.io/probe","operator":"In","values":["x"]},{"key":"policy.nomothetes.io/probe","operator":"DoesNotExist"}],"matchLabels":{"app":"target"}}
spikerender: a probe needs spec.resource
exit=1
```

The B3 line shows the first-policy HTTP rule reduced to an L4-only allow; the B6 line shows the DNS rule widened to `*`. Those two transforms are what principle 5 calls `l7-bypass`.

**Step 6: Write the plain policies.** These are enforcing policies and controls, not candidates, so they are written by hand.

`hack/spikes/visibility/policies/a2-server-allow-client.yaml`:

```yaml
# A2: an ordinary enforcing policy. It makes server default-deny on ingress
# and allows only client, so peer-client is dropped.
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: server-allow-client
  namespace: spike-vis
spec:
  endpointSelector:
    matchLabels:
      app: server
  ingress:
  - fromEndpoints:
    - matchLabels:
        app: client
    toPorts:
    - ports:
      - port: "8080"
        protocol: TCP
```

`hack/spikes/visibility/policies/a2-client-allow-server.yaml`:

```yaml
# A2: an ordinary enforcing egress policy. It makes client default-deny on
# egress and allows only server on 8080, so client to peer-server is dropped.
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: client-allow-server
  namespace: spike-vis
spec:
  endpointSelector:
    matchLabels:
      app: client
  egress:
  - toEndpoints:
    - matchLabels:
        app: server
    toPorts:
    - ports:
      - port: "8080"
        protocol: TCP
```

`hack/spikes/visibility/policies/b1-api-allow-a.yaml`:

```yaml
# B1: the enforcing policy. api is default-deny on ingress; only client-a may
# connect on 8080.
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: api-allow-a
  namespace: spike-shadow
spec:
  endpointSelector:
    matchLabels:
      app: api
  ingress:
  - fromEndpoints:
    - matchLabels:
        app: client-a
    toPorts:
    - ports:
      - port: "8080"
        protocol: TCP
```

`hack/spikes/visibility/policies/b2-api-http-public.yaml`:

```yaml
# B2 to B5: the enforcing policy with L7 rules. client-a may send GET /public
# on 8080; every other request gets 403 from the proxy.
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: api-http-public
  namespace: spike-shadow
spec:
  endpointSelector:
    matchLabels:
      app: api
  ingress:
  - fromEndpoints:
    - matchLabels:
        app: client-a
    toPorts:
    - ports:
      - port: "8080"
        protocol: TCP
      rules:
        http:
        - method: GET
          path: /public
```

`hack/spikes/visibility/policies/b6-dns-client-egress.yaml`:

```yaml
# B6: the enforcing egress policy with DNS rules. dns-client may resolve names
# under default.svc.cluster.local; the DNS proxy refuses everything else.
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: dns-client-egress
  namespace: spike-shadow
spec:
  endpointSelector:
    matchLabels:
      app: dns-client
  egress:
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
      rules:
        dns:
        - matchPattern: "*.default.svc.cluster.local"
```

`hack/spikes/visibility/policies/b7-verbatim-l7.yaml`:

```yaml
# B7 (informational): a candidate-shaped policy that keeps its HTTP rule
# verbatim, on an endpoint no other policy selects. The renderer would reduce
# this rule to L4 for a first policy, so this file is written by hand.
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: api-verbatim-l7
  namespace: spike-shadow
spec:
  endpointSelector:
    matchLabels:
      app: api
  enableDefaultDeny:
    ingress: false
    egress: false
  ingress:
  - fromEndpoints:
    - matchLabels:
        app: client-a
    toPorts:
    - ports:
      - port: "8080"
        protocol: TCP
      rules:
        http:
        - method: GET
          path: /public
```

`hack/spikes/visibility/policies/c1-probe-control.yaml`:

```yaml
# C1: the positive control. A satisfiable selector on the probe key
# (In [x] only) must select target-x, which then drops probe-client.
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: probe-control
  namespace: spike-probe
spec:
  endpointSelector:
    matchExpressions:
    - key: policy.nomothetes.io/probe
      operator: In
      values:
      - x
  ingress:
  - fromEndpoints:
    - matchLabels:
        app: nobody
    toPorts:
    - ports:
      - port: "8080"
        protocol: TCP
```

**Step 7: Let the API server check every object.** A server-side dry run validates against the cluster's Cilium CRDs and persists nothing.

```bash
export KUBECONFIG=$PWD/bin/spike-visibility/kubeconfig-20
mkdir -p bin/spike-visibility/render-check
for x in a-visibility:candidate b1-widen:candidate b2-l7-update:candidate b3-l4-reduced:candidate \
  b4-overlap:candidate b5-l3-only:candidate b6-dns-star:candidate \
  c2-probe-valid:probe c3-probe-invalid:probe c4-probe-ccnp:probe; do
  bin/spike-visibility/spikerender -role "${x#*:}" -minor 20 "hack/spikes/visibility/mp/${x%%:*}.yaml" \
    >"bin/spike-visibility/render-check/${x%%:*}.json"
done
kubectl --context kind-nmt-vis-20 apply --dry-run=server -f hack/spikes/visibility/policies/ -f bin/spike-visibility/render-check/
```

Expected: 17 lines, each ending `created (server dry run)`: the 7 policies and the 10 rendered children, including `probe-bad-nmt-probe` (its rule is invalid only to Cilium's own check, which is the point of C3).

If the API server rejects `probe-bad-nmt-probe`, the CRD now checks L7 protocols itself. Then change `c3-probe-invalid.yaml` to a rule the CRD accepts and Cilium's Sanitize rejects: replace its `toPorts` block with `toPorts: [{ports: [{port: "53", protocol: UDP}], rules: {dns: [{matchPattern: "*"}]}}]` ("DNS rules are not allowed on ingress"), rerun this step, and note the change in RESULTS.md.

**Step 8: Commit.**

```bash
git add hack/spikes/visibility/spikerender/main.go hack/spikes/visibility/mp hack/spikes/visibility/policies
git commit -F - <<'EOF'
chore(spike): render visibility spike children with internal/render

spikerender prints one child of an MP or CMP file as JSON, rendered by
render.Render (and render.Probe for probes) with a fixed owner uid and
without ownerReferences. Add the ten MP and CMP inputs and the seven
hand-written enforcing and control policies.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.10-T4: Experiment A, the visibility candidate

The runs in T4 to T6 are shakedown runs on the T1 cluster: they prove the scripts work. The results that count come from `run.sh` on fresh clusters (T7, T8). Shakedown run directories are not committed.

DESIGN DEVIATION: (A3) design §6 says the visibility candidate "allows and flips nothing". That is true only while `enable-non-default-deny-policies` is true. A3 shows the flip with the setting off, and decision D3 makes M1's `observe enable` refuse unless `ShadowSafe()` is true. Design §16.3 item 8 already makes the operator delete existing candidates when the setting is false, missing or unreadable (`ShadowUnsafe`; `ShadowSafe()` is true only for an explicit true); the refusal before planning is what still differs from the design.

**Files:**
- Create: `hack/spikes/visibility/exp-a.sh`

**Step 1: Write the experiment.**

`hack/spikes/visibility/exp-a.sh`:

```bash
#!/usr/bin/env bash
# exp-a.sh MINOR: experiment A, the nmt-visibility candidate that
# `nomo observe enable` plans (design section 6). It must allow nothing new,
# flip no endpoint to default-deny, and still make Cilium emit policy verdicts.
# Cases go to $RUN_DIR/cases.jsonl.
source "$(dirname "$0")/lib.sh"
setup_run "${1:?usage: exp-a.sh 18|19|20}"

SERVER_IP="$(pod_ip spike-vis server)"
PEER_IP="$(pod_ip spike-peer peer-server)"
OPEN='client-server=200 client-peer=200 peer-server=200 server-peer=200 peer-peer=200 client-dns=NOERROR'
# With enable-non-default-deny-policies=false the same candidate is deny-all
# in both directions for every spike-vis pod; spike-peer is untouched.
FLIPPED='client-server=000 client-peer=000 peer-server=000 server-peer=000 peer-peer=200 client-dns=TIMEOUT'
IN_VIS='(.source.namespace == "spike-vis" or .destination.namespace == "spike-vis")'

# matrix runs one round of checks and prints "check=result" pairs in a fixed
# order. Every HTTP check is a new connection to a pod IP, so DNS never
# decides an HTTP result. Each "|| exit 1" ends the round at once if a check
# stopped the run.
matrix() {
	local cs cp ps sp pp dns
	cs="$(http_code spike-vis client "http://$SERVER_IP:8080/")" || exit 1
	cp="$(http_code spike-vis client "http://$PEER_IP:8080/")" || exit 1
	ps="$(http_code spike-peer peer-client "http://$SERVER_IP:8080/")" || exit 1
	sp="$(http_code spike-vis server "http://$PEER_IP:8080/")" || exit 1
	pp="$(http_code spike-peer peer-client "http://$PEER_IP:8080/")" || exit 1
	dns="$(dns_status spike-vis client kubernetes.default.svc.cluster.local)" || exit 1
	printf 'client-server=%s client-peer=%s peer-server=%s server-peer=%s peer-peer=%s client-dns=%s' \
		"$cs" "$cp" "$ps" "$sp" "$pp" "$dns"
}

# wait_matrix WANT TIMEOUT repeats matrix until it prints WANT and prints the
# seconds it took. It returns 1 after TIMEOUT seconds. Agents restart one node
# at a time, so a single path is not enough to know the change is complete.
wait_matrix() {
	local start=$SECONDS got
	while ((SECONDS - start <= $2)); do
		got="$(matrix)" || exit 1
		if [[ "$got" == "$1" ]]; then
			printf '%s' "$((SECONDS - start))"
			return 0
		fi
		sleep 2
	done
	return 1
}

# --- A0: baseline, no policy -------------------------------------------------
t="$(node_now)"
m="$(matrix)"
record_case A0.baseline visibility control "$OPEN" "$m" "$(is "$m" "$OPEN")"
hubble_flows "$t" "$(node_now)" "$RUN_DIR/a0.jsonl" spike-vis spike-peer
record_value A0.verdictsWithoutPolicy "$(count "$RUN_DIR/a0.jsonl" "$F_VERDICT")"

# --- A1: the visibility candidate alone --------------------------------------
vis="$(render_child a-visibility candidate)"
visname="$(name_of "$vis")"
t="$(node_now)"
applied=$SECONDS
apply_file "$vis"
if lat="$(wait_valid cnp "$visname" spike-vis True 120)"; then
	record_case A1.valid visibility gate "Valid=True" "Valid=True after ${lat}s" true
	record_value A1.validSeconds "$lat"
else
	record_case A1.valid visibility gate "Valid=True" \
		"Valid='$(valid_field cnp "$visname" spike-vis status)' $(valid_field cnp "$visname" spike-vis message)" false
fi

# Wait for the first verdict, sending one request per round. The time is an
# upper bound: it includes hubble_flows' 3-second wait.
seen=0
while ((SECONDS - applied <= 90)); do
	http_code spike-vis client "http://$SERVER_IP:8080/" >/dev/null
	hubble_flows "$t" "$(node_now)" "$RUN_DIR/a1-wait.jsonl" spike-vis
	seen="$(count "$RUN_DIR/a1-wait.jsonl" "$F_VERDICT")"
	if ((seen > 0)); then
		record_value A1.firstVerdictSeconds "$((SECONDS - applied))"
		break
	fi
done
# The first verdict comes from one node; give the other nodes time as well.
sleep 5

t="$(node_now)"
m1="$(matrix)"
m2="$(matrix)"
m3="$(matrix)"
f="$RUN_DIR/a1.jsonl"
hubble_flows "$t" "$(node_now)" "$f" spike-vis spike-peer
ok=false
[[ "$m1" == "$OPEN" && "$m2" == "$OPEN" && "$m3" == "$OPEN" ]] && ok=true
record_case A1.connectivity visibility gate "$OPEN (3 rounds)" "$m1 / $m2 / $m3" "$ok"
n="$(count "$f" "$F_VERDICT and .traffic_direction == \"INGRESS\" and .destination.namespace == \"spike-vis\"")"
record_case A1.verdicts-ingress visibility gate "at least 1 ingress verdict into spike-vis" "$n" "$(positive "$n")"
n="$(count "$f" "$F_VERDICT and .traffic_direction == \"EGRESS\" and .source.namespace == \"spike-vis\"")"
record_case A1.verdicts-egress visibility gate "at least 1 egress verdict from spike-vis" "$n" "$(positive "$n")"
n="$(count "$f" "$F_DENIED and $IN_VIS")"
record_case A1.no-policy-drops visibility gate "0 policy drops in spike-vis" "$n" "$(is "$n" 0)"
n="$(count "$f" "$F_VERDICT and .verdict != \"FORWARDED\" and $IN_VIS")"
record_case A1.all-forwarded visibility gate "0 verdicts other than FORWARDED" "$n" "$(is "$n" 0)"
n="$(count "$f" "$F_VERDICT and .source.namespace == \"spike-peer\" and .destination.namespace == \"spike-peer\"")"
record_case A1.scope visibility gate "0 verdicts for spike-peer to spike-peer traffic" "$n" "$(is "$n" 0)"
record_value A1.verdictCount "$(count "$f" "$F_VERDICT and $IN_VIS")"
record_value A1.matchTypes "$(distinct "$f" "$F_VERDICT and $IN_VIS" '.policy_match_type // 0')"
record_value A1.ingressAllowedBy "$(distinct "$f" "$F_VERDICT and .traffic_direction == \"INGRESS\" and $IN_VIS" \
	'[.ingress_allowed_by[]? | {name, namespace, kind, labels}]')"
record_value A1.egressAllowedBy "$(distinct "$f" "$F_VERDICT and .traffic_direction == \"EGRESS\" and $IN_VIS" \
	'[.egress_allowed_by[]? | {name, namespace, kind, labels}]')"
record_value A1.policyLog "$(distinct "$f" "$F_VERDICT and $IN_VIS" '.policy_log // []')"

# --- A2: visibility next to enforcing policies -------------------------------
# server becomes default-deny on ingress (only client allowed) and client
# becomes default-deny on egress (only server allowed). The candidate's
# ingress [{}] and egress [{}] must allow nothing: peer-client to server and
# client to peer-server must stay dropped.
enf_in="$SPIKE_DIR/policies/a2-server-allow-client.yaml"
enf_out="$SPIKE_DIR/policies/a2-client-allow-server.yaml"
apply_file "$enf_in"
apply_file "$enf_out"
wait_http spike-peer peer-client "http://$SERVER_IP:8080/" 000 60 >/dev/null || true
wait_http spike-vis client "http://$PEER_IP:8080/" 000 60 >/dev/null || true
want='peer-server=000 client-peer=000 peer-server=000 client-peer=000 client-server=200'
m="peer-server=$(http_code spike-peer peer-client "http://$SERVER_IP:8080/")"
m="$m client-peer=$(http_code spike-vis client "http://$PEER_IP:8080/")"
m="$m peer-server=$(http_code spike-peer peer-client "http://$SERVER_IP:8080/")"
m="$m client-peer=$(http_code spike-vis client "http://$PEER_IP:8080/")"
m="$m client-server=$(http_code spike-vis client "http://$SERVER_IP:8080/")"
record_case A2.visibility-allows-nothing visibility gate "$want" "$m" "$(is "$m" "$want")"
delete_file "$enf_in"
delete_file "$enf_out"
want='peer-server=200 client-peer=200 once the enforcing policies are gone'
if lat="$(wait_http spike-peer peer-client "http://$SERVER_IP:8080/" 200 60)" &&
	lat2="$(wait_http spike-vis client "http://$PEER_IP:8080/" 200 60)"; then
	record_case A2.visibility-alone-open visibility gate "$want" "peer-server=200 after ${lat}s, client-peer=200 ${lat2}s later" true
else
	m="peer-server=$(http_code spike-peer peer-client "http://$SERVER_IP:8080/")"
	m="$m client-peer=$(http_code spike-vis client "http://$PEER_IP:8080/")"
	record_case A2.visibility-alone-open visibility gate "$want" "$m" false
fi

# --- A3: negative control -----------------------------------------------------
# With enable-non-default-deny-policies=false, Cilium forces
# enableDefaultDeny to true, so the same candidate must flip spike-vis to
# deny-all. If the harness cannot see this flip, A1 proves nothing.
log "A3: setting enable-non-default-deny-policies=false and restarting the agents"
set_ndd false
t="$(node_now)"
if lat="$(wait_matrix "$FLIPPED" 180)"; then
	record_case A3.negative-control visibility control "$FLIPPED" "$FLIPPED after ${lat}s" true
else
	record_case A3.negative-control visibility control "$FLIPPED" "$(matrix)" false
fi
hubble_flows "$t" "$(node_now)" "$RUN_DIR/a3.jsonl" spike-vis spike-peer
record_value A3.deniedVerdicts "$(count "$RUN_DIR/a3.jsonl" "$F_DENIED and $IN_VIS")"
log "A3: restoring enable-non-default-deny-policies=true"
set_ndd true
if lat="$(wait_matrix "$OPEN" 180)"; then
	record_case A3.restored visibility control "$OPEN" "$OPEN after ${lat}s" true
else
	record_case A3.restored visibility control "$OPEN" "$(matrix)" false
fi

delete_file "$vis"
log "experiment A done"
```

```bash
chmod +x hack/spikes/visibility/exp-a.sh
/bin/bash -n hack/spikes/visibility/exp-a.sh && echo ok
```

Expected: `ok`.

**Step 2: Run it.** It takes 6 to 10 minutes, most of it the two agent restarts in A3.

```bash
hack/spikes/visibility/exp-a.sh 20 2>&1 | tee bin/spike-visibility/exp-a-20.log
```

**Step 3: Observe.** Each case prints one line; timestamps, seconds and counts differ. The hypothesis, from the Cilium source:

```text
10:20:01 run directory: <repo>/bin/spike-visibility/runs/1.20-20261202T102000Z
10:20:05 case A0.baseline [control]: pass=true ...
10:20:09 recorded A0.verdictsWithoutPolicy = 0
10:20:11 case A1.valid [gate]: pass=true expected='Valid=True' observed='Valid=True after 1s'
10:20:11 recorded A1.validSeconds = 1
10:20:16 recorded A1.firstVerdictSeconds = 5
10:20:40 case A1.connectivity [gate]: pass=true ...
10:20:40 case A1.verdicts-ingress [gate]: pass=true expected='at least 1 ingress verdict into spike-vis' observed='6'
10:20:40 case A1.verdicts-egress [gate]: pass=true expected='at least 1 egress verdict from spike-vis' observed='12'
10:20:40 case A1.no-policy-drops [gate]: pass=true expected='0 policy drops in spike-vis' observed='0'
10:20:40 case A1.all-forwarded [gate]: pass=true expected='0 verdicts other than FORWARDED' observed='0'
10:20:40 case A1.scope [gate]: pass=true expected='0 verdicts for spike-peer to spike-peer traffic' observed='0'
10:20:40 recorded A1.verdictCount = 18
10:20:40 recorded A1.matchTypes = [4]
10:20:40 recorded A1.ingressAllowedBy = [...]
10:20:40 recorded A1.egressAllowedBy = [...]
10:20:40 recorded A1.policyLog = [[]]
10:20:52 case A2.visibility-allows-nothing [gate]: pass=true ...
10:20:54 case A2.visibility-alone-open [gate]: pass=true ...
10:20:54 A3: setting enable-non-default-deny-policies=false and restarting the agents
10:23:10 case A3.negative-control [control]: pass=true ...
10:23:14 recorded A3.deniedVerdicts = 9
10:23:14 A3: restoring enable-non-default-deny-policies=true
10:25:30 case A3.restored [control]: pass=true ...
10:25:31 experiment A done
```

Points to read with care, because M2 builds on them:
- `A1.matchTypes`: 4 is "all" (an allow-all entry matched). Anything else means the candidate's own rule, not the synthesized allow-all, matched.
- `A1.ingressAllowedBy` and `A1.egressAllowedBy`: which rule Hubble credits. The 1.20 source labels the synthesized rule `reserved:io.cilium.policy.derived-from=allow-any-ingress` (or `-egress`); in 1.18 the synthesized rule has no labels, so the list may be empty.
- `A1.policyLog`: `[[]]` means the candidate's `spec.log.value` (`nmt:c:5917e000`) does not reach visibility verdicts, because they match the synthesized rule.

List the failures and the recorded facts:

```bash
RUN=$(sed -n 's/.*run directory: //p' bin/spike-visibility/exp-a-20.log | head -n 1)
jq -c 'select(.pass == false)' "$RUN/cases.jsonl"
jq -c . "$RUN/recorded.jsonl"
```

Expected: the first command prints nothing.

**Step 4: If a control failed, debug the setup.** A failed gate with passing controls is a result; leave it and move on. For a failed control:

```bash
export KUBECONFIG=$PWD/bin/spike-visibility/kubeconfig-20
H=bin/spike-visibility/hubble-v1.20.4
kubectl --context kind-nmt-vis-20 -n kube-system port-forward svc/hubble-relay 4220:80 >/dev/null 2>&1 &
$H observe --server localhost:4220 --namespace spike-vis --verdict DROPPED --print-policy-names --last 30
$H observe --server localhost:4220 --namespace spike-vis --type policy-verdict --print-policy-names --last 30
kubectl --context kind-nmt-vis-20 get cnp -A
kubectl --context kind-nmt-vis-20 -n kube-system logs ds/cilium -c cilium-agent --since=10m | grep -i -E 'level=(error|warn)' | tail -n 20
kill %1
```

- The run stopped with `FATAL: curl did not run` or `FATAL: dig did not run`: a pod or `kubectl exec` failed. That is never a result. Check `kubectl get pods -A`, then rerun the experiment.
- A0 fails: the pods or Cilium are not healthy; the matrix shows which path. Check `kubectl get pods -A`.
- A3.negative-control fails: look at which paths stayed 200. If none flipped, check that `cilium-config` really says `false` and the `cilium` DaemonSet restarted. If the setting is off and nothing flipped, that is a real finding: write it down, because then the visibility verdict is false for this minor and D3 applies.
- A3.restored fails: rerun `hack/spikes/visibility/exp-a.sh 20`; its preflight restores the setting first.

**Step 5: Commit.**

```bash
git add hack/spikes/visibility/exp-a.sh
git commit -F - <<'EOF'
chore(spike): add visibility experiment A (nmt-visibility)

The rendered nmt-visibility candidate must leave every connection as it
was, add no allow next to enforcing ingress and egress policies, and
still produce ingress and egress policy verdicts. A negative control turns off
enable-non-default-deny-policies and must see the namespace flip to
deny-all, then restores it.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.10-T5: Experiment B, shadow semantics

DESIGN DEVIATION: (B4, B5, B7) principle 5 names only L4-only and DNS-`*` rules. These three record cases also measure an overlapping selector, an L3-only allow and verbatim first-policy HTTP. B4 and B5 settle M0.06's L3-only and overlap rules; B7 records the evidence behind design §16.3 item 7, which keeps the first-policy L7 reduction. No verdict depends on them.

**Files:**
- Create: `hack/spikes/visibility/exp-b.sh`

**Step 1: Write the experiment.** Each case starts from a known state and checks it (the `setup` controls), applies one candidate, waits for the change, and removes the candidate again (the `revert` gates). The `die` lines stop the run when a precondition fails, for example when the renderer did not produce the shape the case is about. The record cases B4 and B5 never stop the run on their own sentinel: they record `unknown` instead, so an informational case cannot block the visibility and probe verdicts.

`hack/spikes/visibility/exp-b.sh`:

```bash
#!/usr/bin/env bash
# exp-b.sh MINOR: experiment B, the shadow-candidate semantics behind design
# principle 5. On an endpoint that is already default-deny, candidate allows
# take effect at once (widening); an L4-only or DNS "*" candidate rule switches
# off an enforcing policy's L7 filtering on that port (l7-bypass).
# Cases go to $RUN_DIR/cases.jsonl.
source "$(dirname "$0")/lib.sh"
setup_run "${1:?usage: exp-b.sh 18|19|20}"

API="http://$(pod_ip spike-shadow api)"
a() { http_code spike-shadow client-a "$API$1"; }
b() { http_code spike-shadow client-b "$API$1"; }
# B6 asks a CoreDNS pod directly, so Service translation plays no part in
# which policy peer the query matches.
DNS_IP="$(k get pods -n kube-system -l k8s-app=kube-dns -o jsonpath='{.items[0].status.podIP}')"
dns() { dns_status spike-shadow dns-client "$1" "$DNS_IP"; }
ALLOWED_NAME=kubernetes.default.svc.cluster.local
OTHER_NAME=kube-dns.kube-system.svc.cluster.local

# expect_change ID WHAT WAIT_CMD...: runs WAIT_CMD (a wait_* call) and records
# a gate case that passes when the wait succeeds.
expect_change() {
	local id="$1" what="$2" lat
	shift 2
	if lat="$("$@")"; then
		record_case "$id" shadow gate "$what" "reached after ${lat}s" true
		record_value "$id.seconds" "$lat"
	else
		record_case "$id" shadow gate "$what" "not reached within the timeout" false
	fi
}

# --- B1: widening at L3/L4 ------------------------------------------------------
enf="$SPIKE_DIR/policies/b1-api-allow-a.yaml"
apply_file "$enf"
wait_http spike-shadow client-b "$API:8080/" 000 60 >/dev/null || true
m="a=$(a :8080/) b=$(b :8080/)"
record_case B1.setup shadow control "a=200 b=000" "$m" "$(is "$m" "a=200 b=000")"
cand="$(render_child b1-widen candidate)"
t="$(node_now)"
apply_file "$cand"
expect_change B1.widening "client-b reaches api at once (200)" wait_http spike-shadow client-b "$API:8080/" 200 60
hubble_flows "$t" "$(node_now)" "$RUN_DIR/b1.jsonl" spike-shadow
record_value B1.allowedBy "$(distinct "$RUN_DIR/b1.jsonl" \
	"$F_VERDICT and .source.pod_name == \"client-b\" and .verdict == \"FORWARDED\"" '[.ingress_allowed_by[]? | .name]')"
record_value B1.policyLog "$(distinct "$RUN_DIR/b1.jsonl" \
	"$F_VERDICT and .source.pod_name == \"client-b\" and .verdict == \"FORWARDED\"" '.policy_log // []')"
delete_file "$cand"
expect_change B1.revert "client-b dropped again (000)" wait_http spike-shadow client-b "$API:8080/" 000 60
delete_file "$enf"

# --- B2 to B5 share an enforcing policy with L7 rules -----------------------
enf="$SPIKE_DIR/policies/b2-api-http-public.yaml"
apply_file "$enf"
wait_http spike-shadow client-a "$API:8080/admin" 403 60 >/dev/null || true
m="public=$(a :8080/public) admin=$(a :8080/admin) other=$(a :8080/other)"
record_case B2.setup shadow control "public=200 admin=403 other=403" "$m" "$(is "$m" "public=200 admin=403 other=403")"

# B2: an update candidate keeps HTTP verbatim; same-type L7 rules combine.
cand="$(render_child b2-l7-update candidate)"
[[ "$(jq -c '[.spec.ingress[0].toPorts[0].rules.http[].path]' "$cand")" == '["/public","/admin"]' ]] ||
	die "B2: the rendered update candidate lost its HTTP rules"
apply_file "$cand"
wait_http spike-shadow client-a "$API:8080/admin" 200 60 >/dev/null || true
m="admin=$(a :8080/admin) other=$(a :8080/other)"
record_case B2.l7-widening shadow gate "admin=200 other=403 (rules combine; L7 still filters)" "$m" \
	"$(is "$m" "admin=200 other=403")"
delete_file "$cand"
expect_change B2.revert "admin=403 again" wait_http spike-shadow client-a "$API:8080/admin" 403 60

# B3: a first-policy HTTP rule is rendered as an L4-only allow for the same peer.
cand="$(render_child b3-l4-reduced candidate)"
[[ "$(jq '[.spec.ingress[].toPorts[]? | select(.rules != null)] | length' "$cand")" == 0 ]] ||
	die "B3: the renderer did not reduce the HTTP rule to L4"
apply_file "$cand"
wait_http spike-shadow client-a "$API:8080/other" 200 60 >/dev/null || true
m="other=$(a :8080/other) admin=$(a :8080/admin)"
record_case B3.l4-bypass shadow gate "other=200 admin=200 (L7 filtering off for client-a)" "$m" \
	"$(is "$m" "other=200 admin=200")"
delete_file "$cand"
expect_change B3.revert "other=403 again" wait_http spike-shadow client-a "$API:8080/other" 403 60

# B4: the L4-only allow comes from a different selector (every endpoint in
# the namespace) that overlaps client-a. client-b gaining access is the
# sentinel that the candidate is in effect. B4 and B5 only record a fact, so
# a missed sentinel is recorded as "unknown" instead of stopping the run.
cand="$(render_child b4-overlap candidate)"
apply_file "$cand"
what="a-admin=200 means bypass, 403 means filtered (1.20 source says bypass)"
if wait_http spike-shadow client-b "$API:8080/other" 200 60 >/dev/null; then
	aa="$(a :8080/admin)"
	record_case B4.overlap shadow record "$what" "a-admin=$aa b-admin=$(b :8080/admin)" null
	if [[ "$aa" == 200 ]]; then record_value B4.overlapBypass '"bypass"'; else record_value B4.overlapBypass '"filtered"'; fi
else
	record_case B4.overlap shadow record "$what" "the candidate never took effect (client-b to api:8080 not 200)" null
	record_value B4.overlapBypass '"unknown"'
fi
delete_file "$cand"
wait_http spike-shadow client-b "$API:8080/other" 000 60 >/dev/null || die "B4: the candidate did not go away"

# B5: an L3-only allow (no toPorts) from client-a. client-a reaching port 9090,
# which no rule names, is the sentinel that the candidate is in effect.
cand="$(render_child b5-l3-only candidate)"
apply_file "$cand"
what="admin=200 means bypass, 403 means filtered (not verified in source)"
if wait_http spike-shadow client-a "$API:9090/" 200 60 >/dev/null; then
	aa="$(a :8080/admin)"
	record_case B5.l3-only shadow record "$what" "admin=$aa other=$(a :8080/other)" null
	if [[ "$aa" == 200 ]]; then record_value B5.l3OnlyBypass '"bypass"'; else record_value B5.l3OnlyBypass '"filtered"'; fi
else
	record_case B5.l3-only shadow record "$what" "the candidate never took effect (client-a to api:9090 not 200)" null
	record_value B5.l3OnlyBypass '"unknown"'
fi
delete_file "$cand"
wait_http spike-shadow client-a "$API:9090/" 000 60 >/dev/null || die "B5: the candidate did not go away"
delete_file "$enf"

# --- B6: a DNS "*" candidate rule switches off DNS filtering ---------------------
enf="$SPIKE_DIR/policies/b6-dns-client-egress.yaml"
apply_file "$enf"
wait_dns spike-shadow dns-client "$OTHER_NAME" REFUSED 60 "$DNS_IP" >/dev/null || true
m="allowed=$(dns "$ALLOWED_NAME") other=$(dns "$OTHER_NAME")"
record_case B6.setup shadow control "allowed=NOERROR other=REFUSED" "$m" "$(is "$m" "allowed=NOERROR other=REFUSED")"
cand="$(render_child b6-dns-star candidate)"
[[ "$(jq -c '[.spec.egress[0].toPorts[0].rules.dns[].matchPattern]' "$cand")" == '["*"]' ]] ||
	die "B6: the renderer did not turn the DNS rule into matchPattern \"*\""
apply_file "$cand"
expect_change B6.dns-bypass "other=NOERROR (DNS filtering off)" wait_dns spike-shadow dns-client "$OTHER_NAME" NOERROR 60 "$DNS_IP"
delete_file "$cand"
expect_change B6.revert "other=REFUSED again" wait_dns spike-shadow dns-client "$OTHER_NAME" REFUSED 60 "$DNS_IP"
delete_file "$enf"

# --- B7: verbatim HTTP on an endpoint that is not default-deny (informational) ---
pol="$SPIKE_DIR/policies/b7-verbatim-l7.yaml"
t="$(node_now)"
applied=$SECONDS
apply_file "$pol"
wait_valid cnp api-verbatim-l7 spike-shadow True 120 >/dev/null || true
l7=0
while ((SECONDS - applied <= 60)); do
	a :8080/other >/dev/null
	hubble_flows "$t" "$(node_now)" "$RUN_DIR/b7.jsonl" spike-shadow
	l7="$(count "$RUN_DIR/b7.jsonl" "$F_L7 and .destination.pod_name == \"api\"")"
	((l7 > 0)) && break
done
m="a-other=$(a :8080/other) a-public=$(a :8080/public) b-other=$(b :8080/other)"
record_case B7.default-allow-l7 shadow record "a-other=200 a-public=200 b-other=200 (L7 allow-all on endpoints that are not default-deny, since 1.18.0)" "$m" null
record_value B7.proxied "$(positive "$l7")"
delete_file "$pol"
log "experiment B done"
```

```bash
chmod +x hack/spikes/visibility/exp-b.sh
/bin/bash -n hack/spikes/visibility/exp-b.sh && echo ok
```

Expected: `ok`.

**Step 2: Run it.** About 5 minutes.

```bash
hack/spikes/visibility/exp-b.sh 20 2>&1 | tee bin/spike-visibility/exp-b-20.log
```

**Step 3: Observe.** The hypothesis:

```text
case B1.setup [control]: pass=true expected='a=200 b=000' observed='a=200 b=000'
case B1.widening [gate]: pass=true expected='client-b reaches api at once (200)' observed='reached after 2s'
recorded B1.allowedBy = [["api-widen-nmt-c2b6b50"]]
recorded B1.policyLog = [["nmt:c:5917e000"]]
case B1.revert [gate]: pass=true ...
case B2.setup [control]: pass=true expected='public=200 admin=403 other=403' ...
case B2.l7-widening [gate]: pass=true expected='admin=200 other=403 (rules combine; L7 still filters)' observed='admin=200 other=403'
case B2.revert [gate]: pass=true ...
case B3.l4-bypass [gate]: pass=true expected='other=200 admin=200 (L7 filtering off for client-a)' observed='other=200 admin=200'
case B3.revert [gate]: pass=true ...
case B4.overlap [record]: pass=null ... observed='a-admin=200 b-admin=200'
recorded B4.overlapBypass = "bypass"
case B5.l3-only [record]: pass=null ... observed='admin=... other=...'
recorded B5.l3OnlyBypass = "bypass" or "filtered"
case B6.setup [control]: pass=true expected='allowed=NOERROR other=REFUSED' ...
case B6.dns-bypass [gate]: pass=true ...
case B6.revert [gate]: pass=true ...
case B7.default-allow-l7 [record]: pass=null ... observed='a-other=200 a-public=200 b-other=200'
recorded B7.proxied = true
experiment B done
```

`B1.allowedBy` and `B1.policyLog` show how Hubble credits a flow that only the candidate allows; M2's "allowed by candidate" rule (design §6) depends on it.

```bash
RUN=$(sed -n 's/.*run directory: //p' bin/spike-visibility/exp-b-20.log | head -n 1)
jq -c 'select(.kind != "record" and .pass == false)' "$RUN/cases.jsonl"
jq -c 'select(.key | test("^B"))' "$RUN/recorded.jsonl"
```

**Step 4: If a control failed, debug the setup.**

```bash
export KUBECONFIG=$PWD/bin/spike-visibility/kubeconfig-20
H=bin/spike-visibility/hubble-v1.20.4
kubectl --context kind-nmt-vis-20 -n kube-system port-forward svc/hubble-relay 4220:80 >/dev/null 2>&1 &
$H observe --server localhost:4220 --namespace spike-shadow --type l7 --last 30
$H observe --server localhost:4220 --namespace spike-shadow --verdict DROPPED --print-policy-names --last 30
kubectl --context kind-nmt-vis-20 get cnp -n spike-shadow
kill %1
```

- B2.setup fails with `admin=200`: the L7 proxy is not active (check `cilium-envoy` pods and `enable-l7-proxy`).
- B6.setup fails with `other=NOERROR`: the DNS proxy did not take the query; check that `dns-client-egress` is Valid and that the CoreDNS pods carry `k8s-app=kube-dns`.
- A `die` about a rendered shape means M0.02 renders differently from its plan. Stop and compare with M0.02's golden files; the case cannot run until the input produces the intended shape.

**Step 5: Commit.**

```bash
git add hack/spikes/visibility/exp-b.sh
git commit -F - <<'EOF'
chore(spike): add visibility experiment B (shadow semantics)

Widening at L3/L4 and at L7, l7-bypass from a rendered L4-only rule and
from a rendered DNS "*" rule, each with a setup control and a revert
check. Record whether an overlapping selector or an L3-only allow also
bypasses L7, and whether verbatim HTTP drops traffic on an endpoint
that is not default-deny.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.10-T6: Experiment C, the probe

**Files:**
- Create: `hack/spikes/visibility/exp-c.sh`

**Step 1: Write the experiment.** The probe's rule would make any pod it selected default-deny on ingress with nothing allowed, so selection always shows up as `000` for `probe-client`. C1 proves that on a satisfiable selector before the probes run, and its timing sets how long C2 and C4 wait before judging "nothing changed".

`hack/spikes/visibility/exp-c.sh`:

```bash
#!/usr/bin/env bash
# exp-c.sh MINOR: experiment C, the probe (design section 3). Cilium must
# validate a probe (Valid=True for valid rules, Valid=False for invalid ones),
# yet its unsatisfiable selector (In [x] plus DoesNotExist on
# policy.nomothetes.io/probe) must select nothing, even a pod labelled with x.
# Cases go to $RUN_DIR/cases.jsonl.
source "$(dirname "$0")/lib.sh"
setup_run "${1:?usage: exp-c.sh 18|19|20}"

X="$(pod_ip spike-probe target-x)"
Y="$(pod_ip spike-probe target-y)"
N="$(pod_ip spike-probe target-none)"
ALL_OPEN='x=200 y=200 none=200'
PROBE_SELECTOR='[{"key":"policy.nomothetes.io/probe","operator":"In","values":["x"]},{"key":"policy.nomothetes.io/probe","operator":"DoesNotExist"}]'

targets() {
	printf 'x=%s y=%s none=%s' \
		"$(http_code spike-probe probe-client "http://$X:8080/")" \
		"$(http_code spike-probe probe-client "http://$Y:8080/")" \
		"$(http_code spike-probe probe-client "http://$N:8080/")"
}
labels_of() { k get cep -n spike-probe "$1" -o json | jq -c '.status.identity.labels // []'; }

# --- C0: the probe key is part of each target's identity ---------------------
lx="$(labels_of target-x)"
ly="$(labels_of target-y)"
ln="$(labels_of target-none)"
okx="$(jq -n --argjson l "$lx" 'any($l[]; . == "k8s:policy.nomothetes.io/probe=x")')"
oky="$(jq -n --argjson l "$ly" 'any($l[]; . == "k8s:policy.nomothetes.io/probe=y")')"
okn="$(jq -n --argjson l "$ln" '[$l[] | select(startswith("k8s:policy.nomothetes.io/probe"))] | length == 0')"
m="x=$okx y=$oky none=$okn"
record_case C0.identity-labels probe control "x=true y=true none=true" "$m" "$(is "$m" "x=true y=true none=true")"
record_value C0.targetXLabels "$lx"

# --- C1: positive control: a satisfiable selector on the key selects x -------
ctl="$SPIKE_DIR/policies/c1-probe-control.yaml"
apply_file "$ctl"
settle=30
if lat="$(wait_http spike-probe probe-client "http://$X:8080/" 000 60)"; then
	record_value C1.selectSeconds "$lat"
	# Wait three times as long as the control took to act, and at least 15 s.
	settle=15
	if ((3 * lat > settle)); then settle=$((3 * lat)); fi
fi
m="$(targets)"
record_case C1.control-selects probe control "x=000 y=200 none=200" "$m" "$(is "$m" "x=000 y=200 none=200")"
delete_file "$ctl"
wait_http spike-probe probe-client "http://$X:8080/" 200 60 >/dev/null || die "C1: target-x did not recover"
record_value C1.settleSeconds "$settle"
sleep 2

# check_probe ID KIND NS FILE: applies a rendered probe that must be valid,
# then checks Valid=True, that no target loses traffic, and that Hubble saw no
# policy verdict into spike-probe. NS is "-" for a CCNP.
check_probe() {
	local id="$1" kind="$2" ns="$3" file="$4" name t lat m1 m2 v
	name="$(name_of "$file")"
	[[ "$(jq -c '.spec.endpointSelector.matchExpressions' "$file")" == "$PROBE_SELECTOR" ]] ||
		die "$id: the rendered probe does not carry the unsatisfiable pair"
	t="$(node_now)"
	apply_file "$file"
	if lat="$(wait_valid "$kind" "$name" "$ns" True 120)"; then
		record_case "$id.valid" probe gate "Valid=True" "Valid=True after ${lat}s" true
		record_value "$id.validSeconds" "$lat"
	else
		record_case "$id.valid" probe gate "Valid=True" \
			"Valid='$(valid_field "$kind" "$name" "$ns" status)' $(valid_field "$kind" "$name" "$ns" message)" false
	fi
	sleep "$settle"
	m1="$(targets)"
	sleep 5
	m2="$(targets)"
	record_case "$id.selects-nothing" probe gate "$ALL_OPEN / $ALL_OPEN" "$m1 / $m2" "$(is "$m1 / $m2" "$ALL_OPEN / $ALL_OPEN")"
	hubble_flows "$t" "$(node_now)" "$RUN_DIR/$id.jsonl" spike-probe
	v="$(count "$RUN_DIR/$id.jsonl" "$F_VERDICT and .destination.namespace == \"spike-probe\"")"
	record_case "$id.no-verdicts" probe gate "0 policy verdicts into spike-probe" "$v" "$(is "$v" 0)"
	delete_file "$file"
	sleep 2
}

# --- C2: the probe of a valid CNP update -------------------------------------
p="$(render_child c2-probe-valid probe)"
check_probe C2 cnp spike-probe "$p"

# --- C3: the probe of an invalid CNP update ----------------------------------
p="$(render_child c3-probe-invalid probe)"
name="$(name_of "$p")"
apply_file "$p"
if lat="$(wait_valid cnp "$name" spike-probe False 120)"; then
	msg="$(valid_field cnp "$name" spike-probe message)"
	record_case C3.invalid probe gate "Valid=False" "Valid=False after ${lat}s" true
	record_value C3.validSeconds "$lat"
	record_value C3.message "$(jq -n --arg m "$msg" '$m')"
else
	record_case C3.invalid probe gate "Valid=False" \
		"Valid='$(valid_field cnp "$name" spike-probe status)' $(valid_field cnp "$name" spike-probe message)" false
fi
# Agents reject an invalid policy, so nothing should change; judge that only
# after the same settle time as C2 and C4.
sleep "$settle"
m="$(targets)"
record_case C3.selects-nothing probe gate "$ALL_OPEN" "$m" "$(is "$m" "$ALL_OPEN")"
delete_file "$p"
sleep 2

# --- C4: the probe of a valid CCNP update ------------------------------------
p="$(render_child c4-probe-ccnp probe)"
check_probe C4 ccnp - "$p"
log "experiment C done"
```

```bash
chmod +x hack/spikes/visibility/exp-c.sh
/bin/bash -n hack/spikes/visibility/exp-c.sh && echo ok
```

Expected: `ok`.

**Step 2: Run it.** About 3 minutes.

```bash
hack/spikes/visibility/exp-c.sh 20 2>&1 | tee bin/spike-visibility/exp-c-20.log
```

**Step 3: Observe.** The hypothesis:

```text
case C0.identity-labels [control]: pass=true expected='x=true y=true none=true' observed='x=true y=true none=true'
recorded C0.targetXLabels = ["k8s:app=target",...,"k8s:policy.nomothetes.io/probe=x"]
recorded C1.selectSeconds = 2
case C1.control-selects [control]: pass=true expected='x=000 y=200 none=200' observed='x=000 y=200 none=200'
recorded C1.settleSeconds = 15
case C2.valid [gate]: pass=true expected='Valid=True' observed='Valid=True after 1s'
case C2.selects-nothing [gate]: pass=true ...
case C2.no-verdicts [gate]: pass=true expected='0 policy verdicts into spike-probe' observed='0'
case C3.invalid [gate]: pass=true expected='Valid=False' observed='Valid=False after 1s'
recorded C3.message = "L7 rules can only apply to TCP (not UDP) except for DNS rules"
case C3.selects-nothing [gate]: pass=true ...
case C4.valid [gate]: pass=true ...
case C4.selects-nothing [gate]: pass=true ...
case C4.no-verdicts [gate]: pass=true ...
experiment C done
```

```bash
RUN=$(sed -n 's/.*run directory: //p' bin/spike-visibility/exp-c-20.log | head -n 1)
jq -c 'select(.pass == false)' "$RUN/cases.jsonl"
```

**Step 4: If a control failed, debug the setup.**
- C0 fails: see T2 step 3. The probe verdict is then false for this minor (D10).
- C1 fails with `x=200`: the satisfiable selector did not select `target-x`. Check `kubectl get cnp -n spike-probe probe-control` is Valid and look at the drops: `$H observe --server localhost:4220 --namespace spike-probe --verdict DROPPED --last 20` (with the port-forward from T4 step 4).

A failed C2, C3 or C4 gate is a result, and a serious one: decision D10 makes it an M0 release blocker. Before recording it, rerun `exp-c.sh 20` once to rule out a timing fluke, and keep both run directories.

**Step 5: Commit.**

```bash
git add hack/spikes/visibility/exp-c.sh
git commit -F - <<'EOF'
chore(spike): add visibility experiment C (probe selector)

The rendered probe of a valid CNP and of a valid CCNP must be Valid and
select none of three targets (probe key x, y, absent); the probe of an
invalid update must be Valid=False. A satisfiable selector on the
probe key is the positive control.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.10-T7: Results: summarize, self-test, the full run, and the 1.20 result

**Files:**
- Create: `hack/spikes/visibility/summarize.sh`, `hack/spikes/visibility/selftest.sh`, `hack/spikes/visibility/run.sh`, `hack/spikes/visibility/README.md`, `hack/spikes/visibility/RESULTS.md`
- Create (by running): `hack/spikes/visibility/results/cilium-1.20.json`, `hack/spikes/visibility/results/cilium-1.20.md`

**Step 1: Write the summarizer.** It needs no cluster. It refuses a run directory with a case ID twice (an experiment run twice into one directory), and it writes through temporary files, so a failed summary never destroys an older result. It reads the run's `env.target` and writes a k3s floor host run (T12) to `results/k3s/`, so a k3s run can never replace a kind result or reach `VisibilityTested`.

`hack/spikes/visibility/summarize.sh`:

```bash
#!/usr/bin/env bash
# summarize.sh MINOR RUN_DIR: turns one run's case lines into
#   hack/spikes/visibility/results/cilium-1.MINOR.json (read by the
#   internal/nomoinfo test that guards VisibilityTested) and
#   hack/spikes/visibility/results/cilium-1.MINOR.md (for people).
# A k3s floor host run (env.target "k3s", T12) goes to results/k3s/ instead.
# RESULTS_DIR overrides the output directory (selftest.sh uses it).
# It needs no cluster. A verdict is true only when every gate and control case
# of its group passed and no required case is missing.
source "$(dirname "$0")/lib.sh"
[[ $# -eq 2 ]] || die "usage: $0 18|19|20 RUN_DIR"
use_minor "$1"
RUN_DIR="$2"
for f in env.json cases.jsonl recorded.jsonl; do
	[[ -f "$RUN_DIR/$f" ]] || die "$RUN_DIR/$f is missing"
done

REQUIRED="A0.baseline A1.valid A1.connectivity A1.verdicts-ingress A1.verdicts-egress
A1.no-policy-drops A1.all-forwarded A1.scope A2.visibility-allows-nothing
A2.visibility-alone-open A3.negative-control A3.restored
B1.setup B1.widening B1.revert B2.setup B2.l7-widening B2.revert B3.l4-bypass
B3.revert B4.overlap B5.l3-only B6.setup B6.dns-bypass B6.revert B7.default-allow-l7
C0.identity-labels C1.control-selects C2.valid C2.selects-nothing C2.no-verdicts
C3.invalid C3.selects-nothing C4.valid C4.selects-nothing C4.no-verdicts"

RESULTS_DIR="${RESULTS_DIR:-$SPIKE_DIR/results}"
# The nomoinfo test reads only results/cilium-1.*.json, so a k3s run in
# results/k3s/ never decides VisibilityTested (design section 16.3 item 1:
# the arm64 floor cluster gates nothing).
target="$(jq -r '.target // "kind"' "$RUN_DIR/env.json")"
case "$target" in
kind) ;;
k3s) RESULTS_DIR="$RESULTS_DIR/k3s" ;;
*) die "$RUN_DIR/env.json names an unknown target '$target'" ;;
esac
out="$RESULTS_DIR/cilium-1.$MINOR"
mkdir -p "$RESULTS_DIR"
# Write to a temporary file first, so a failed run never truncates old results.
trap 'rm -f "$out.json.tmp" "$out.md.tmp"' EXIT
jq -n --slurpfile env "$RUN_DIR/env.json" --slurpfile cases "$RUN_DIR/cases.jsonl" \
	--slurpfile rec "$RUN_DIR/recorded.jsonl" --arg required "$REQUIRED" --argjson minor "$MINOR" '
	($required | split("\\s+"; null) | map(select(. != ""))) as $req
	| ($cases | map(.id)) as $ids
	| if ($ids | length) != ($ids | unique | length) then error("duplicate case ids: run each experiment once per RUN_DIR") else . end
	| ($req - $ids) as $missing
	| def passed(g): [$cases[] | select(.group == g and .kind != "record") | .pass] | (length > 0 and all);
	{
		schema: "nomothetes.io/spike/visibility/v1",
		ciliumMinor: $minor,
		env: $env[0],
		complete: ($missing | length == 0),
		missing: $missing,
		verdict: {
			visibility: (($missing | length == 0) and passed("visibility")),
			shadowSemantics: (($missing | length == 0) and passed("shadow")),
			probe: (($missing | length == 0) and passed("probe"))
		},
		cases: $cases,
		recorded: (reduce $rec[] as $r ({}; .[$r.key] = $r.value))
	}' >"$out.json.tmp"

jq -r '
	def cell: tostring | gsub("\\|"; "\\|") | gsub("\n"; " ");
	"# Visibility spike: Cilium \(.env.cilium)\(if .env.target == "k3s" then " on the k3s floor host" else "" end)",
	"",
	(if .env.target == "k3s"
	 then "Kubernetes \(.env.kubernetes) (k3s), \(.env.nodes) \(.env.nodeArch) node, kernel \(.env.kernel), Hubble CLI \(.env.hubbleCLI), run \(.env.date). This run never decides VisibilityTested."
	 else "Kubernetes \(.env.kubernetes), kind \(.env.kind)\(if .env.nodeArch then " (\(.env.nodes) \(.env.nodeArch) nodes)" else "" end), Hubble CLI \(.env.hubbleCLI), run \(.env.date)."
	 end),
	"",
	"Verdicts: visibility **\(.verdict.visibility)**, shadow semantics **\(.verdict.shadowSemantics)**, probe **\(.verdict.probe)**. Complete: \(.complete).",
	(if (.missing | length) > 0 then "\nMissing cases: \(.missing | join(", "))" else empty end),
	"",
	"| Case | Kind | Expected | Observed | Pass |",
	"|---|---|---|---|---|",
	(.cases[] | "| \(.id) | \(.kind) | \(.expected | cell) | \(.observed | cell) | \(.pass | cell) |"),
	"",
	"## Recorded facts",
	"",
	"| Key | Value |",
	"|---|---|",
	(.recorded | to_entries[] | "| \(.key) | `\(.value | tojson | cell)` |")
' "$out.json.tmp" >"$out.md.tmp"
mv "$out.json.tmp" "$out.json"
mv "$out.md.tmp" "$out.md"

log "wrote $out.json and $out.md"
jq -c '{ciliumMinor, complete, verdict}' "$out.json"
```

**Step 2: Write the self-test for the summarizer.** The verdicts decide a product flag, so the code that computes them gets its own test. It writes synthetic runs with the real `record_case` and checks five behaviours: all pass, one gate fails, a case is missing, a case appears twice, and a k3s floor host run goes to `results/k3s/` and nowhere else.

`hack/spikes/visibility/selftest.sh`:

```bash
#!/usr/bin/env bash
# selftest.sh: checks summarize.sh offline, with synthetic runs. It needs no
# cluster and writes only under bin/spike-visibility/selftest-*.
source "$(dirname "$0")/lib.sh"
need jq

dir="$STATE_DIR/selftest-$(date -u +%Y%m%dT%H%M%SZ)"
RUN_DIR="$dir/run"
export RESULTS_DIR="$dir/results"
mkdir -p "$RUN_DIR"
fails=0
check() { # NAME GOT WANT
	if [[ "$2" == "$3" ]]; then
		log "selftest $1: ok"
	else
		log "selftest $1: got $2, want $3"
		fails=$((fails + 1))
	fi
}
verdicts() { jq -c '[.complete, .verdict.visibility, .verdict.shadowSemantics, .verdict.probe]' "$RESULTS_DIR/cilium-1.20.json"; }

jq -n '{target: "kind", cilium: "1.20.5", ciliumMinor: 20, kubernetes: "v1.33.4", kind: "v0.30.0",
	nodeImage: "n", nodes: 3, nodeArch: "arm64", kernel: "k", ciliumImage: "c", hubbleCLI: "v1.20.4",
	agnhost: "a", date: "2026-12-02T00:00:00Z"}' >"$RUN_DIR/env.json"
: >"$RUN_DIR/recorded.jsonl"
write_cases() { # VISIBILITY_SCOPE_PASS: writes every required case, all passing except A1.scope as given
	: >"$RUN_DIR/cases.jsonl"
	local id
	for id in A0.baseline A1.valid A1.connectivity A1.verdicts-ingress A1.verdicts-egress A1.no-policy-drops \
		A1.all-forwarded A2.visibility-allows-nothing A2.visibility-alone-open A3.negative-control A3.restored; do
		record_case "$id" visibility gate e o true 2>/dev/null
	done
	record_case A1.scope visibility gate e o "$1" 2>/dev/null
	for id in B1.setup B1.widening B1.revert B2.setup B2.l7-widening B2.revert B3.l4-bypass B3.revert \
		B6.setup B6.dns-bypass B6.revert; do
		record_case "$id" shadow gate e o true 2>/dev/null
	done
	for id in B4.overlap B5.l3-only B7.default-allow-l7; do
		record_case "$id" shadow record e o null 2>/dev/null
	done
	for id in C0.identity-labels C1.control-selects C2.valid C2.selects-nothing C2.no-verdicts C3.invalid \
		C3.selects-nothing C4.valid C4.selects-nothing C4.no-verdicts; do
		record_case "$id" probe gate e o true 2>/dev/null
	done
}
summ() { "$SPIKE_DIR/summarize.sh" 20 "$RUN_DIR" >/dev/null 2>&1; }

write_cases true
summ
check all-pass "$(verdicts)" '[true,true,true,true]'

write_cases false
summ
check one-gate-fails "$(verdicts)" '[true,false,true,true]'

write_cases true
grep -v '"C4.no-verdicts"' "$RUN_DIR/cases.jsonl" >"$RUN_DIR/cases.tmp"
mv "$RUN_DIR/cases.tmp" "$RUN_DIR/cases.jsonl"
summ
check missing-case "$(verdicts)" '[false,false,false,false]'

write_cases true
summ
before="$(sha256 "$RESULTS_DIR/cilium-1.20.json")"
record_case A0.baseline visibility gate e o true 2>/dev/null
if summ; then check duplicate-fails summarize-passed summarize-failed; else check duplicate-fails summarize-failed summarize-failed; fi
check duplicate-keeps-old-results "$(sha256 "$RESULTS_DIR/cilium-1.20.json")" "$before"

# A k3s floor host run (T12) lands in results/k3s/ and never in results/,
# where it would decide VisibilityTested.
exists() { if [[ -e "$1" ]]; then echo yes; else echo no; fi; }
write_cases true
cp "$RUN_DIR/env.json" "$dir/env-kind.json"
jq '.target = "k3s" | .cilium = "1.18.17" | .ciliumMinor = 18 | .kind = null | .nodeImage = null | .nodes = 1' \
	"$dir/env-kind.json" >"$RUN_DIR/env.json"
"$SPIKE_DIR/summarize.sh" 18 "$RUN_DIR" >/dev/null 2>&1 || true
check k3s-results-dir "k3s=$(exists "$RESULTS_DIR/k3s/cilium-1.18.json") results=$(exists "$RESULTS_DIR/cilium-1.18.json")" \
	"k3s=yes results=no"
cp "$dir/env-kind.json" "$RUN_DIR/env.json"

((fails == 0)) || die "selftest: $fails check(s) failed"
log "selftest passed"
```

**Step 3: Run the self-test.**

```bash
chmod +x hack/spikes/visibility/summarize.sh hack/spikes/visibility/selftest.sh
hack/spikes/visibility/selftest.sh
```

Expected (timestamps differ):

```text
10:40:01 selftest all-pass: ok
10:40:01 selftest one-gate-fails: ok
10:40:01 selftest missing-case: ok
10:40:02 selftest duplicate-fails: ok
10:40:02 selftest duplicate-keeps-old-results: ok
10:40:02 selftest k3s-results-dir: ok
10:40:02 selftest passed
```

Prove the self-test can fail. In `summarize.sh`, change `visibility: (($missing | length == 0) and passed("visibility")),` to `visibility: passed("visibility"),` and rerun it. Expected: `selftest missing-case: got [false,true,false,false], want [false,false,false,false]` and `FATAL: selftest: 1 check(s) failed`. Undo the change (the line must read exactly as in Step 1 again) and rerun: `selftest passed`.

Then change `k3s) RESULTS_DIR="$RESULTS_DIR/k3s" ;;` to `k3s) ;;` and rerun. Expected: `selftest k3s-results-dir: got k3s=no results=yes, want k3s=yes results=no` and `FATAL: selftest: 1 check(s) failed`. Undo it and rerun: `selftest passed`.

**Step 4: Write the full-run script.**

`hack/spikes/visibility/run.sh`:

```bash
#!/usr/bin/env bash
# run.sh MINOR: the whole spike for one Cilium minor (18, 19 or 20) on a
# fresh cluster: cluster up, experiments A, B and C in one run directory,
# results, cluster down. On any failure it stops and keeps the cluster.
# KEEP_CLUSTER=1 keeps the cluster after a successful run as well.
source "$(dirname "$0")/lib.sh"
[[ $# -eq 1 ]] || die "usage: $0 18|19|20"
[[ "$SPIKE_TARGET" == kind ]] || die "run.sh creates kind clusters; use run-k3s.sh for the k3s floor host"
use_minor "$1"
RUN_DIR="$STATE_DIR/runs/1.$MINOR-$(date -u +%Y%m%dT%H%M%SZ)"
export RUN_DIR
mkdir -p "$RUN_DIR"
log "run directory: $RUN_DIR"
"$SPIKE_DIR/cluster.sh" up "$MINOR"
"$SPIKE_DIR/exp-a.sh" "$MINOR"
"$SPIKE_DIR/exp-b.sh" "$MINOR"
"$SPIKE_DIR/exp-c.sh" "$MINOR"
"$SPIKE_DIR/summarize.sh" "$MINOR" "$RUN_DIR"
if [[ "${KEEP_CLUSTER:-0}" != 1 ]]; then
	"$SPIKE_DIR/cluster.sh" down "$MINOR"
fi
```

**Step 5: Write the README and the results template.**

`hack/spikes/visibility/README.md`:

````markdown
# Visibility spike (M0.10)

A time-boxed experiment, not product code. The plan is
`docs/plans/2026-12-01-m0-10-visibility-spike.md`; the results and decisions are in
`RESULTS.md` and `results/`.

It runs on kind, once per maintained Cilium minor (1.18, 1.19, 1.20), with Hubble Relay,
and answers three questions:

- **A. Visibility.** Does the `nmt-visibility` candidate (`endpointSelector: {}`,
  `ingress: [{}]`, `egress: [{}]`, `enableDefaultDeny` false both ways) allow nothing new
  and flip no endpoint to default-deny, yet make Cilium emit policy verdicts?
- **B. Shadow semantics.** On an endpoint that is already default-deny, do candidate allows
  apply at once (`widening`)? Does an L4-only or DNS `*` candidate rule switch off an
  enforcing policy's L7 filtering on that port (`l7-bypass`)?
- **C. Probe.** Does Cilium validate a probe while its unsatisfiable selector selects
  nothing, even a pod labelled `policy.nomothetes.io/probe=x`?

## Run it

Needs Docker (at least 4 CPUs and 8 GB of memory), kind v0.30.0, kubectl, helm 3.13 or
later, jq 1.6 or later, curl, and Go (the repository toolchain). The first run downloads
images, charts and the Hubble CLI. On Linux, kind's "known issues" page may ask you to
raise the inotify limits for multi-node clusters.

```bash
hack/spikes/visibility/selftest.sh   # checks summarize.sh offline, in seconds
hack/spikes/visibility/run.sh 20     # about 20 minutes; then 19 and 18
```

`run.sh` creates the cluster `nmt-vis-<minor>`, runs `exp-a.sh`, `exp-b.sh` and `exp-c.sh`
in one run directory under `bin/spike-visibility/runs/`, writes
`results/cilium-1.<minor>.json` and `.md`, and deletes the cluster. On any failure it stops
and keeps the cluster. `KEEP_CLUSTER=1` keeps it after a successful run too.

To work on one experiment:

```bash
hack/spikes/visibility/cluster.sh up 20
hack/spikes/visibility/exp-b.sh 20
hack/spikes/visibility/cluster.sh down 20
```

## Read the results

Every case has a kind:

- `control` proves the harness can see the effect it looks for. A failed control means the
  setup is broken. Fix the setup, not the expectation.
- `gate` answers a question. A failed gate with passing controls is a result. Record it;
  never edit a script to make it pass.
- `record` writes a fact down. Its `pass` is null.

A verdict (`visibility`, `shadowSemantics`, `probe`) is true only when the run is complete
and every gate and control of its group passed. `VisibilityTested` in
`internal/nomoinfo/visibility.go` must equal the visibility verdict of each committed
results file; `go test ./internal/nomoinfo/` checks it.

## Watch by hand

```bash
export KUBECONFIG=$PWD/bin/spike-visibility/kubeconfig-20
kubectl --context kind-nmt-vis-20 -n kube-system port-forward svc/hubble-relay 4220:80 >/dev/null 2>&1 &
H=bin/spike-visibility/hubble-v1.20.4
$H observe --server localhost:4220 --namespace spike-vis --type policy-verdict --print-policy-names --follow
$H observe --server localhost:4220 --namespace spike-vis --verdict DROPPED --print-policy-names --last 30
$H observe --server localhost:4220 --namespace spike-shadow --type l7 --last 30
$H observe --server localhost:4220 --namespace spike-vis --type policy-verdict -o jsonpb --last 5 |
  jq -c '.flow | {verdict, traffic_direction, policy_match_type, ingress_allowed_by, egress_allowed_by, policy_log}'
```

`policy_match_type` 4 means an allow-all entry matched; 2 means a rule with a peer and a
port matched.

## Safety

- Each cluster has its own kubeconfig under `bin/spike-visibility/` (git-ignored).
  `~/.kube/config` is never read or written.
- The scripts never exec into Cilium pods.
- `exp-a.sh` sets `enable-non-default-deny-policies` to `false` on the spike cluster and
  back to `true`. Every experiment's preflight restores `true` if an earlier run stopped
  half-way.
- Candidates and probes are rendered by `internal/render` through `spikerender`, with the
  ownerReferences removed, because no ManagedPolicy exists in the spike cluster.

## Add a Cilium minor

1. Add `CILIUM_<minor>` and `CILIUM_<minor>_CHART_DIGEST` to `versions.env` (the digest is
   the `Digest:` line that `helm pull oci://quay.io/cilium/charts/cilium --version X`
   prints) and a line for the minor in `use_minor` in `lib.sh`. If that minor does not
   support Kubernetes 1.33, the Kubernetes floor, give it its own node image first and say
   in RESULTS.md that its run is not on the floor.
2. Add the minor to the `cluster.sh` and `run.sh` usage text, then run
   `hack/spikes/visibility/run.sh <minor>` and commit `results/cilium-1.<minor>.*`.
3. Set `VisibilityTested[<minor>]` in `internal/nomoinfo/visibility.go` to what the results
   say, and run `go test ./internal/nomoinfo/`.
````

`hack/spikes/visibility/RESULTS.md`:

```markdown
# Visibility spike results

Plan: `docs/plans/2026-12-01-m0-10-visibility-spike.md` (M0.10). Raw results:
`results/cilium-1.<minor>.json` and `.md` for the kind runs, `results/k3s/cilium-1.18.json`
and `.md` for the optional k3s floor host run. Copy every value from those files; never write
a number or verdict that is not there.

Status: TEMPLATE. Task M0.10-T10 fills it in and replaces this line with the date.

## Runs

Every run is on the Kubernetes floor, 1.33 (design §16.3 item 1). The kind runs decide
`VisibilityTested`; the k3s row is the arm64 floor cluster (the k3s floor host: a Lima VM
unless another host profile was used) and decides nothing on its own (D12).

| Run | Cilium | Kubernetes | Cluster | Date (UTC) | Complete | visibility | shadowSemantics | probe |
|---|---|---|---|---|---|---|---|---|
| 1.18 | 1.18.17 | | | | | | | |
| 1.19 | 1.19.11 | | | | | | | |
| 1.20 | 1.20.5 | | | | | | | |
| k3s-1.18 | 1.18.17 | | k3s floor host (arm64 floor) | | | | | |

If T12 did not run, write "not run" and why in the k3s row's Date cell, and leave its other
cells empty.

## Gate and control cases that failed

| Run | Case | Expected | Observed |
|---|---|---|---|
| | | | |

Write "none" in the first row when every gate and control passed on every run.

## Recorded facts

| Fact | 1.18 | 1.19 | 1.20 | 1.18 on the k3s floor host (arm64 floor) |
|---|---|---|---|---|
| A0.verdictsWithoutPolicy | | | | |
| A1.validSeconds | | | | |
| A1.firstVerdictSeconds | | | | |
| A1.verdictCount | | | | |
| A1.matchTypes | | | | |
| A1.ingressAllowedBy | | | | |
| A1.egressAllowedBy | | | | |
| A1.policyLog | | | | |
| A3.deniedVerdicts | | | | |
| B1.widening.seconds | | | | |
| B1.allowedBy | | | | |
| B1.policyLog | | | | |
| B4.overlap (observed) and B4.overlapBypass | | | | |
| B5.l3-only (observed) and B5.l3OnlyBypass | | | | |
| B7.default-allow-l7 (observed) and B7.proxied | | | | |
| C1.selectSeconds | | | | |
| C2.validSeconds | | | | |
| C3.validSeconds and C3.message | | | | |
| C4.validSeconds | | | | |

## Decisions

Fill the Outcome column with what the rule gives, citing the minor and case.

| ID | Question | Rule | Outcome |
|---|---|---|---|
| D1 | Is the visibility candidate safe and useful on minor m? (A) | `verdict.visibility` true: `VisibilityTested[m] = true` (T9), so nomothetes-info reports `visibilityTested: true` and M1's `observe enable` runs on m. False: the flag stays false and `observe enable` refuses m unless the human gives `--accept untested` (design §6, §16.2 item 7). | |
| D2 | What if visibility fails everywhere? | If `verdict.visibility` is false on all three minors, M1 does not ship `observe enable` as designed: it builds the opt-in NEW-trace subscription that design §8 walkthrough 2 names as the fallback, and the owner revisits §16.2 item 7. | |
| D3 | Must `observe enable` check `enable-non-default-deny-policies`? (A3) | A3.negative-control passing shows the visibility candidate becomes deny-all when the setting is off. Then M1's `observe enable` refuses unless `nomoinfo.CiliumConfig.ShadowSafe()` is true (DESIGN DEVIATION), and A3 is the evidence for design §16.3 item 8: M0.03's `ShadowUnsafe` deletes existing candidate children, `nmt-visibility` included, when the setting is false, missing or unreadable. A3 shows the false case; a missing or unreadable setting counts as unsafe too, because the operator cannot show that a candidate would stay non-enforcing. If A3 did not flip on a minor, the visibility verdict there is false (the harness could not see a flip); investigate before trusting any shadow evidence on that minor. | |
| D4 | How does Hubble credit a visibility verdict? (A1 facts) | M2's would-drop rule (design §6: FORWARDED, match `all`, `allowed_by` empty or only the synthesized allow-any rule) must accept exactly the recorded `A1.matchTypes`, `A1.ingressAllowedBy` and `A1.egressAllowedBy` per minor. If `A1.policyLog` lacks `nmt:c:`, M2 must not use the log value to recognise visibility verdicts; it keys on the endpoint and the reserved MP name, as design §6 says. | |
| D5 | Is widening real? (B1, B2) | Both pass: M0.06's CNP-011 (consent `widening`) and its rule that same-type L7 rules combine (widening, not bypass) stay. A failure on a minor means principle 5 overstates widening there; CNP-011 stays (conservative) unless the owner narrows it. | |
| D6 | Is l7-bypass real for L4-only and DNS `*`? (B3, B6) | Both pass: M0.06's CNP-009 (consent `l7-bypass`) stays. A failure on a minor means CNP-009 over-reports there; it stays (conservative) unless the owner narrows it. | |
| D7 | Does an overlapping selector bypass L7? (B4) | `bypass` on every minor: M0.06's peer-overlap rule stands. `filtered` on a minor: M0.06 may narrow l7-bypass to identical selectors on that minor (optional follow-up; the current rule is safe). `unknown` (the candidate never took effect): keep the current rule and rerun `exp-b.sh` on that minor before deciding. | |
| D8 | Does an L3-only allow bypass L7? (B5) | `filtered` on every minor: M0.06 T11 may stop counting L3-only allows in `bypassPorts` (follow-up). `bypass` or `unknown` on any minor: keep counting them. Either way, M0.09's `TestCandidateL7Bypass` L3-only subtest then asserts the recorded result per minor instead of logging it; if its logs disagree with B5, rerun both before deciding. | |
| D9 | Does verbatim first-policy L7 drop or proxy traffic? (B7) | Design §16.3 item 7 already keeps the first-policy L4 and DNS `*` reduction, so B7 only records the evidence for it. Every request 200 on every minor confirms the L7 allow-all on endpoints that are not default-deny (since 1.18.0): verbatim L7 would not filter. `B7.proxied` true confirms the traffic would still go through Envoy: the proxy cost the reduction avoids. If B7 shows drops or no proxying on some minor, add a follow-up for the owner; the reduction stays unless the owner changes §16.3 item 7. | |
| D10 | Is the probe sound? (C) | `verdict.probe` true on every minor: M0.02's `Probe` and M0.03's probe flow stand; M0.09 keeps the regression test (design §11). False on any minor: **M0 release blocker.** M0.03 must not trust probe results on that minor until M0.02 redesigns the unsatisfiable selector and this spike passes again. | |
| D11 | Are the timeouts and windows long enough? (timings) | A probe that times out holds the update (`Accepted=Unknown Pending`, retried; design §16.3 item 2), so a short timeout delays updates but never lets one through unvalidated. Any `validSeconds` above 60: keep M0.03's 2-minute probe timeout and note the margin; above 100: raise it. Any policy change taking effect later than 8 s (`B1.widening.seconds`, `B1.revert.seconds`, `B3.revert.seconds`, `B6.dns-bypass.seconds`, `B6.revert.seconds`): M1 must widen the 10-second transition window (design §4). A k3s floor host timing over these limits does not change this outcome on its own (D12), but it goes to the owner as a follow-up, because the floor cluster is a supported cluster; on the Lima VM, note that its timings come from a VM on the workstation. | |
| D12 | Does the arm64 floor cluster agree? (T12, the k3s floor host) | The k3s row never changes a verdict, `VisibilityTested` or another decision's outcome on its own (design §16.3 item 1: the arm64 floor cluster gates nothing; `results/k3s/` is never read by the nomoinfo test). Each k3s verdict that matches kind 1.18 confirms that result on k3s, arm64 with its own kernel, one node, kube-proxy replacement and a VXLAN tunnel (on the Lima VM: a virtual machine under Apple's Virtualization.framework, not arm64 server hardware). A k3s gate that fails while its controls pass and kind 1.18 passes it is a finding: rerun `run-k3s.sh` once, keep both run directories, and add a follow-up for the owner; for a probe gate (C2 to C4), tell the owner at once, because D10 applies to the floor if the owner judges it real. A failed k3s control means the floor host's setup is wrong: a follow-up for M0.09. Not run: say why in the Runs table. | |

## Follow-ups

List one line per follow-up, naming the work package that owns it, or write "none".

- [ ]
```

**Step 6: Check the syntax of every script, then commit the tooling.**

```bash
chmod +x hack/spikes/visibility/run.sh
for f in hack/spikes/visibility/*.sh; do /bin/bash -n "$f" || echo "FAIL $f"; done
git add hack/spikes/visibility/summarize.sh hack/spikes/visibility/selftest.sh hack/spikes/visibility/run.sh hack/spikes/visibility/README.md hack/spikes/visibility/RESULTS.md
git commit -F - <<'EOF'
chore(spike): summarize visibility spike runs into results files

summarize.sh turns one run into results/cilium-1.MINOR.json and .md
with three verdicts (visibility, shadowSemantics, probe), each true
only for a complete run whose gate and control cases all passed.
selftest.sh checks it offline. run.sh runs the whole spike for one
minor on a fresh kind cluster. A k3s floor host run goes to results/k3s/,
which never decides VisibilityTested. Add the README and the
RESULTS.md template, with a column for the arm64 floor cluster.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

Expected: the `for` loop prints nothing.

**Step 7: Run the official 1.20 spike on a fresh cluster.** Delete the shakedown cluster first, so the result does not depend on anything T4 to T6 left behind.

```bash
hack/spikes/visibility/cluster.sh down 20
hack/spikes/visibility/run.sh 20 2>&1 | tee bin/spike-visibility/run-20.log
```

Expected: about 20 minutes, the experiment logs of T4 to T6, then:

```text
10:59:58 wrote <repo>/hack/spikes/visibility/results/cilium-1.20.json and <repo>/hack/spikes/visibility/results/cilium-1.20.md
{"ciliumMinor":20,"complete":true,"verdict":{"visibility":true,"shadowSemantics":true,"probe":true}}
Deleting cluster "nmt-vis-20" ...
```

The verdict line is the hypothesis. Whatever it says is the result. If `run.sh` stops early, it keeps the cluster: find the cause with T4 to T6 step 4, then run `hack/spikes/visibility/cluster.sh down 20` and `run.sh 20` again. Never stitch a result together from several run directories.

**Step 8: Read the result.**

```bash
jq -c '{complete, missing, verdict, env: .env.cilium}' hack/spikes/visibility/results/cilium-1.20.json
jq -r '.cases[] | select(.kind != "record" and .pass == false) | .id' hack/spikes/visibility/results/cilium-1.20.json
```

Read `results/cilium-1.20.md` from top to bottom as well; the record cases and recorded facts are there.

**Step 9: Commit the result.**

```bash
git add hack/spikes/visibility/results/cilium-1.20.json hack/spikes/visibility/results/cilium-1.20.md
git commit -F - <<'EOF'
docs(spike): record the visibility spike result for Cilium 1.20.5

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.10-T8: Run Cilium 1.19 and 1.18

**Files:**
- Create (by running): `hack/spikes/visibility/results/cilium-1.19.json`, `.md`, `hack/spikes/visibility/results/cilium-1.18.json`, `.md`

**Step 1: Run 1.19, then 1.18.** Run them one after the other; two kind clusters at once need twice the memory.

```bash
hack/spikes/visibility/run.sh 19 2>&1 | tee bin/spike-visibility/run-19.log
hack/spikes/visibility/run.sh 18 2>&1 | tee bin/spike-visibility/run-18.log
```

Expected: each ends with its `{"ciliumMinor":N,"complete":true,...}` line and the cluster deletion. Hypothesis: as for 1.20, except that `B4.overlapBypass` may read `filtered` and `A1.ingressAllowedBy` may be an empty list on 1.18.

**Step 2: Check that each result used the pinned versions.**

```bash
for m in 18 19 20; do jq -r '[.ciliumMinor, .env.cilium, .env.kubernetes, .env.kind, .env.hubbleCLI, .complete] | @tsv' "hack/spikes/visibility/results/cilium-1.$m.json"; done
```

Expected:

```text
18	1.18.17	v1.33.4	v0.30.0	v1.20.4	true
19	1.19.11	v1.33.4	v0.30.0	v1.20.4	true
20	1.20.5	v1.33.4	v0.30.0	v1.20.4	true
```

**Step 3: Commit.**

```bash
git add hack/spikes/visibility/results/cilium-1.19.json hack/spikes/visibility/results/cilium-1.19.md hack/spikes/visibility/results/cilium-1.18.json hack/spikes/visibility/results/cilium-1.18.md
git commit -F - <<'EOF'
docs(spike): record the visibility spike results for Cilium 1.19 and 1.18

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.10-T9: Set VisibilityTested from the results

This is the product change, so it is test-first. The test makes the table follow the committed results in both directions: a passing minor must be listed, and a minor can be listed only with a passing, complete results file. Nobody can flip a minor to tested by hand. Only the kind results in `results/` count: `TestReadSpikeResults` also proves that a k3s floor host result in `results/k3s/` (T12) is never read, because the arm64 floor cluster gates nothing (design §16.3 item 1).

**Files:**
- Create: `internal/nomoinfo/visibility_test.go`
- Modify: `internal/nomoinfo/visibility.go` (M0.10 owns its contents; M0.04 created it)
- Modify: `internal/nomoinfo/publisher_test.go` (two tests; M0.04 owns the file)

**Step 1: Write the failing test.**

`internal/nomoinfo/visibility_test.go`:

```go
package nomoinfo

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"
)

// spikeResultsDir holds one file per Cilium minor, written by
// hack/spikes/visibility/summarize.sh (work package M0.10).
const spikeResultsDir = "../../hack/spikes/visibility/results"

// spikeResult is the part of a results file this test reads.
type spikeResult struct {
	Schema      string `json:"schema"`
	CiliumMinor int    `json:"ciliumMinor"`
	Complete    bool   `json:"complete"`
	Verdict     struct {
		Visibility *bool `json:"visibility"`
	} `json:"verdict"`
}

var resultFileRE = regexp.MustCompile(`^cilium-1\.(\d+)\.json$`)

// readSpikeResults returns the visibility verdict per minor: true only for a
// complete run whose visibility verdict passed.
func readSpikeResults(t *testing.T, dir string) map[int]bool {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, "cilium-1.*.json"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[int]bool{}
	for _, p := range paths {
		m := resultFileRE.FindStringSubmatch(filepath.Base(p))
		if m == nil {
			t.Errorf("%s: unexpected file name", p)
			continue
		}
		minor, err := strconv.Atoi(m[1])
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var r spikeResult
		if err := json.Unmarshal(b, &r); err != nil {
			t.Errorf("%s: %v", p, err)
			continue
		}
		switch {
		case r.Schema != "nomothetes.io/spike/visibility/v1":
			t.Errorf("%s: schema %q", p, r.Schema)
		case r.CiliumMinor != minor:
			t.Errorf("%s: ciliumMinor is %d, the file name says %d", p, r.CiliumMinor, minor)
		case r.Verdict.Visibility == nil:
			t.Errorf("%s: verdict.visibility is missing", p)
		default:
			out[minor] = r.Complete && *r.Verdict.Visibility
		}
	}
	return out
}

// The table must say exactly what the committed spike results say: a minor is
// tested only with a complete, passing run on record, and a recorded failure
// can never be flipped to true by hand.
func TestVisibilityTestedMatchesSpikeResults(t *testing.T) {
	results := readSpikeResults(t, spikeResultsDir)
	for minor, passed := range results {
		if VisibilityTested[minor] != passed {
			t.Errorf("VisibilityTested[%d] = %v, but results/cilium-1.%d.json says %v",
				minor, VisibilityTested[minor], minor, passed)
		}
	}
	for minor, tested := range VisibilityTested {
		if _, ok := results[minor]; tested && !ok {
			t.Errorf("VisibilityTested[%d] is true, but there is no results/cilium-1.%d.json", minor, minor)
		}
	}
}

// A minor the spike never ran, such as a future 1.21, is untested.
func TestVisibilityTestedUnknownMinorIsFalse(t *testing.T) {
	for _, minor := range []int{0, 17, 99} {
		if VisibilityTested[minor] {
			t.Errorf("VisibilityTested[%d] must be false", minor)
		}
	}
}

// readSpikeResults itself: an incomplete run or a failed verdict is false.
func TestReadSpikeResults(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("cilium-1.18.json", `{"schema":"nomothetes.io/spike/visibility/v1","ciliumMinor":18,"complete":true,"verdict":{"visibility":true}}`)
	write("cilium-1.19.json", `{"schema":"nomothetes.io/spike/visibility/v1","ciliumMinor":19,"complete":false,"verdict":{"visibility":true}}`)
	write("cilium-1.20.json", `{"schema":"nomothetes.io/spike/visibility/v1","ciliumMinor":20,"complete":true,"verdict":{"visibility":false}}`)
	write("cilium-1.20.md", "not read")
	// A k3s floor host run (results/k3s/, M0.10-T12) never decides the flag:
	// design §16.3 item 1 says the arm64 floor cluster gates nothing.
	if err := os.Mkdir(filepath.Join(dir, "k3s"), 0o700); err != nil {
		t.Fatal(err)
	}
	write("k3s/cilium-1.18.json", `{"schema":"nomothetes.io/spike/visibility/v1","ciliumMinor":18,"complete":true,"verdict":{"visibility":false}}`)
	got := readSpikeResults(t, dir)
	want := map[int]bool{18: true, 19: false, 20: false}
	if len(got) != len(want) {
		t.Fatalf("readSpikeResults = %v, want %v", got, want)
	}
	for minor, w := range want {
		if got[minor] != w {
			t.Errorf("minor %d = %v, want %v", minor, got[minor], w)
		}
	}
}
```

**Step 2: Run it and watch it fail.**

```bash
go test ./internal/nomoinfo/
```

Expected, if all three visibility verdicts are true (the lines come in any order):

```text
--- FAIL: TestVisibilityTestedMatchesSpikeResults (0.00s)
    visibility_test.go:77: VisibilityTested[18] = false, but results/cilium-1.18.json says true
    visibility_test.go:77: VisibilityTested[19] = false, but results/cilium-1.19.json says true
    visibility_test.go:77: VisibilityTested[20] = false, but results/cilium-1.20.json says true
FAIL
FAIL	github.com/nomothetes/nomothetes/internal/nomoinfo	0.4s
```

There is one line per minor whose visibility verdict is true. If no verdict is true, the test passes already: the empty table is correct. Then skip Steps 3 to 7 and commit the test alone:

```bash
gofmt -l internal/nomoinfo/visibility_test.go
git add internal/nomoinfo/visibility_test.go
git commit -F - <<'EOF'
test(nomoinfo): tie VisibilityTested to the visibility spike results

No Cilium minor passed the visibility spike, so the table stays empty;
see hack/spikes/visibility/RESULTS.md. The test keeps it in step with
the committed results.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

**Step 3: Fill the table.** Replace the whole file. Keep a line only for each minor whose results file has `"visibility": true` and `"complete": true`; the version below assumes all three passed.

`internal/nomoinfo/visibility.go`:

```go
package nomoinfo

// VisibilityTested records, per Cilium minor, whether the visibility spike
// passed (Capabilities.VisibilityTested). Work package M0.10 owns this table.
//
// A minor is true only when hack/spikes/visibility/results/cilium-1.<minor>.json
// records a complete run whose visibility verdict passed;
// TestVisibilityTestedMatchesSpikeResults enforces that. A k3s floor host run
// in results/k3s/ never counts (design section 16.3 item 1). A minor that is not
// listed, such as a new Cilium release, is untested, so `nomo observe enable`
// (M1) refuses it unless the human gives --accept untested (design section 6).
var VisibilityTested = map[int]bool{
	18: true,
	19: true,
	20: true,
}
```

**Step 4: Run the package tests.**

```bash
go test ./internal/nomoinfo/
```

Expected, when minor 20 passed: two of M0.04's publisher tests now get in the way, because they were written for an empty table:

```text
--- FAIL: TestPublishOnceWritesInfo (0.05s)
    publisher_test.go:142: capabilities: {NetworkPolicyAPIPresent:true VisibilityTested:true}
--- FAIL: TestVisibilityTestedMatchesSpikeResults (0.00s)
    visibility_test.go:77: VisibilityTested[20] = false, but results/cilium-1.20.json says true
FAIL
```

The first asserts that the flag is false. The second failure is caused by `TestVisibilityTestedFollowsTheCiliumMinor`, which runs earlier: it sets `VisibilityTested[20] = true` and its cleanup deletes the key, so every later test sees an untested 1.20.

If minor 20 did not pass, Step 4 passes already. Apply Step 5 anyway, so the publisher tests follow the table whatever it holds.

**Step 5: Fix both publisher tests.** They should check that the publisher reports what the table says, and leave the table as they found it. In `internal/nomoinfo/publisher_test.go`:

Replace

```go
	case !info.Capabilities.NetworkPolicyAPIPresent || info.Capabilities.VisibilityTested:
```

with

```go
	case !info.Capabilities.NetworkPolicyAPIPresent || info.Capabilities.VisibilityTested != VisibilityTested[20]:
```

and in `TestVisibilityTestedFollowsTheCiliumMinor` replace

```go
	VisibilityTested[20] = true
	t.Cleanup(func() { delete(VisibilityTested, 20) })
```

with

```go
	old, had := VisibilityTested[20]
	VisibilityTested[20] = true
	t.Cleanup(func() {
		if had {
			VisibilityTested[20] = old
		} else {
			delete(VisibilityTested, 20)
		}
	})
```

These edit a file M0.04 owns; they change no signature, so they are not a CONTRACT CHANGE.

**Step 6: Run everything.**

```bash
go test ./internal/nomoinfo/
gofmt -l internal/nomoinfo/visibility.go internal/nomoinfo/visibility_test.go internal/nomoinfo/publisher_test.go
make lint
make test
```

Then run the package once more in random order, which shows that no test leaves the table changed:

```bash
go test -count=3 -shuffle=on ./internal/nomoinfo/
```

Expected: `ok  	github.com/nomothetes/nomothetes/internal/nomoinfo` from each `go test`; `gofmt -l` prints nothing (if it prints a file, run `gofmt -w` on that file only); `make lint` ends with `0 issues.`; `make test` passes.

Check that the test guards both directions. Temporarily set `"visibility": false` in `results/cilium-1.19.json` and move `results/cilium-1.18.json` away:

```bash
cp hack/spikes/visibility/results/cilium-1.19.json bin/spike-visibility/c19.json
mv hack/spikes/visibility/results/cilium-1.18.json bin/spike-visibility/c18.json
jq '.verdict.visibility = false' bin/spike-visibility/c19.json >hack/spikes/visibility/results/cilium-1.19.json
go test -run TestVisibilityTested ./internal/nomoinfo/
mv bin/spike-visibility/c18.json hack/spikes/visibility/results/cilium-1.18.json
mv bin/spike-visibility/c19.json hack/spikes/visibility/results/cilium-1.19.json
git status --porcelain hack/spikes/visibility/results/
```

Expected: two failures, `VisibilityTested[19] = true, but results/cilium-1.19.json says false` and `VisibilityTested[18] is true, but there is no results/cilium-1.18.json`; then `git status` prints nothing (both files are back).

**Step 7: Commit.**

```bash
git add internal/nomoinfo/visibility.go internal/nomoinfo/visibility_test.go internal/nomoinfo/publisher_test.go
git commit -F - <<'EOF'
feat(nomoinfo): mark the Cilium minors that passed the visibility spike

VisibilityTested now lists every minor whose committed spike result is
complete with a passing visibility verdict. A test ties the table to
hack/spikes/visibility/results in both directions. The publisher test
compares the reported flag with the table instead of false, and
TestVisibilityTestedFollowsTheCiliumMinor restores the entry it sets.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

If some minors failed, list them in the body ("Cilium 1.18 is not marked: see RESULTS.md").

### M0.10-T10: Record the results and the decisions

**Files:**
- Modify: `hack/spikes/visibility/RESULTS.md`

**Step 1: Print the values to copy.** The loops read the three kind results and, if T12 ran, the k3s floor host result; a run that is missing prints `missing:` and is skipped.

```bash
R=hack/spikes/visibility/results
for f in $R/cilium-1.18.json $R/cilium-1.19.json $R/cilium-1.20.json $R/k3s/cilium-1.18.json; do
  if [ ! -f "$f" ]; then echo "missing: $f"; continue; fi
  jq -r '(if .env.target == "k3s" then "k3s-1.\(.ciliumMinor)" else "1.\(.ciliumMinor)" end) as $run
    | (if .env.target == "k3s" then "k3s floor host: k3s, \(.env.nodes) \(.env.nodeArch) node, kernel \(.env.kernel)" else "kind \(.env.kind), \(.env.nodes) \(.env.nodeArch) nodes" end) as $cluster
    | "| \($run) | \(.env.cilium) | \(.env.kubernetes) | \($cluster) | \(.env.date) | \(.complete) | \(.verdict.visibility) | \(.verdict.shadowSemantics) | \(.verdict.probe) |"' "$f"
done
for f in $R/cilium-1.18.json $R/cilium-1.19.json $R/cilium-1.20.json $R/k3s/cilium-1.18.json; do
  if [ ! -f "$f" ]; then continue; fi
  jq -r '(if .env.target == "k3s" then "k3s-1.\(.ciliumMinor)" else "1.\(.ciliumMinor)" end) as $run
    | .cases[] | select(.kind != "record" and .pass == false) | "| \($run) | \(.id) | \(.expected) | \(.observed) |"' "$f"
done
for f in $R/cilium-1.18.json $R/cilium-1.19.json $R/cilium-1.20.json $R/k3s/cilium-1.18.json; do
  if [ ! -f "$f" ]; then continue; fi
  echo "== $f"
  jq -r '.recorded | to_entries[] | "\(.key)\t\(.value | tojson)"' "$f"
  jq -r '.cases[] | select(.kind == "record") | "\(.id)\t\(.observed)"' "$f"
done
```

**Step 2: Fill in RESULTS.md.** Replace the status line with `Status: filled in on <date> from the results files.` Paste the Runs rows and the failed-case rows (or "none"). In the `k3s-1.18` row's Cluster cell, after the printed text, name the host profile T12 used (`lima` unless `NOMO_K3S_HOST` named another), as T12 step 8's commit message records it. If T12 did not run, write `not run: <why>` in the Date cell of the `k3s-1.18` row (for example `not run: the Lima VM did not start on this workstation (M0.09-T18 record)` or `not run: cut from the time box`). Fill the Recorded facts table from the third loop, with the k3s values in the last column (or "not run"). For each decision D1 to D12, write the outcome the rule gives, naming the runs and cases, for example `D8: B5.l3OnlyBypass is "bypass" on 1.18, 1.19 and 1.20, so M0.06 keeps counting L3-only allows.` or `D12: the k3s floor host agrees with kind 1.18 on every gate and control.` Under Follow-ups, add one line per action the outcomes create, with its owner (for example `- [ ] M0.06: narrow l7-bypass to identical selectors on 1.18 (D7)`), or "none".

**Step 3: Check that RESULTS.md agrees with the code.** Every kind minor whose visibility cell says `true` must be in `VisibilityTested`, and the k3s row must not matter:

```bash
grep -E '^\| 1\.(18|19|20) \| 1\.(18|19|20)\.' hack/spikes/visibility/RESULTS.md
grep -E '^[[:space:]]+[0-9]+: true,' internal/nomoinfo/visibility.go
```

Expected: three kind rows, and the minors marked `true` in their seventh column (visibility) are exactly the minors in the second output. The `k3s-1.18` row does not match the first pattern: it never counts.

**Step 4: Commit.**

```bash
git add hack/spikes/visibility/RESULTS.md
git commit -F - <<'EOF'
docs(spike): record the visibility spike results and decisions

Fill RESULTS.md from the three kind results files and, if it ran, the
k3s floor host run: verdicts per run, failed cases, recorded facts,
the outcome of decisions D1 to D12 and the follow-ups they create.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

### M0.10-T11: Final verification

**Files:** none (verification only).

**Step 1: Run every check.**

```bash
hack/spikes/visibility/selftest.sh
for f in hack/spikes/visibility/*.sh; do /bin/bash -n "$f" || echo "FAIL $f"; done
SC=bin/shellcheck-v0.11.0; [ -x "$SC" ] || SC=shellcheck
"$SC" --external-sources --source-path=SCRIPTDIR hack/spikes/visibility/*.sh && echo "shellcheck clean"
make fmt-check
make lint
make test
go list -m k8s.io/api sigs.k8s.io/controller-runtime
git diff --stat "$(cat bin/spike-visibility/base-commit)" -- go.mod go.sum
kind get clusters 2>/dev/null | grep '^nmt-vis-' || echo "no spike clusters"
git status --porcelain
```

Expected:
- `selftest passed`; the `for` loop prints nothing; `shellcheck clean` (v0.11.0, as in T1 step 5, over all nine scripts); `make fmt-check` prints nothing; `make lint` ends with `0 issues.`; `make test` passes.
- If the shellcheck line prints `shellcheck: command not found`: once M0.09-T14 has merged, `make shellcheck` installs `bin/shellcheck-v0.11.0` (and checks these scripts too), so run it and then this line again; before that, note in the pull request that M0.09-T14 will check them.
- `k8s.io/api v0.37.3` and `sigs.k8s.io/controller-runtime v0.25.3`.
- The `git diff --stat` against the commit recorded in T1 step 1 prints nothing: the spike added no dependency.
- `no spike clusters`.
- `git status --porcelain` prints nothing.

**Step 2: Check that M0 has one agnhost pin.** M0.09's e2e suites and this spike must use the same agnhost reference (see "Pinned versions"). The command lists every distinct agnhost reference in `versions.env` and in M0.09's `test/e2e`. If `test/e2e` does not exist yet, grep skips it and only the spike's pin prints.

```bash
grep -rhoE 'registry\.k8s\.io/e2e-test-images/agnhost:[^"[:space:]]+' hack/spikes/visibility/versions.env test/e2e 2>/dev/null | sort -u
```

Expected: exactly one line.

```text
registry.k8s.io/e2e-test-images/agnhost:2.66.1@sha256:6e2eef87d0dc77e070a7549bc5fdfa290c0fefe3359eb33c2ad1eda692fe66a4
```

A second line (for example `agnhost:2.61@sha256:101f3357...`) means M0.09 has not moved to the shared pin yet. Do not change `versions.env`: the results were measured with 2.66.1. Tell the owner, so M0.09 adopts this reference.

**Step 3: Check that every run is on the Kubernetes floor.** The floor is `version.KubernetesFloor` (M0.01-T29; design §16.3 item 1). The kind node image and the k3s floor host's k3s must be on that minor, and so must every committed result.

```bash
grep -E '^[[:space:]]*KubernetesFloor = ' internal/version/floor.go
bash -c 'source hack/spikes/visibility/versions.env; k="${KIND_NODE_IMAGE#*:v}"; s="${K3S_FLOOR_VERSION#v}"; echo "kind=${k%.*@*} k3s=${s%.*}"'
R=hack/spikes/visibility/results
for f in $R/cilium-1.18.json $R/cilium-1.19.json $R/cilium-1.20.json $R/k3s/cilium-1.18.json; do
  if [ -f "$f" ]; then jq -r '"\(.env.target // "kind") \(.env.kubernetes)"' "$f"; fi
done | sort -u
grep -h -E '^(K3S_FLOOR_VERSION|K3S_VERSION)=' hack/spikes/visibility/versions.env hack/k3s/k3s.env 2>/dev/null | sed 's/^[A-Z0-9_]*=//' | sort -u
```

Expected (the `k3s v1.33.13+k3s2` result line only if T12 ran):

```text
	KubernetesFloor = "1.33"
kind=1.33 k3s=1.33
k3s v1.33.13+k3s2
kind v1.33.4
v1.33.13+k3s2
```

The last line is the floor host's k3s version as `versions.env` and M0.09's `hack/k3s/k3s.env` pin it; two lines there mean they disagree, and the one M0.09 runs wins (change `versions.env` in a dedicated commit and rerun T12). If the floor has moved, the spike no longer runs on it: give `versions.env` a node image and k3s version on the new floor in a dedicated commit, and rerun every minor.

**Step 4: If T12 ran, check that the k3s floor host was left clean.** `run-k3s.sh` removes the spike's namespaces and restores `cilium-config`; this confirms it, through M0.09's tunnel as in T12 step 5. `NOMO_K3S_HOST` picks the host profile, as in T12 (default `lima`).

```bash
bash -c 'source hack/k3s/lib.sh; require_floor; tunnel_up
  k() { kubectl --kubeconfig "$KUBECONFIG_PATH" --context "$FLOOR_CONTEXT" "$@"; }
  k get namespaces spike-vis spike-peer spike-shadow spike-probe --ignore-not-found
  k get ccnp probe-cluster-nmt-probe --ignore-not-found
  k -n kube-system get configmap cilium-config -o json | jq -r ".data[\"enable-non-default-deny-policies\"]"'
```

Expected: nothing from the first two commands, then `true`. Otherwise run T12 step 6's command with `run-k3s.sh clean` in place of `run-k3s.sh`. If the Lima VM is stopped (the workstation slept or restarted; `hack/k3s/vm.sh status` prints `status=Stopped`), start it with `hack/k3s/vm.sh up` and check again: in the spike of 2026-12-11 k3s and Cilium came back by themselves within about 50 s of a `limactl start`, on a new ssh port, which `lib.sh` reads from Lima's `ssh.config` on every call. On another host that does not answer, note it and check when it is back.

Then, on the Lima VM only, delete it to free the workstation's memory and disk. `vm.sh down` deletes the VM (`limactl delete --force nomo-floor`), it does not stop it, and removes `bin/k3s/lima/kubeconfig` and `bin/k3s/lima/image`:

```bash
hack/k3s/vm.sh down; echo "exit=$?"
hack/k3s/vm.sh status
```

Expected: Lima's delete lines, ending ``Deleted `nomo-floor` (`<your home>/.lima/nomo-floor`)`` (verified on this Mac on 2026-12-11 (spike), 1 s), then `deleted the Lima VM nomo-floor` and `exit=0`; then `lima=v2.3.1 instance=nomo-floor status=absent`. Lima's image cache (`~/Library/Caches/lima`) and `bin/lima` stay, so the next T12 step 5 creates the VM again without a download. Never delete or rebuild another host here.

**Step 5: Nothing to commit.** If Step 1 to Step 4 found a problem, fix it in the task that owns the file and commit there.

### M0.10-T12: Optional: the spike on the k3s floor host

**Runs after T8 and before T10** (see "Task order"); it may come before or after T9. Steps 1 to 4 need no floor host and take about 15 minutes; do them in any case, so the tooling exists for later reruns (design §12). Steps 5 to 8 run on the k3s floor host. By default that is a Lima VM on this workstation, which the executing workflow brings up, rebuilds and takes down itself, so these steps no longer wait for a machine that may be down. They are still optional: they are the first thing to cut when the time box runs short, and T10 writes "not run" and why in the k3s row when they are cut, when M0.09-T17's `hack/k3s/` is not in the tree yet, or when the Lima VM cannot run on this workstation (M0.09-T18 step 1 records that; step 5 here stops the same way if it finds out first).

**Why.** Design §11 and §12 call for an arm64 floor cluster where the floor is tested for real, and §11 says it "needs Relay for the visibility spike". The kind runs already use Kubernetes 1.33, the floor, so this run adds what kind cannot: k3s (kube-controller-manager inside the k3s process), arm64 with its own kernel, one node, Cilium's kube-proxy replacement with socket LB (the k3s server flags do not disable k3s's own kube-proxy), a VXLAN tunnel, `k8sServiceHost` 127.0.0.1 port 6443, and M0.09's Cilium values. It decides nothing on its own (design §16.3 item 1; decision D12).

**The floor host.** Until 2026-12-11 this task ran on the DGX Spark, which was rebuilt as the floor cluster on 2026-12-03 with the owner's go-ahead (appendix; history). *Superseded 2026-12-11: the Spark was wiped and left M0. Nothing in this plan may reach it.* The floor host is now the host profile that `NOMO_K3S_HOST` names (default `lima`, the file `hack/k3s/hosts/lima.env` of M0.09-T17). The Lima profile is a VM on this workstation created from M0.09's pinned Lima release (`bin/lima/bin/limactl`) and VM template (`hack/k3s/lima.yaml`: vmType `vz`, arch `aarch64`, Ubuntu 24.04's dated arm64 cloud image by digest, 4 CPUs, 8GiB, 40GiB, no host mounts, no containerd of Lima's own, and the catch-all ignore rule, so no port is forwarded but ssh; no `plain` key). It runs exactly the Spark's pins: k3s v1.33.13+k3s2 by sha256 with the same server flags, the Cilium 1.18.17 chart with the same values, Hubble Relay on. Lima names the guest after the instance, so for the instance `nomo-floor` the hostname, the k3s node and the ssh host are all `lima-nomo-floor`, and the workstation reaches it as `ssh -F ~/.lima/nomo-floor/ssh.config lima-nomo-floor`, with a port Lima picks anew at every start (so nothing keeps it).

Verified on this Mac on 2026-12-11 (spike; macOS 27, Apple M3, Lima v2.3.1, this template at 3 CPUs, 5GiB and 30GiB, instance `nomo-floor-spike`; appendix): the VM was created in 46 s with a cold image cache and ran kernel `6.8.0-147-generic` with cgroup v2 and passwordless `sudo -n`; the guest hostname and k3s node were `lima-<instance>`; Lima logged `TCP (except for SSH) and UDP port forwarding is disabled` and listened on the Mac only on 127.0.0.1; M0.09's `node.sh` (under its earlier `hack/spark` names) installed k3s v1.33.13+k3s2 in 11 s; `lib.sh`'s tunnel listened only on 127.0.0.1:16443 and closed on `tunnel_down`; Cilium 1.18.17 with the Spark's values reported Cilium, Operator, Envoy DaemonSet and Hubble Relay OK after 74 s (88 s after a rebuild); a CNP got `Valid=True` within 2 s and one with four empty rule lists `Valid=False`; Hubble Relay answered `hubble status` with `Connected Nodes: 1/1` through a loopback port-forward; and a rebuild's guest reboot reset the VM in place in about 17 s. Not verified: plain mode (not used), the 4 CPU and 8 GiB size, the guest clock's skew at start and after the Mac sleeps (Lima only logged that its clock sync started), a tunnel whose client is killed with TERM, M0.09's `vm.sh` itself, the in-cluster Cilium check `rebuild.sh` uses on the VM, and this spike's experiments on the VM. M0.09-T18 step 1 re-checks the verified facts on the executing machine (the image pin can rot) and is the first run of the rest; its record wins where it differs. Another ssh-reachable single-node arm64 k3s machine (the Spark, if it returns) is one more host profile, as `hack/k3s/README.md` describes; nothing in this task changes for it except step 5, which never rebuilds such a host without the owner's go-ahead.

**Order with M0.09-T18.** M0.09-T18 leaves the chart installed on the floor host, as on kind, and `k3s_checks` refuses while Nomothetes is installed. So this task never runs on what T18 left: on the Lima VM, step 5 always rebuilds the floor host with `hack/k3s/rebuild.sh --destroy=<hostname>` before the run. The rebuild removes k3s and everything on it (Nomothetes and its CRDs, leftover policies) and installs the pinned k3s and Cilium again, so every k3s run starts from the same clean floor; no owner is needed, because the VM is local and disposable. On any other host profile, step 5 uninstalls the chart instead and asks the owner before any rebuild. Never run this task and an M0.09 floor run (T18) at the same time: there is one floor host.

**What it needs from M0.09** (its k3s floor host scripts, M0.09-T17, `hack/k3s/`):
- `vm.sh` (Lima profiles only; it exits 2 for any other): `up` unpacks Lima v2.3.1 into `bin/lima` only after the tarball's sha256 matches, refuses while `~/.lima/_config/default.yaml`, `override.yaml` or `base.yaml` exists, creates the VM `nomo-floor` from `hack/k3s/lima.yaml` when it is absent (`limactl start --name=nomo-floor --tty=false hack/k3s/lima.yaml`), starts it when it is Stopped, leaves it when it is Running and refuses any other state; then it requires that Lima kept `hack/k3s/lima.yaml` unchanged in `~/.lima/nomo-floor/lima.yaml` and recorded version 2.3.1 in its `lima-version` (neither checked on a real VM yet), runs `require_floor` and prints `lima-nomo-floor is up: arm64, k3s <none|version>`. `down` deletes the VM, not a stop (`limactl delete --force nomo-floor`), removes `bin/k3s/lima/kubeconfig` and `image`, and prints `deleted the Lima VM nomo-floor`. `status` changes nothing and prints `lima=v2.3.1 instance=nomo-floor status=<Running|Stopped|absent>`.
- `rebuild.sh --destroy=<hostname>`: the rebuild in the order that worked on the Spark on 2026-12-03 and on the spike's VM on 2026-12-11: `helm uninstall` of `tetragon` and `cilium` (`--wait`), `tunnel_down`, `node.sh destroy` (`k3s-uninstall.sh`, then a reboot), `wait_reboot`, `node.sh install`, `tunnel_up`, `helm install cilium --wait`, `node.sh cilium-status`, `node.sh wait-node`; it ends with `lima-nomo-floor runs k3s v1.33.13+k3s2 and Cilium 1.18.17. Next: hack/k3s/e2e.sh`. On a VM that never had k3s it skips the uninstalls, reboots and installs from scratch. `wait_reboot` polls the guest's boot id over ssh for up to 15 minutes; on a Lima profile it runs `limactl start` once if the VM shows Stopped, and `limactl stop --force` and `start` in any other state but Running. The VM resets in place on a guest reboot (verified on this Mac on 2026-12-11 (spike), about 17 s, same ssh port, Lima `Running` throughout), so those two branches are guards only. `helm install --wait` returns while Cilium's pods are still Pending on one node (5 to 7 s in the spike), so readiness comes from `node.sh cilium-status`: the host's `cilium status --wait` when it has a cilium CLI, and on the VM, which has none (verified), the rollouts of `cilium`, `cilium-operator`, `cilium-envoy` and `hubble-relay` with k3s's kubectl and the agent's `cilium-dbg status --brief`, which must print exactly `OK`. That in-cluster branch has not run yet: M0.09-T18 step 1 (c) runs it first and cross-checks it with the workstation's cilium CLI through the tunnel, the route the spike verified. No cilium CLI is needed on the workstation.
- `lib.sh` (sourced; `set -euo pipefail`), which picks the host profile from `NOMO_K3S_HOST` (default `lima`, exported), reads Lima's `ssh.config` with `-F` on every ssh call for a Lima profile, and provides `require_floor` (it refuses unless the profile's Lima VM exists and ssh reaches a machine with the profile's hostname and architecture whose k3s, if installed, answers with context `default` at `https://127.0.0.1:6443` and the single node the host itself) and `tunnel_up`, which writes `bin/k3s/<host>/kubeconfig` (`$KUBECONFIG_PATH`, mode 0600, context `$FLOOR_CONTEXT`, `nomo-k3s-<host>`, server `https://127.0.0.1:$FLOOR_API_PORT`) and forwards `127.0.0.1:$FLOOR_API_PORT` (16443 on the Lima VM) to the API server until the calling shell exits; it does nothing when `NOMO_K3S_TUNNEL=1` says a parent shell already holds one. `tunnel_up` runs the tunnel as a background ssh master on its own control socket (`-f -N -M -S <tmpdir>/ssh`, `-o ControlPersist=no`, which override the `ssh.config`'s shared master), never Lima's shared master, and `tunnel_down` closes it with `-O exit` from the shell's EXIT trap. Verified on this Mac on 2026-12-11 (spike): through Lima's `ssh.config` it listened only on 127.0.0.1:16443, and `tunnel_down` left nothing listening. A normal exit or an error closes it the same way; a TERM runs the EXIT trap too (simulated only, with a fake ssh: M0.09-T18 step 1 (d) is the first real check); a `kill -9` of that shell leaves it running (close it with `pkill -f 'nomo-k3s\.'`, as M0.09-T18 does).

Steps 5 and 6, T11 step 4 and the README section use exactly those names (open question 7). Hubble Relay must be on in M0.09's values (it is: `hack/k3s/cilium-values.yaml`). `run-k3s.sh` itself never uses ssh, never calls `limactl` and never changes the floor host's Helm releases.

**Files:**
- Create: `hack/spikes/visibility/run-k3s.sh`
- Modify: `hack/spikes/visibility/README.md` (one new section)
- Create (by running, optional): `hack/spikes/visibility/results/k3s/cilium-1.18.json`, `hack/spikes/visibility/results/k3s/cilium-1.18.md`

**Step 1: Write the k3s run script.** It is `run.sh` without the cluster: the floor host already exists (step 5 prepares it), so it checks the arguments and the kubeconfig before anything else, runs the three experiments into one run directory (each one runs `k3s_checks` first), summarizes into `results/k3s/` and cleans up.

`hack/spikes/visibility/run-k3s.sh`:

```bash
#!/usr/bin/env bash
# run-k3s.sh [clean]: the whole spike on the k3s floor host (design section
# 16.3 item 1): experiments A, B and C in one run directory, results in
# results/k3s/, then cleanup. The floor host is single-node k3s on the
# Kubernetes floor with Cilium 1.18 and Hubble Relay, on arm64; by default a
# Lima VM on the workstation. M0.09's hack/k3s sets it up and writes its
# kubeconfig, which K3S_KUBECONFIG must name. The spike changes nothing there
# but its own namespaces and policies and A3's temporary cilium-config change.
# On any failure it stops and keeps the spike namespaces for debugging;
# "run-k3s.sh clean" removes them. KEEP_SPIKE=1 keeps them after a successful
# run as well.
export SPIKE_TARGET=k3s
source "$(dirname "$0")/lib.sh"
case "${1:-run}" in
run | clean) ;;
*) die "usage: $0 [clean]" ;;
esac
[[ $# -le 1 ]] || die "usage: $0 [clean]"
use_minor "$K3S_FLOOR_CILIUM_MINOR"
need kubectl jq
k3s_context
if [[ "${1:-run}" == clean ]]; then
	k3s_clean
	exit 0
fi
RUN_DIR="$STATE_DIR/runs/$RUN_PREFIX-$(date -u +%Y%m%dT%H%M%SZ)"
export RUN_DIR
mkdir -p "$RUN_DIR"
log "run directory: $RUN_DIR"
"$SPIKE_DIR/exp-a.sh" "$MINOR"
"$SPIKE_DIR/exp-b.sh" "$MINOR"
"$SPIKE_DIR/exp-c.sh" "$MINOR"
"$SPIKE_DIR/summarize.sh" "$MINOR" "$RUN_DIR"
if [[ "${KEEP_SPIKE:-0}" != 1 ]]; then
	k3s_clean
fi
```

**Step 2: Check it offline.** None of these reaches the floor host or starts a VM. The last command checks that the spike scripts never use ssh or Lima themselves: only M0.09's `hack/k3s` does.

```bash
chmod +x hack/spikes/visibility/run-k3s.sh
/bin/bash -n hack/spikes/visibility/run-k3s.sh && echo ok
env -u K3S_KUBECONFIG hack/spikes/visibility/run-k3s.sh; echo "exit=$?"
hack/spikes/visibility/run-k3s.sh now; echo "exit=$?"
SPIKE_TARGET=k3s hack/spikes/visibility/run.sh 18; echo "exit=$?"
grep -n -w -e ssh -e limactl hack/spikes/visibility/*.sh || echo "no ssh or limactl"
```

Expected (the timestamps differ):

```text
ok
10:00:00 FATAL: set K3S_KUBECONFIG to the k3s floor host kubeconfig that M0.09's hack/k3s/lib.sh writes
exit=1
10:00:00 FATAL: usage: hack/spikes/visibility/run-k3s.sh [clean]
exit=1
10:00:00 FATAL: run.sh creates kind clusters; use run-k3s.sh for the k3s floor host
exit=1
no ssh or limactl
```

**Step 3: Document the k3s run.** In `hack/spikes/visibility/README.md`, add this section between "Run it" and "Read the results":

````markdown
## k3s floor host run (optional)

The k3s floor host is the arm64 floor cluster (design §16.3 item 1): single-node k3s
v1.33.13+k3s2 with Cilium 1.18.17 and Hubble Relay. M0.09's `hack/k3s/` sets it up. By
default it is a disposable Lima VM on this workstation (`hack/k3s/hosts/lima.env`);
`NOMO_K3S_HOST` picks another host profile. It gates nothing: its results go to
`results/k3s/`, which never decides `VisibilityTested`, and no CI job runs it.

Start from a clean floor. On the Lima VM, rebuild it: that destroys everything on the VM,
including a Nomothetes install that an M0.09 run left there. `vm.sh up` creates the VM
`nomo-floor` from `hack/k3s/lima.yaml` (or starts it), and `rebuild.sh` reinstalls the
pinned k3s and Cilium, also on a new VM that never had k3s; the guest reboots in between
and comes back by itself. On an Apple M3 on 2026-12-11 creating the VM took 46 s with a
cold image cache, the reboot about 17 s, k3s 11 s and Cilium about 75 to 90 s. The command
refuses any other host profile, because a rebuild of any host but the Lima VM needs the
owner's go-ahead. On another host, uninstall Nomothetes instead (`helm uninstall nomothetes
--namespace nomothetes-system` through the tunnel).

```bash
bash -c 'source hack/k3s/lib.sh
  [[ "${NOMO_K3S_HOST:-lima}" == lima ]] || { echo "not the Lima VM: ask the owner before a rebuild" >&2; exit 2; }
  hack/k3s/vm.sh up
  hack/k3s/rebuild.sh --destroy="$FLOOR_HOSTNAME"'
```

The spike needs only `K3S_KUBECONFIG` (and, optionally, `K3S_CONTEXT`). M0.09's
`hack/k3s/lib.sh` opens the ssh tunnel and writes that kubeconfig, and closes the tunnel
when the shell exits:

```bash
bash -c 'source hack/k3s/lib.sh; require_floor; tunnel_up
  K3S_KUBECONFIG="$KUBECONFIG_PATH" K3S_CONTEXT="$FLOOR_CONTEXT" hack/spikes/visibility/run-k3s.sh'
# after a failed run, the same with "run-k3s.sh clean"
```

Before it changes anything, every experiment checks that the floor host runs the versions in
`versions.env`, that Nomothetes is not installed there, and that no policy outside the spike
relies on non-default-deny or carries `managed-by=nomothetes`. The spike then creates only its
four namespaces and one CCNP, turns `enable-non-default-deny-policies` off and on again in
experiment A3 (restarting the Cilium agent twice), and removes everything when it finishes.
A run whose Hubble window has left the ring buffer stops with `FATAL`: rerun it when the floor
host is quieter, or ask for a larger `hubble.eventBufferCapacity` in M0.09's
`hack/k3s/cilium-values.yaml` (the buffer is Cilium's default of 4095 flows; on the idle VM
on 2026-12-11 `hubble status` showed 957 of them and about 30 flows/s). If the Lima VM stopped during a run (the Mac slept or restarted),
`hack/k3s/vm.sh status` prints `status=Stopped`; `hack/k3s/vm.sh up` starts it, k3s and
Cilium come back by themselves, and the commands above open a new tunnel on Lima's new ssh
port. Then run `run-k3s.sh clean` and the run again.

To watch Hubble by hand (port 14245, so it does not collide with a run's own port-forward
on 4318):

```bash
bash -c 'source hack/k3s/lib.sh; require_floor; tunnel_up
  kubectl --kubeconfig "$KUBECONFIG_PATH" --context "$FLOOR_CONTEXT" -n kube-system \
    port-forward --address 127.0.0.1 svc/hubble-relay 14245:80 >/dev/null 2>&1 &
  pf=$!
  sleep 3
  bin/spike-visibility/hubble-v1.20.4 observe --server 127.0.0.1:14245 --namespace spike-vis \
    --type policy-verdict --print-policy-names --last 30
  kill "$pf"'
```

When you are done, `hack/k3s/vm.sh down` deletes the Lima VM (it does not stop it); the
next run creates it again from Lima's image cache.
````

**Step 4: Commit the tooling.**

```bash
for f in hack/spikes/visibility/*.sh; do /bin/bash -n "$f" || echo "FAIL $f"; done
git add hack/spikes/visibility/run-k3s.sh hack/spikes/visibility/README.md
git commit -F - <<'EOF'
chore(spike): run the visibility spike on the k3s floor host

run-k3s.sh runs experiments A, B and C on the k3s floor host
(single-node k3s on the Kubernetes floor, Cilium 1.18, arm64; by
default a Lima VM that M0.09's hack/k3s sets up). It checks the floor
host before changing anything, writes results/k3s/, which never decides
VisibilityTested, and removes what it created.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

Expected: the `for` loop prints nothing.

**Step 5: Prepare the floor host (optional from here).** Make sure no M0.09 run (T18) is in progress on the floor host. First check that M0.09-T17's scripts are in the tree and which host profile is in use:

```bash
test -x hack/k3s/vm.sh && test -x hack/k3s/rebuild.sh && test -f hack/k3s/lib.sh && echo hack-k3s-present
bash -c 'source hack/k3s/lib.sh; echo "profile=${NOMO_K3S_HOST:-lima} hostname=$FLOOR_HOSTNAME context=$FLOOR_CONTEXT"'
```

Expected: `hack-k3s-present`, then the profile's values; for the default profile, `profile=lima hostname=lima-nomo-floor context=nomo-k3s-lima` (if M0.09-T17's `hosts/lima.env` names another instance, its hostname is `lima-<instance>`). Without `hack-k3s-present`, stop here: T10 writes `not run: M0.09-T17 not merged`.

If M0.09-T18 step 1 recorded that the Lima VM does not work on this workstation, stop here as well and let T10 write `not run:` with that record's reason (and the k3d fallback it names, which this plan does not use). Otherwise, on the Lima VM (the default profile), bring it up and rebuild it from scratch. This works whether or not M0.09-T18 has run (the M0 index's ordering rule 10 allows either order): `vm.sh up` creates the VM if T18 deleted it (or never ran) and leaves it if T18 left it Running, and `rebuild.sh` handles a VM with or without k3s. The rebuild reboots the VM: a guest reboot under vmType `vz` resets the VM in place (verified on this Mac on 2026-12-11 (spike): ssh answered after about 17 s with a new boot id, on the same port, and Lima said `Running` throughout), and `wait_reboot` waits for the new boot id; if the VM ever shows Stopped instead it runs `limactl start` once, and in any other state `limactl stop --force` and `start`, so the step is the same whatever M0.09-T18 step 1 records. In the spike, creating the VM took 46 s with a cold image cache (Lima downloads the pinned Ubuntu image, about 617 MB, once into `~/Library/Caches/lima`), k3s 11 s and Cilium 74 to 88 s, so allow about 5 minutes, and more when the image download is slow.

```bash
mkdir -p bin/spike-visibility
set -o pipefail
bash -c 'source hack/k3s/lib.sh
  [[ "${NOMO_K3S_HOST:-lima}" == lima ]] || { echo "not the Lima VM: ask the owner before a rebuild" >&2; exit 2; }
  hack/k3s/vm.sh up
  hack/k3s/rebuild.sh --destroy="$FLOOR_HOSTNAME"' 2>&1 | tee bin/spike-visibility/rebuild-k3s.log; echo "exit=$?"
```

Expected, with the real lines the spike printed where it printed them (M0.09-T18 step 1 lists them in full):
- From `vm.sh up` on a new VM: on the first run `installed Lima v2.3.1 in <repo>/bin/lima`; Lima's log lines (`time=... level=info msg=...`), among them ``Starting the instance `nomo-floor` with internal VM driver `vz` ``, with a cold cache `Attempting to download the image`, `[hostagent] TCP (except for SSH) and UDP port forwarding is disabled`, `SSH Local Port: <port>`, the checks `( 1/5)` to `( 5/5)`, `[hostagent] Time sync: guest agent is alive, starting time synchronization` and ``READY. Run `limactl shell nomo-floor` to open the shell.``; then `lima-nomo-floor is up: arm64, k3s none`. On a VM M0.09-T18 left running: `the Lima VM nomo-floor is running`, then `lima-nomo-floor is up: arm64, k3s v1.33.13+k3s2`.
- From `rebuild.sh --destroy=lima-nomo-floor`: the inventory (`This destroys, on lima-nomo-floor (ssh lima-nomo-floor):` and what is there; on a new VM `  k3s is not installed: nothing to remove`), then `lima-nomo-floor is rebooting`; the k3s installer's lines, among them `[INFO]  Using v1.33.13+k3s2 as release` and `[INFO]  Skipping binary downloaded, installed k3s matches hash`, then `k3s v1.33.13+k3s2 is running on lima-nomo-floor`; helm's `STATUS: deployed` and `Your release version is 1.18.17.`; `no cilium CLI on lima-nomo-floor; checking the Cilium workloads with k3s kubectl`, the four `successfully rolled out` lines (`cilium`, `cilium-operator`, `cilium-envoy`, `hubble-relay`) and `cilium-dbg status --brief: OK` (that branch first runs in M0.09-T18 step 1 (c); if T12 runs first, this is its first run); `node/lima-nomo-floor condition met`; and `lima-nomo-floor runs k3s v1.33.13+k3s2 and Cilium 1.18.17. Next: hack/k3s/e2e.sh`.
- Then `exit=0`.

`set -o pipefail` makes `exit=` the status of the `bash -c` rather than of `tee`, and `lib.sh`'s `set -e` stops it before `rebuild.sh` when `vm.sh up` fails. If `vm.sh up` fails, stop: keep the log, and let T10 write `not run: <the error>`. Its refusals: `refusing: <home>/.lima/_config/<file> exists, ...` is the engineer's own Lima configuration, which this task never moves; `refusing: the Lima VM nomo-floor was not made from hack/k3s/lima.yaml by Lima v2.3.1 ...` for an old VM means `hack/k3s/vm.sh down` and this command again, but right after a create it means Lima rewrites the template it keeps (M0.09-T18 step 1 (a) records that: stop); `refusing: the Lima VM nomo-floor is <state>` means `vm.sh down` and this command again. Also stop if Lima will not start here (Gatekeeper, the `vz` driver) or the image download fails: a 404 means Ubuntu removed the dated release, and the re-pin in `hack/k3s/README.md` ("The Lima VM") is M0.09's, not this task's. Never install Lima any other way (no Homebrew, no system install). If `rebuild.sh` fails, run it once more; if it fails again, stop the same way and add a follow-up for M0.09. If `node.sh cilium-status` fails or times out while Cilium is in fact ready (for example `KUBECONFIG="$KUBECONFIG_PATH" cilium status --context "$FLOOR_CONTEXT" --wait` through the tunnel reports OK, when the workstation has a cilium CLI), the in-cluster check is wrong: a follow-up for M0.09, and T10 writes `not run:` with it.

On any other host profile, never rebuild here: a rebuild of any host but the Lima VM needs the owner's go-ahead (M0.09-T18). If an M0.09 run left Nomothetes there, uninstall it instead (its CRDs may stay; `k3s_checks` looks for its VAPs and Deployments):

```bash
bash -c 'source hack/k3s/lib.sh; require_floor; tunnel_up
  helm --kubeconfig "$KUBECONFIG_PATH" --kube-context "$FLOOR_CONTEXT" uninstall nomothetes --namespace nomothetes-system --wait --ignore-not-found'
```

Then, on either kind of host, look at it through M0.09's tunnel, which closes when the `bash -c` ends:

```bash
bash -c 'source hack/k3s/lib.sh; require_floor; tunnel_up
  k() { kubectl --kubeconfig "$KUBECONFIG_PATH" --context "$FLOOR_CONTEXT" "$@"; }
  k version -o json | jq -r .serverVersion.gitVersion
  k get nodes -o json | jq -c "[.items[] | {name: .metadata.name, architecture: .status.nodeInfo.architecture, kernelVersion: .status.nodeInfo.kernelVersion}]"
  k -n kube-system get deploy hubble-relay -o json | jq .status.readyReplicas
  k get validatingadmissionpolicies -o name'
```

Expected on the Lima VM after the rebuild: `v1.33.13+k3s2`; one node, `[{"name":"lima-nomo-floor","architecture":"arm64","kernelVersion":"6.8.0-147-generic"}]` (verified on this Mac on 2026-12-11 (spike), whose node `lima-nomo-floor-spike` ran `6.8.0-147-generic` on Ubuntu 24.04.5 LTS; the Spark ran 7.0, so the kernel is a fidelity difference that `env.kernel` records, and a newer image pin may bring a newer kernel); `1` (Hubble Relay is ready); and no `nomothetes-*` VAP. Another kernel is not an error: record it. If `require_floor` refuses, its message says what differs; on the Lima VM, rerun the rebuild above once. Another k3s version or no ready Relay after a rebuild means M0.09's pins or values changed: compare with `versions.env` (T11 step 3) and add a follow-up for M0.09. On another host, if it does not answer, wait for it; if it stays down for the rest of the time box, stop here and let T10 write "not run".

**Step 6: Run it.** About 20 minutes as estimated for kind, most of it the two agent restarts in A3; not measured on the VM. The tunnel stays open for the whole run. The VM's 4 CPUs and 8 GiB are an estimate (idle k3s with Cilium and Relay used about 1.2 GiB in the spike); keep the workstation awake and otherwise quiet while it runs.

```bash
mkdir -p bin/spike-visibility
set -o pipefail
bash -c 'source hack/k3s/lib.sh; require_floor; tunnel_up
  K3S_KUBECONFIG="$KUBECONFIG_PATH" K3S_CONTEXT="$FLOOR_CONTEXT" hack/spikes/visibility/run-k3s.sh' 2>&1 | tee bin/spike-visibility/run-k3s.log; echo "exit=$?"
```

Expected: the experiment logs of T4 to T6, then:

```text
10:59:58 wrote <repo>/hack/spikes/visibility/results/k3s/cilium-1.18.json and <repo>/hack/spikes/visibility/results/k3s/cilium-1.18.md
{"ciliumMinor":18,"complete":true,"verdict":{"visibility":true,"shadowSemantics":true,"probe":true}}
11:00:31 the k3s floor host is clean: spike namespaces deleted, enable-non-default-deny-policies=true
exit=0
```

The verdict line is the hypothesis (as for kind 1.18: `B4.overlapBypass` may read `filtered` and `A1.ingressAllowedBy` may be empty). Whatever it says is the result. If the run stops early, the last line is a non-zero `exit=` (`exit=1` after a `FATAL`) and it keeps the spike namespaces. By `FATAL` message:
- `the k3s floor host runs Kubernetes ..., not v1.33.13+k3s2` or `want one arm64 node`: the floor host is not the cluster `versions.env` describes. On the Lima VM, rebuild it (step 5) and rerun. If M0.09 changed its pins on purpose, update `versions.env` in a dedicated commit (T11 step 3 checks it is still on the floor); otherwise tell the owner.
- `Nomothetes is installed on the k3s floor host`: an M0.09 run installed it after step 5. Repeat step 5 (on the Lima VM the rebuild, elsewhere the uninstall), then rerun. The spike scripts never uninstall it.
- `policies outside the spike that A3 or clean_policies would change`: a CNP or CCNP elsewhere on the floor host relies on non-default-deny (a candidate, for example), or a Nomothetes-managed CCNP is left over. On the Lima VM straight after a rebuild, nothing from an earlier run can be there: add a follow-up for M0.09, whose rebuild created it. On another host, tell the owner. Never delete those policies.
- `the k3s floor host's cilium-config has ...` or `Hubble Relay is not ready`: M0.09's Cilium values differ from what the spike needs. A follow-up for M0.09.
- `Hubble's ring buffer (N flows) no longer reaches back to ...`: the buffer turned over inside a window, so the window may hide drops. Rerun when the floor host is quieter; if it repeats, ask the owner to add `hubble.eventBufferCapacity=65535` to M0.09's `hack/k3s/cilium-values.yaml`. Never remove the check. On the idle VM in the spike, `hubble status` printed `Current/Max Flows: 957/4,095 (23.37%)` and `Flows/s: 30.54`; at that rate the default buffer holds about two minutes of flows, so this may well happen on the VM.
- `curl did not run`, `dig did not run` or a kubectl connection error: the floor host or the tunnel went away. On the Lima VM, `hack/k3s/vm.sh status` shows whether the VM stopped (for example because the Mac slept or restarted); `hack/k3s/vm.sh up` starts it again. In the spike, k3s and Cilium came back by themselves within about 50 s of a start (every pod restarted once), and the ssh port changed, which `lib.sh` reads from Lima's `ssh.config` on every call, so a new `bash -c` opens a working tunnel. When it is back, run the Step 6 command with `run-k3s.sh clean` in place of `run-k3s.sh`, then Step 6 again. If a spike pod is `Pending` with `Insufficient cpu` or `Insufficient memory`, the VM is too small for the run: a follow-up for M0.09 (`lima.yaml`'s size), and T10 writes `not run:` with it. Never stitch a result together from two run directories.

**Step 7: Read the result and compare it with kind 1.18.**

```bash
S=hack/spikes/visibility/results/k3s/cilium-1.18.json
jq -c '{complete, missing, verdict, env: (.env | {target, kubernetes, nodes, nodeArch})}' "$S"
jq -r '.cases[] | select(.kind != "record") | "\(.id) \(.pass)"' hack/spikes/visibility/results/cilium-1.18.json >bin/spike-visibility/kind-18.pass
jq -r '.cases[] | select(.kind != "record") | "\(.id) \(.pass)"' "$S" >bin/spike-visibility/k3s-18.pass
diff bin/spike-visibility/kind-18.pass bin/spike-visibility/k3s-18.pass && echo "same gate and control results as kind 1.18"
jq -r .env.kernel "$S"
git status --porcelain hack/spikes/visibility/results/
```

Expected: `{"complete":true,"missing":[],"verdict":{"visibility":true,"shadowSemantics":true,"probe":true},"env":{"target":"k3s","kubernetes":"v1.33.13+k3s2","nodes":1,"nodeArch":"arm64"}}`, then `same gate and control results as kind 1.18`, then the kernel step 5 printed, then only `?? hack/spikes/visibility/results/k3s/`: the kind result is untouched. Read `results/k3s/cilium-1.18.md` from top to bottom as well. A difference is a D12 finding: run `run-k3s.sh` once more, keep both run directories under `bin/spike-visibility/runs/k3s-1.18-*`, and never edit a result. If T9 has run, `go test ./internal/nomoinfo/` still passes: the k3s result is never read.

**Step 8: Commit the result.** Commit only a complete run; an incomplete one (the VM stopped, the tunnel dropped) is rerun, not committed. The message names the host profile; if `NOMO_K3S_HOST` named another profile, write that profile and its machine in the second paragraph instead of the Lima VM.

```bash
git add hack/spikes/visibility/results/k3s/cilium-1.18.json hack/spikes/visibility/results/k3s/cilium-1.18.md
git commit -F - <<'EOF'
docs(spike): record the visibility spike on the k3s floor host

Cilium 1.18.17 on single-node k3s v1.33.13+k3s2, arm64, on the host
profile lima: a Lima VM on the workstation (vmType vz, Ubuntu 24.04;
the kernel is env.kernel in the result). The result lives in
results/k3s/ and never decides VisibilityTested.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
```

## Decisions this spike feeds

The full rules, with an Outcome column that T10 fills, are in `hack/spikes/visibility/RESULTS.md` (T7 step 5). In short:

| ID | Feeds | Short rule |
|---|---|---|
| D1 | `VisibilityTested`, nomothetes-info, M1 `observe enable`; design §6, §16.2 item 7 | Visibility verdict true per minor: the minor is tested. Otherwise `observe enable` refuses it unless `--accept untested`. |
| D2 | M1 scope; design §8 walkthrough 2 | Visibility false on all minors: build the opt-in NEW-trace fallback instead; the owner revisits §16.2 item 7. |
| D3 | M1 `observe enable`; M0.03 `ShadowUnsafe` (design §16.3 item 8) | The A3 flip confirms that `observe enable` must refuse unless `ShadowSafe()` is true (DESIGN DEVIATION 1), and is the evidence for the operator deleting candidates when the setting is false, missing or unreadable (A3 shows false; the other two count as unsafe because the operator cannot show a candidate would stay non-enforcing). |
| D4 | M2 would-drop and attribution rules | Use the recorded match types, `allowed_by` shapes and `policy_log` per minor. |
| D5 | M0.06 CNP-011 | Widening confirmed or not, per minor. |
| D6 | M0.06 CNP-009 | L4-only and DNS-`*` bypass confirmed or not, per minor. |
| D7 | M0.06 peer-overlap rule | Optional narrowing where an overlapping selector does not bypass. |
| D8 | M0.06 T11 `bypassPorts` | Drop L3-only allows only if they never bypass. |
| D9 | M0.02 first-policy L7 reduction (design §16.3 item 7) | Records the evidence behind the decided reduction: verbatim first-policy L7 would not filter (expected) but would still be proxied. A surprise goes to the owner. |
| D10 | M0.02 `Probe`, M0.03 probe flow, M0.09 regression | Probe verdict false on any minor is an M0 release blocker. |
| D11 | M0.03 probe timeout (a timed-out probe holds the update, design §16.3 item 2); M1 transition window (design §4) | Raise them if the measured times come close. |
| D12 | Owner; M0.09's k3s floor host setup (`hack/k3s`) | The k3s row decides nothing on its own (design §16.3 item 1). Agreement with kind 1.18 confirms it on the arm64 floor cluster (on the Lima VM: a VM with its own kernel, not arm64 server hardware); a gate that fails only there is a finding for the owner (a probe gate at once, since D10 may apply). |

## Done when

- [ ] `hack/spikes/visibility/` holds every file listed under "What this work package produces", `/bin/bash -n` passes for every script, and shellcheck v0.11.0 with M0.09's options reports nothing on them (T1 step 5, T11 step 1).
- [ ] `hack/spikes/visibility/selftest.sh` prints `selftest passed`, and it failed when `summarize.sh` was mutated (T7 step 3).
- [ ] `results/cilium-1.18.json`, `cilium-1.19.json` and `cilium-1.20.json` (and their `.md`) are committed, each written by `run.sh` on a fresh cluster with the pinned versions (T8 step 2), each `complete: true`, or RESULTS.md explains why a minor has no complete run within the time box.
- [ ] Every run is on the Kubernetes floor, 1.33 (T11 step 3).
- [ ] `VisibilityTested` lists exactly the minors with a complete, passing kind visibility verdict; `go test ./internal/nomoinfo/` passes and failed in both directions when a result was altered (T9 step 6); a k3s floor host result is never read.
- [ ] `run-k3s.sh` is committed and its offline checks pass (T12 steps 1 to 4). Either `results/k3s/cilium-1.18.json` (and `.md`) is committed from one complete `run-k3s.sh` run on a freshly rebuilt floor host (T12 steps 5 to 8), or the k3s row of RESULTS.md says "not run" and why (cut from the time box, M0.09-T17 not merged, or the Lima VM cannot run on this workstation, with M0.09-T18's record).
- [ ] RESULTS.md has the runs (the k3s row included, with its host profile), every failed gate or control case (or "none"), the recorded facts, an outcome for each of D1 to D12, and the follow-ups.
- [ ] If any probe verdict is false, the M0 release is blocked in writing (D10) and the owner has been told. A probe gate that failed only on the k3s floor host has been reported to the owner (D12).
- [ ] `make fmt-check`, `make lint` and `make test` pass; `go.mod` and `go.sum` are unchanged; no `nmt-vis-*` cluster is left running; if T12 ran, the k3s floor host has no spike namespace left and `enable-non-default-deny-policies` is `true` there, and the Lima VM has been deleted (`vm.sh down`; T11 step 4). No CI job runs T12 or depends on the floor host.
- [ ] M0 has one agnhost pin: T11 step 2 prints exactly `registry.k8s.io/e2e-test-images/agnhost:2.66.1@sha256:6e2eef87d0dc77e070a7549bc5fdfa290c0fefe3359eb33c2ad1eda692fe66a4`, or, if M0.09 still shows another reference, the owner has been told.
- [ ] The work fit the 2.5-day time box, or RESULTS.md says what was cut.
- [ ] Every commit message ends with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Open questions for the owner

1. **Which design decision?** The task brief names "design §16.2 item 2" as the decision this spike feeds. Item 2 is the Tetragon decision; the visibility decision is item 7 ("Visibility is opt-in, after the spike"). This plan uses item 7.
2. **Kubernetes floor. Resolved (design §16.3 item 1, 2026-12-03).** The floor is now Kubernetes 1.33, so every kind run (node image v1.33.4, the image of M0.09's `floor` profile) is a floor run, and the Cilium minor stays the only variable between them. The real floor cluster, the DGX Spark (single-node k3s v1.33.13+k3s2, Cilium 1.18.17, Hubble Relay, arm64; running since its rebuild on 2026-12-03), gets an optional run of all three experiments (T12), recorded as its own row and column in RESULTS.md. It decides nothing on its own, because the Spark gates nothing (D12). *Superseded 2026-12-11: the Spark left M0. The optional run (T12) is now on the k3s floor host, by default a Lima VM with the Spark's pins; it still decides nothing on its own (D12).*
3. **Minor or patch.** `VisibilityTested` is keyed by minor, as design §6 says ("untested Cilium minors"), so a cluster on 1.20.2 counts as tested by a 1.20.5 run. A patch-level regression would go unnoticed until the next rerun. Design §12 reruns the spike per Cilium minor; the owner may want it per patch bump as well.
4. **One Hubble CLI for three Relays.** The Hubble CLI v1.20.4 talks to Relay 1.18 and 1.19. The observer API is stable and the fields used (`event_type`, `traffic_direction`, `verdict`, `drop_reason_desc`, `policy_match_type`, `*_allowed_by`, `policy_log`, `l7`) exist in the 1.18.0 proto. If a run shows otherwise, pin a CLI per minor.
5. **Not run during planning.** Docker was not running while this plan was written, so no live kind cluster was used. The DGX Spark was rebuilt as the floor cluster on 2026-12-03, with the owner's go-ahead, and checked (T12 intro; appendix), but the spike itself has not run there. The expectations come from the Cilium source at the pinned tags, and the harness was dry-run end to end against a simulated `kubectl`, for kind and for the Spark target (see the appendix). shellcheck v0.11.0 (M0.09's pin) ran on 2026-12-03 on all nine scripts as this plan writes them, with M0.09's options: it reports nothing once T1's SC2034 directive is in `lib.sh` (appendix), and M0.09-T14 runs it in CI. The first real run (T4, and T12 on the Spark) may surface timing or environment issues; fix those in the scripts, never in the expectations. *Superseded 2026-12-11 for T12: the Spark left M0 before the spike ran there, so the spike never ran on it. On 2026-12-11 the spike's k3s target was renamed (`run-k3s.sh`, `k3s_checks`, `results/k3s/`) and the scripts this plan writes were extracted again and checked with `bash -n` under `/bin/bash` 3.2.57 and bash 5.3 and against T1 step 6's, T7 step 3's and T12 step 2's offline expectations (appendix). Nothing about Lima has been run on this workstation: the Lima facts in T12 and the appendix come from Lima's documentation and release metadata, and M0.09-T18 step 1 verifies them.* *Superseded later on 2026-12-11: the owner-approved spike ran the Lima VM on this Mac with M0.09's pins, `node.sh` and tunnel (open question 9; appendix). The visibility spike itself has still not run on any k3s host.*
6. **M0.09's Spark scripts.** When this plan was patched (2026-12-03), M0.09's own patch was still in progress. T12 steps 5 and 6, T11 step 4 and the README section use the names in its draft: `hack/spark/lib.sh` with `require_spark`, `tunnel_up`, `KUBECONFIG_PATH` (`bin/spark/kubeconfig`) and `SPARK_CONTEXT` (`nomo-spark`). The scripts themselves depend only on `SPARK_KUBECONFIG` and `SPARK_CONTEXT`, so if M0.09's final names differ, only those commands change. *Checked against the final M0.09 plan on 2026-12-03: its T17 `hack/spark/lib.sh` defines `require_spark`, `tunnel_up` (which writes `$KUBECONFIG_PATH`, `bin/spark/kubeconfig`, and closes the tunnel on exit) and `KUBECONFIG_PATH`, `spark.env` sets `SPARK_CONTEXT=nomo-spark` and `K3S_VERSION=v1.33.13+k3s2`, and `cilium-values.yaml` keeps `hubble.relay.enabled: true`. The names match.* M0.09's `hack/spark/spark.env` also pins the k3s version; `versions.env` repeats it for `spark_checks`, and the two must change together. *Superseded 2026-12-11: `hack/spark` became `hack/k3s` (item 7).*
7. **M0.09's k3s floor host scripts (2026-12-11).** M0.09-T17 was revised at the same time as this plan, to the naming contract of 2026-12-11: `hack/k3s/` with `k3s.env` (`K3S_VERSION` and the other pins), `hosts/lima.env` (`FLOOR_SSH`, `FLOOR_HOSTNAME`, `FLOOR_ARCH`, `FLOOR_CONTEXT`, `FLOOR_API_PORT`, `FLOOR_LIMA_INSTANCE`), `vm.sh`, `rebuild.sh`, `lib.sh`, and the kubeconfig `bin/k3s/<host>/kubeconfig` with context `nomo-k3s-<host>`. T12 steps 5 and 6, T11 step 4 and the README section also use three names the contract does not fix: `lib.sh`'s identity check `require_floor` (it was `require_spark`), `tunnel_up` and `KUBECONFIG_PATH`. The spike scripts themselves depend only on `K3S_KUBECONFIG` and `K3S_CONTEXT`, so if M0.09-T17's final names differ, only those commands change. T12 step 5 also assumes that `rebuild.sh --destroy=<hostname>` brings a VM that has never had k3s to the pinned k3s and Cilium. *Resolved: checked against the final M0.09 plan on 2026-12-11. Its T17 `hack/k3s/lib.sh` defines `require_floor`, `tunnel_up` (which writes `$KUBECONFIG_PATH`, `bin/k3s/<host>/kubeconfig`, and holds the tunnel on its own control socket until `tunnel_down` closes it from the EXIT trap) and `tunnel_down`, `helm_floor`, `on_floor` and `floor_ssh`, and `KUBECONFIG_PATH`; `hosts/lima.env` sets `FLOOR_LIMA_INSTANCE=nomo-floor`, `FLOOR_SSH` and `FLOOR_HOSTNAME` `lima-nomo-floor`, `FLOOR_ARCH=arm64`, `FLOOR_CONTEXT=nomo-k3s-lima` and `FLOOR_API_PORT=16443`; `k3s.env` sets `K3S_VERSION=v1.33.13+k3s2`; `cilium-values.yaml` keeps Hubble Relay on. `node.sh destroy` skips `k3s-uninstall.sh` when it is absent, so `rebuild.sh --destroy=<hostname>` installs from scratch on a VM without k3s (M0.09-T18 step 1 (c) runs it so first), and `vm.sh down` deletes the VM. The names match.* *Rechecked after the spike of 2026-12-11 against M0.09-T17's final interface: the tunnel is a master of its own (`-M -S <tmpdir>/ssh`, `ControlPersist=no`), closed by `tunnel_down` with `-O exit` from the EXIT trap, also on TERM but not on SIGKILL; `wait_reboot` handles a VM that resets in place (verified) and, as guards, one that stops or breaks; `rebuild.sh`'s Cilium readiness is `node.sh cilium-status`, which on the VM (no cilium CLI) checks the rollouts and `cilium-dbg status --brief`; `vm.sh` has `up`, `down` (a delete) and `status`. T11 step 4, T12 and the README section say exactly that.* `hack/k3s/k3s.env` pins the k3s version; `versions.env` repeats it as `K3S_FLOOR_VERSION` for `k3s_checks`, and the two must change together (T11 step 3).
8. **The order with M0.09-T18 (2026-12-11).** The index's rule (M0.09-T18 leaves the chart installed; M0.10-T12 refuses while Nomothetes is installed; uninstall before T12) is replaced by an equivalent: T12 step 5 rebuilds the Lima VM itself with `hack/k3s/rebuild.sh --destroy=<hostname>` before every run, so it never starts on what T18 left; on any other host profile it uninstalls the chart instead and never rebuilds without the owner's go-ahead. `k3s_checks` still refuses while Nomothetes is installed, and the two tasks never run at the same time. *Resolved 2026-12-11: the index `2026-12-01-m0-plan.md` says the same in its ordering rule 10.*
9. **Lima has not run here (2026-12-11).** *Resolved in part later on 2026-12-11: the owner-approved spike ran on this Mac (macOS 27, Apple M3) and passed. Verified there, with Lima v2.3.1 from its sha256-checked tarball and M0.09's template at 3 CPUs, 5GiB and 30GiB: Lima starts (`vz`, the ad-hoc signed `limactl` from the unpacked tarball); a guest reboot resets the VM in place in about 17 s; k3s v1.33.13+k3s2 and Cilium 1.18.17 with the Spark's values reach `cilium status` OK (Cilium, Operator, Envoy DaemonSet, Hubble Relay) on the 6.8.0-147 kernel and Lima's user-mode network; a CNP reaches `Valid=True`, and an invalid one `Valid=False`; Hubble Relay answers through a loopback port-forward; Lima's guest agent starts its clock sync (plain mode is not used). Still not verified: plain mode; the guest clock's skew, at start and after the Mac sleeps (M0.09-T18 step 1 (a) measures it first); whether 4 CPUs, 8 GiB and 40 GiB are enough; M0.09's `vm.sh` and the kept template; its in-cluster Cilium check; a tunnel whose client is killed with TERM; and this spike's experiments on the VM. The k3d fallback below was not needed.* As written before the spike: Lima v2.3.1 from an unpacked tarball under `bin/lima/` has never been started on this workstation (macOS 27, Apple Silicon). Unknown until M0.09-T18 step 1 runs: whether it starts at all (Gatekeeper, the ad-hoc signed `vz` entitlement); whether a guest reboot under vmType `vz` comes back by itself or leaves the VM Stopped; whether k3s v1.33.13+k3s2 and Cilium 1.18.17 with the Spark's values pass `cilium status` on Ubuntu 24.04's 6.8.0-147 kernel and Lima's user-mode network; whether a CNP reaches `Valid=True` there; how far the guest clock drifts after the Mac sleeps (plain mode turns off host clock sync); and whether 4 CPUs, 8 GiB and 40 GiB are enough. If Lima does not work on this workstation, T12 is not run and M0.09 names k3d (k3s in Docker, pinned) as the fallback to evaluate; this plan writes nothing for k3d. A k3d run would lose the floor host's own kernel (it runs on the Docker VM's kernel), which D12 would have to record.

## Appendix: Verified facts this plan relies on

Checked on 2026-12-01. "Here" means checked while writing this plan; the rest come from M0.01 Appendix A. The rows from the DGX Spark row on were added on 2026-12-03 for the owner decisions (design §16.3: the floor and the DGX Spark); the Spark row was updated after the Spark's rebuild that day, and the shellcheck row records the run of the same day. *Superseded 2026-12-11 where they describe the DGX Spark: the Spark was wiped and left M0, and those rows are kept as history, each marked.* The rows after the shellcheck row were added on 2026-12-11 for the owner decision of that day (the k3s floor host). Their Lima facts were first read from Lima's release metadata and documentation on 2026-12-11 and not run. Later that day the owner-approved spike ran on this Mac (macOS 27.0.1, Apple M3, 24 GiB; Lima v2.3.1; M0.09's `lima.yaml` at 3 CPUs, 5GiB and 30GiB as instance `nomo-floor-spike`, so hostname `lima-nomo-floor-spike`; M0.09's `node.sh`, `lib.sh` and `cilium-values.yaml` under their earlier `hack/spark` names; logs kept outside the repository) and passed. Each of those rows now says what the spike verified, as "verified on this Mac on 2026-12-11 (spike)" with the values it saw, and keeps "not run" for the rest. M0.09-T18 step 1 re-checks them on the executing machine, and its record wins where they differ. The rows "The k3s floor host on the Lima VM" and "Cilium and Hubble on the Lima VM" are the spike's own. The last two rows record the checks of this plan's scripts on 2026-12-11.

| Fact | Source | Used in |
|---|---|---|
| Verdict events are emitted only for directions where the endpoint has policy enabled (`GetPolicyVerdictLogFilter` sets bits from `IngressPolicyEnabled`/`EgressPolicyEnabled`). | Cilium 1.18.17 and 1.20.5 `pkg/endpoint/bpf.go` (here) | A, D2 |
| A direction selected only by non-default-deny rules is policy-enabled, and Cilium inserts a synthesized allow-all rule ("case 3"). 1.18's synthesized rule has no labels; 1.20's carries `reserved:io.cilium.policy.derived-from=allow-any-ingress`/`-egress`. | 1.18.17 `pkg/policy/repository.go` `computePolicyEnforcementAndRules`, `wildcardRule`; 1.20.5 `repository.go` `addDefaultRule`, `mapstate.go` `LabelsAllowAnyIngress` (here) | A1 hypotheses, D4 |
| `enableDefaultDeny: false` is honoured only while `enable-non-default-deny-policies` is true; otherwise Sanitize forces it to true. Helm `enableNonDefaultDenyPolicies` defaults to true in all three charts. | `pkg/policy/api/rule_validation.go` at the three tags; values.yaml (here) | A3, D3 |
| Hubble fills `ingress_allowed_by`/`egress_allowed_by` for FORWARDED, REDIRECTED and policy-denied verdicts, and `policy_log` from the matched entry. `policy_log` (field 21006) exists from 1.18.0. Helm `hubble.networkPolicyCorrelation.enabled` defaults to true. | Hubble correlation at 1.18.17 and 1.20.0; flow.proto at 1.18.0 to 1.20.5; values.yaml (here) | A1, B1 records |
| `hubble observe -o jsonpb` prints `GetFlowsResponse` with proto field names (`flow`, `event_type`, `traffic_direction`, `drop_reason_desc`, `policy_match_type`, `pod_name`, `ingress_allowed_by`, `policy_log`, `l7`). | Cilium v1.20.5 `api/v1/flow/flow.pb.json.go` and `api/v1/observer/observer.pb.json.go` (`UseProtoNames: true`); `hubble/pkg/printer/printer.go` (here) | `count`, `distinct` filters |
| `--since` and `--until` without `--last` return every flow in the window. `--type` accepts `policy-verdict`, `drop`, `l7`; repeated filters are ORed. `--print-policy-names` exists. | Cilium v1.20.5 `hubble/cmd/observe/flows.go` `getFlowsRequest`, `observe.go`; local `hubble observe --help` (here) | `hubble_flows` |
| `PolicyMatchAll` = 4, `PolicyMatchL3L4` = 2 (same in 1.18.17 and 1.20.5). | `pkg/monitor/api/types.go` (here) | A1.matchTypes |
| With `cilium-values.yaml`, all three charts render the expected cilium-config keys, DaemonSets `cilium` and `cilium-envoy`, Deployments `cilium-operator` and `hubble-relay`, and Relay Service port 80. | `helm template` on the pulled charts (here) | T1 |
| The default identity-label filter keeps `policy.nomothetes.io/probe` (its ignore patterns are unanchored regexes for `io.kubernetes`, `kubernetes.io`, `k8s.io` and others, none of which match). | 1.20.5 `pkg/labelsfilter/filter.go` (here); C0 checks it live | C0 |
| Sanitize rejects L7 rules on a non-TCP port except DNS, with "L7 rules can only apply to TCP (not %s) except for DNS rules", in all three minors; `internal/render` does not refuse such a rule. | `pkg/policy/api/rule_validation.go` at the three tags; M0.02 T4 refusal list (here) | C3 |
| `In [x]` plus `DoesNotExist` on one key never matches, in all three minors. | M0.01 A.3 | C2, C4 |
| Since 1.18.0 the agent adds an L7 allow-all to L7 rules on endpoints that are not default-deny in that direction. | M0.01 A.3 | B7, D9 |
| In 1.20, plain allows for other selectors reach Envoy as allow rules, so overlapping identities are unfiltered; 1.18 and 1.19 were not checked; L3-only bypass was not settled in source. | M0.01 A.3 and verification research | B4, B5 |
| agnhost 2.66.1 is a multi-arch index `sha256:6e2eef87...66a4`; its image adds `bind-tools` and `curl`; `netexec` answers 200 on every unknown path and `--udp-port=-1` disables UDP. | registry.k8s.io manifest (here); `test/images/agnhost/Dockerfile` and `netexec/netexec.go` (here) | workloads |
| Re-read for the cross-plan pin check: registry.k8s.io returns `Docker-Content-Digest: sha256:6e2eef87d0dc77e070a7549bc5fdfa290c0fefe3359eb33c2ad1eda692fe66a4` (OCI index) for agnhost 2.66.1 and `sha256:101f3357d1ad890c3090e78ea6c6a47dc5137cbe19836796e13d5dcb2b84d2e6` (Docker manifest list) for 2.61, M0.09's former pin. The 2.66.1 index has linux/amd64, linux/arm64, linux/ppc64le, linux/s390x and three windows/amd64 images; its linux/amd64 config says created 2026-07-29 with ENTRYPOINT `/agnhost`. The `connect` command that M0.09 uses prints `TIMEOUT` to stderr and exits 1 on a timed-out dial in 2.66.1 as in 2.61 (M0.09's appendix), and `netexec` still serves `/healthz`, `/hostname` and `/echo`, so 2.66.1 serves M0.09 too. | `curl -I` on `/v2/e2e-test-images/agnhost/manifests/<tag>`, the index and config blob (here, 2026-12-01); `test/images/agnhost/VERSION` (`2.66.1`), `connect/connect.go` and `netexec/netexec.go` at kubernetes commit `b98489cbbf89608b708be12e5a526e8b814cb84f` (2026-07-24, the 2.66.1 bump) (here) | "Pinned versions", T11 step 2 |
| Hubble CLI v1.20.4 archives and their sha256 values; the archive holds a single `hubble` binary. | github.com/cilium/hubble release assets; `tar -tzf` (here) | `install_hubble` |
| kind v0.30.0 supports `--kubeconfig`, `--image`, `--config` on create and `--kubeconfig` on delete. | local `kind create cluster --help` (here) | `cluster.sh` |
| Cilium 1.18 tests Kubernetes 1.30 to 1.33, 1.19 tests 1.31 to 1.34, 1.20 tests 1.33 to 1.36. | M0.01 A.3 | node image choice |
| `spikerender` builds, vets and lints clean (`0 issues.`) against M0.02 as planned (after its review), and prints the names and shapes listed in T3 steps 4 and 5. | Compiled and run in a scratch copy of M0.01 + M0.02 + M0.04 (here) | T3 |
| `TestVisibilityTestedMatchesSpikeResults` fails with an empty table and passing results. With the table filled, `TestPublishOnceWritesInfo` fails at `publisher_test.go:142` and the new test fails for minor 20 (M0.04's `TestVisibilityTestedFollowsTheCiliumMinor` deletes the entry); with both publisher fixes the package passes, also under `-count=3 -shuffle=on`. Altering a result makes the new test fail in both directions. | Run in the same scratch copy with M0.04's publisher files as published at 20:12 (here) | T9 |
| The harness runs end to end under bash 3.2 against a simulated `kubectl` and Hubble: with the expected Cilium behaviour every gate and control passes and all verdicts are true; when the simulation makes visibility flip endpoints, lets `egress: [{}]` allow traffic, or makes the probe select `target-x`, the visibility or probe verdict turns false. `selftest.sh` fails when `summarize.sh` is mutated. | Dry runs in the scratch copy (here, rerun in review) | T4 to T7 |
| Bash (3.2.57 and 5.3, non-POSIX mode) clears `set -e` inside command substitutions, and `exit` there ends only the subshell. A `die` called as `"$(http_code ...)"` inside `matrix`, `[[ ]]`, a `printf` argument or a multi-substitution assignment therefore did not stop the script: with a simulated `kubectl exec` failure, the first version recorded A1.connectivity, A3.negative-control and A3.restored as failures and exited 0. With `die` sending TERM to `$$` (a TERM trap exits) and `|| exit 1` in the polling loops, the same failure stops the run at once with exit 1 and records nothing more. | Run under `/bin/bash` 3.2.57 and bash 5.3 against the simulation (review) | `lib.sh` `die`, `wait_http`, `wait_dns`; `exp-a.sh` `matrix` |
| The DGX Spark, rebuilt as the floor cluster on 2026-12-03 with the owner's go-ahead and checked afterwards: hostname `spark-5343`, arm64; single-node k3s v1.33.13+k3s2 with the same server flags as before, `--flannel-backend=none --disable-network-policy --disable traefik --disable servicelb --write-kubeconfig-mode 644` (these do not disable k3s's own kube-proxy); Cilium 1.18.17 installed by Helm from the chart `cilium/cilium` in `kube-system` with the same values as before, `cluster.name=default`, `hubble.relay.enabled=true`, `hubble.ui.enabled=false`, `k8sServiceHost=127.0.0.1`, `k8sServicePort=6443`, `kubeProxyReplacement=true`, `operator.replicas=1`, `routingMode=tunnel`, `tunnelProtocol=vxlan`, `socketLB.enabled=true`; no Tetragon and no Nomothetes. After the rebuild the node was Ready, `cilium status` reported OK for Cilium, the operator, the Envoy DaemonSet and Hubble Relay, and a CiliumNetworkPolicy got `Valid=True` in `status.conditions`. Ubuntu 24.04 and kernel 7.0 come from the owner's description. It reboots often. *Superseded 2026-12-11: the Spark was wiped and left M0; nothing may reach it. Its pins, server flags and Cilium values carry over unchanged to the k3s floor host (M0.09-T17's `hack/k3s`), and its rebuild order is the order `rebuild.sh` follows.* | The rebuild and its checks, 2026-12-03 (in order: `helm uninstall` of `tetragon` and `cilium` with `--wait`, `k3s-uninstall.sh`, a reboot, k3s with `INSTALL_K3S_VERSION`, `helm install` of `cilium`, `cilium status --wait`); owner decision 2 of 2026-12-03; design §16.3 item 1 | T12 (history), `versions.env` |
| The Cilium 1.18.17 chart renders `enable-policy` (`policyEnforcementMode: default`), `enable-hubble`, `hubble-network-policy-correlation-enabled` (rendered because `hubble.networkPolicyCorrelation.enabled: true` exists), `enable-l7-proxy` (`l7Proxy: true`) and `enable-non-default-deny-policies` (`enableNonDefaultDenyPolicies: true`) with those defaults. It renders `hubble-event-buffer-capacity` only when `hubble.eventBufferCapacity` is set (the default, 4095, is commented out), and turns the Envoy DaemonSet on for new installs. So the Spark, installed with the values above, has the four keys `spark_checks` reads and a 4095-flow buffer. Since 2026-12-11 the same holds for the k3s floor host, which runs the same chart with the same values, and for `k3s_checks`. | Cilium v1.18.17 `install/kubernetes/cilium/templates/cilium-configmap.yaml`, `values.yaml` and `_helpers.tpl` (`envoyDaemonSetEnabled`) (here) | `k3s_checks`, `buffer_covers` |
| k3s v1.33.13+k3s2 deploys CoreDNS as Deployment `kube-system/coredns` with pod label and Service selector `k8s-app: kube-dns`, and the Service `kube-system/kube-dns`; the default cluster domain is `cluster.local`. | k3s `manifests/coredns.yaml` and `pkg/cli/cmds/server.go` at tag `v1.33.13+k3s2` (here) | A0 and B6 DNS names and selectors on the k3s floor host; `k3s_checks` |
| agnhost 2.66.1's linux/arm64 base image is `arm64v8/alpine:3.21`, so busybox `date -u +FORMAT` is in the image. | `test/images/agnhost/BASEIMAGE` and `Dockerfile` at kubernetes commit `b98489cbbf89608b708be12e5a526e8b814cb84f` (here) | `node_now` on the k3s floor host |
| `hubble observe --first N` returns the first N flows of each Hubble instance behind Relay (one on a single-node cluster). The default output of `hubble status` has the line `Current/Max Flows: <n>/<max> (<pct>%)`, with digit grouping; `max_flows` is the ring buffer's capacity, and `num_flows` reaches it once the buffer is full. Verified on this Mac on 2026-12-11 (spike) against Relay on the Lima VM with M0.09's values: `Healthcheck (via 127.0.0.1:14245): Ok`, `Current/Max Flows: 957/4,095 (23.37%)`, `Flows/s: 30.54`, `Connected Nodes: 1/1`; `buffer_covers`' `sed` reads that line as `957 4095`, and `hubble_up` waits for exactly `Connected Nodes: 1/1` there. | `hubble/cmd/observe/observe.go` (`--first`) and `hubble/pkg/printer/printer.go` (`WriteServerStatusResponse`) on cilium main of 2026-12-01; local `hubble observe --help` (v1.18.3) (here) | `buffer_covers` |
| Nomothetes' VAPs are named `nomothetes-*` (for example `nomothetes-children-guard`), and the children-guard denies non-operator writes with `managed-by=nomothetes`, reserved names or `nmt:` tags. Its CRDs carry `helm.sh/resource-policy: keep`, so they outlive an uninstall and cannot show whether Nomothetes is installed. | M0.04 plan (VAP table; `nomothetes-children-guard`); design §12 (here) | `k3s_checks` |
| Design §11: the DGX Spark "never gates CI" and "needs Relay for the visibility spike"; candidate evidence needs "zero lost events in the window". *Since 2026-12-11 the design's words about the Spark apply to the k3s floor host (owner decision of 2026-12-11).* | design §11 and §16.3 item 1 (here) | T12, `buffer_covers`, D12 |
| The Spark target dry-runs end to end under bash 3.2.57 and 5.3 against the simulated `kubectl` and Hubble (one arm64 node, k3s v1.33.13+k3s2, Cilium 1.18.17): every verdict true, results only in `results/spark/`, and cleanup restores `enable-non-default-deny-policies`. `spark_checks` stops the run for another k3s version, two nodes, an amd64 node, a Nomothetes VAP or Deployment, a non-default-deny CNP outside the spike (in `spec` or in `specs`), a managed CCNP other than the spike's own, and missing correlation, and lets the spike's own leftovers through. `buffer_covers` passes a full buffer that still reaches the window and stops a run whose window was cut. The kind dry run records the same cases and facts as before the Spark target existed. Against the patched M0.01 and M0.04's `internal/nomoinfo`, T9's expected failures (`visibility_test.go:77`, `:83`, `publisher_test.go:142`) are unchanged, golangci-lint reports `0 issues.`, and `TestReadSpikeResults` fails when `readSpikeResults` also reads `results/spark/`. The T1, T7 and T12 offline expectations were run as written. *Superseded 2026-12-11 in its names only: the Spark target is now the k3s target (`SPIKE_TARGET=k3s`, `k3s_checks`, `k3s_context`, `k3s_clean`, `run-k3s.sh`, `results/k3s/`, `K3S_KUBECONFIG`, `K3S_CONTEXT`, `K3S_FLOOR_*` in `versions.env`); the logic is unchanged. The simulated end-to-end dry run was not repeated on 2026-12-11; on that day only the k3s target's guards (`k3s_context` and `k3s_checks`) were dry-run again against a simulated `kubectl`, and the last row records that and what else was run.* | Scratch copy of the patched plan (here, 2026-12-03) | T1, T7, T9, T12 |
| shellcheck v0.11.0 (the `darwin.aarch64` archive of M0.09's pin) with M0.09's `make shellcheck` options, `--external-sources --source-path=SCRIPTDIR`, on the nine scripts this plan writes (`cluster.sh`, `exp-a.sh`, `exp-b.sh`, `exp-c.sh`, `lib.sh`, `run-spark.sh`, `run.sh`, `selftest.sh`, `summarize.sh`): without T1's directive, `lib.sh` gives SC2034 (warning) for `CILIUM_CHART_DIGEST`, `F_VERDICT`, `F_L7` and `F_DENIED` and nothing else is reported; with `# shellcheck shell=bash disable=SC2034` as `lib.sh`'s first line all nine are clean (exit 0), and the T1 step 5 command prints `version: 0.11.0` and `exit=0`. `/bin/bash -n` (3.2.57) still passes and T1 step 6 prints the same output. *On 2026-12-11 `run-spark.sh` became `run-k3s.sh` (the same code with the new names); shellcheck was not installed on the workstation that day, so the nine scripts were not rechecked with it. M0.09-T14's `make shellcheck` checks them when the plan runs.* | Scripts extracted from this plan and run (here, 2026-12-03) | T1 step 5, T11 step 1 |
| Lima v2.3.1 is the latest stable release (published 2026-12-07; v2.3.0 2026-11-06, v2.2.1 2026-10-03). Its macOS arm64 tarball `lima-2.3.1-Darwin-arm64.tar.gz` (52824492 bytes) has sha256 `79d2b6c357cfd1c4a93ead440d7f545c5b5e159d1c2090c4a2b418cfa4198bc1` in both the release's `SHA256SUMS` and the GitHub asset digest. It unpacks to `./bin/limactl`, `./share/lima/` and `./libexec/lima/`, so `tar -C bin/lima -xzf` gives `bin/lima/bin/limactl`; the `vz` driver is built into `limactl` (ad-hoc signed with the vz entitlement) and needs macOS 13 or later. The additional-guestagents tarball is not needed for an aarch64 guest on Apple Silicon. Read 2026-12-11. Verified on this Mac on 2026-12-11 (spike): `shasum -a 256 -c` against `SHA256SUMS` printed `lima-2.3.1-Darwin-arm64.tar.gz: OK`; the unpacked `bin/limactl` is ad-hoc signed, `limactl --version` printed `limactl version 2.3.1`, and it ran a `vz` VM on macOS 27 (Apple M3). M0.09's `vm.sh`, which unpacks it into `bin/lima`, has not run. | GitHub release API for `lima-vm/lima` v2.3.1; `SHA256SUMS`; `Makefile` and `website/content/en/docs/installation/_index.md` at v2.3.1 | "Pinned versions", T12 |
| The pinned VM image: `https://cloud-images.ubuntu.com/releases/noble/release-20261017/ubuntu-24.04-server-cloudimg-arm64.img`, arch `aarch64`, digest `sha256:50e24e1fb79e89116e939d90aa7738f7af48c442fa1bc2510131e0b39c50348e` (the same in Lima v2.3.1's `templates/_images/ubuntu-24.04.yaml` and Ubuntu's `SHA256SUMS`; a HEAD request returned 200, 616522752 bytes). Its manifest lists kernel `linux-image-6.8.0-147-generic` (the Spark ran 7.0: a fidelity difference) and systemd 255, so Lima's ssh uses the forwarded 127.0.0.1 port rather than vsock. Dated releases are removed after several months, so the pin will need a re-pin (M0.09's `hack/k3s/README.md`, "The Lima VM", has the steps). Read 2026-12-11. Verified on this Mac on 2026-12-11 (spike): Lima downloaded it in 29 s and checked the digest (`Attempting to download the image ... digest="sha256:50e24e1f..."`), converted it to a raw disk, and the guest ran Ubuntu 24.04.5 LTS, kernel `6.8.0-147-generic`, systemd 255 (255.4-1ubuntu8.18), cgroup v2 (`cgroup2fs`); Lima logged `SSH server does not seem to be running on vsock port, using usernet forwarder`, and the guest's address was 192.168.5.15 on Lima's user-mode network. | Lima v2.3.1 `templates/_images/ubuntu-24.04.yaml`; `cloud-images.ubuntu.com/releases/noble/release-20261017/SHA256SUMS` and `.manifest` | T12 step 5 (kernel), D12 |
| From Lima's documentation (read 2026-12-11, not run): `plain: true` keeps the VM "as close as possible to a physical host": no mounts, no non-static port forwarding, no Lima containerd, no guest agent, no host clock sync. *Superseded later on 2026-12-11: plain mode was not tested, and M0.09's `lima.yaml` has no `plain` key; it sets `mounts: []`, `containerd: {system: false, user: false}` and the catch-all rule `{guestIP: 0.0.0.0, guestIPMustBeZero: false, proto: any, ignore: true}` instead, so the guest agent runs.* Verified on this Mac on 2026-12-11 (spike) with that template: Lima logged `[hostagent] TCP (except for SSH) and UDP port forwarding is disabled` and listened on the Mac only on 127.0.0.1 (its ssh ports); k3s listened on `*:6443` in the guest, the guest agent reported it, and nothing listened on the Mac's 6443. With `portForwards: []` instead, Lima forwarded 6443 and about 15 other k3s and Cilium ports (6444, 10010, 10248 to 10250, 10256 to 10259, 9234, 9878, 9891, 9963, 9964, and UDP 5353) to the Mac's 127.0.0.1, and `curl -k https://127.0.0.1:6443/version` answered 401: so the ignore rule stays, and the API server is reached only through the ssh tunnel, as on the Spark. The guest agent started Lima's clock sync (`[hostagent] Time sync: guest agent is alive, starting time synchronization`); the guest clock's skew was not measured, at start or after the Mac sleeps (M0.09-T18 step 1 (a) measures it first). | Lima v2.3.1 `website/content/en/docs/config/plain.md`, `docs/config/port.md`, `templates/default.yaml`, `pkg/limayaml/defaults.go`, `pkg/hostagent/port.go`, `pkg/guestagent/kubernetesservice` | T12 (tunnel), "Test design" (clocks) |
| Lima names the guest `lima-<instance>` (dots and underscores become dashes; not configurable), so k3s's node and the ssh alias are `lima-<instance>`. Lima writes `~/.lima/<instance>/ssh.config` (mode 0600) at every start, with a new local port each time, `StrictHostKeyChecking=yes`, `BatchMode=yes` and `ControlMaster=auto` with `ControlPersist=yes`; the workstation reaches the guest as `ssh -F ~/.lima/<instance>/ssh.config lima-<instance>`, and a tunnel opened through it would be multiplexed into that persistent master unless it uses a master of its own: M0.09's `tunnel_up` gives the tunnel its own control socket (`-M -S`, `ControlPersist=no`) and `tunnel_down` closes it with `-O exit`, which M0.09-T18 step 1 (d) checks first. `limactl show-ssh` is deprecated. The guest user has the host user's name, and `user.passwordlessSudo` defaults to true. Read 2026-12-11. Verified on this Mac on 2026-12-11 (spike): hostname and k3s node `lima-nomo-floor-spike` for the instance `nomo-floor-spike`; `ssh.config` with `Host lima-nomo-floor-spike`, `Hostname 127.0.0.1`, the workstation user, `ControlMaster auto`, `ControlPersist yes`, `StrictHostKeyChecking yes`, and port 64120, which became 65095 after a `limactl stop` and `start` (so nothing may keep it); `sudo -n` worked. M0.09's tunnel through it, with `-F`, its own master socket (`-M -S <tmpdir>/ssh -o ControlPersist=no` override the config's master) and `-L 127.0.0.1:16443:127.0.0.1:6443`, listened only on 127.0.0.1:16443, kubectl reached `v1.33.13+k3s2` through it, and `tunnel_down` (`-O exit`) left nothing listening. Not verified: a tunnel whose client is killed with TERM (only simulated with a fake ssh; M0.09-T18 step 1 (d) is the first real check). | Lima v2.3.1 `pkg/instance/hostname/hostname.go`, `pkg/cidata/cidata.go`, `pkg/sshutil/format.go` and `sshutil.go`, `pkg/hostagent/hostagent.go`, `docs/usage/ssh.md`, `docs/releases/deprecated.md`, `templates/default.yaml` | T12 ("The floor host", step 5) |
| Unknown from Lima's sources (read 2026-12-11): whether a guest `sudo reboot` under vmType `vz` comes back by itself (the host agent keeps running and ssh returns) or ends in Virtualization.framework's stopped state, after which the instance is Stopped and needs `limactl start`. Lima's own boot scripts reboot guests and its host agent waits through it, but none of that evidence is specific to `vz`. *Resolved later on 2026-12-11.* Verified on this Mac on 2026-12-11 (spike): `node.sh destroy` (`k3s-uninstall.sh`, then `systemd-run --on-active=5 systemctl reboot`) returned in 3 s; the VM reset in place: ssh failed at +14 s and answered at +17 s with a new `/proc/sys/kernel/random/boot_id`, `limactl list` said `Running` throughout with the same ssh port, and the host agent logged no `[VZ]` state change. The `cilium_host`, `cilium_net` and `cilium_vxlan` links and 41 pinned maps that survived `helm uninstall cilium --wait` were gone after it. Whatever M0.09-T18 step 1 records, `rebuild.sh` handles both outcomes: `wait_reboot` waits for a new boot id over ssh, runs `limactl start` once if the VM shows Stopped and `limactl stop --force` and `start` in any other state but Running; those two branches are guards and have not run. A `limactl stop` (4 s) and `start` (14 s) also worked: k3s and Cilium came back by themselves within about 50 s, on a new ssh port. | Lima v2.3.1 `pkg/driver/vz/vm_darwin.go`, `boot.Linux/00-reboot-if-required.sh`, `docs/dev/internals.md`; lima-vm/lima issue 2186, PR 5358, issue 4888 | T12 step 5 |
| Fallback if Lima does not work on this workstation (named only; no scripts in M0): k3d v5.9.0 (`k3d-darwin-arm64`, asset digest `sha256:fe106541d5d0a3f18debcd4d432a16f8c0ce3e6ddc06f8fbb6f696a122313e00`) with `rancher/k3s:v1.33.13-k3s2` (index `sha256:ada5ff2e138120efe877f76d514dedda65b304122112b982eab532732c028c89`). Cilium's k3s guide passes `--flannel-backend=none --disable-network-policy` (plus `--disable-kube-proxy` for kube-proxy-free mode), and Cilium needs a shared bpffs in each node container. k3s would then run on the Docker VM's kernel, not a kernel of its own: a fidelity loss D12 would have to record. Read 2026-12-11, not run. *Not needed so far: Lima ran on this Mac in the spike of 2026-12-11.* | k3d v5.9.0 release; Docker Hub `rancher/k3s` tag `v1.33.13-k3s2`; Cilium v1.18.17 `Documentation/installation/k3s.rst`; k3d issue 363 | open question 9 |
| The k3s floor host on the Lima VM, verified on this Mac on 2026-12-11 (spike): `limactl start --name=nomo-floor-spike --tty=false <template>` took 46 s with a cold image cache and printed ``READY. Run `limactl shell nomo-floor-spike` to open the shell.``; the guest had 3 CPUs and 4905 MiB. M0.09's `node.sh install` (pinned `install.sh` and `k3s-arm64` by sha256, the Spark's server flags) installed k3s in 11 s (`[INFO]  Using v1.33.13+k3s2 as release`, `[INFO]  Skipping binary downloaded, installed k3s matches hash`, `k3s v1.33.13+k3s2 is running on lima-nomo-floor-spike`); `/etc/rancher/k3s/k3s.yaml` had cluster, user and context `default` and server `https://127.0.0.1:6443`, and `node.sh identity` printed `hostname=lima-nomo-floor-spike arch=arm64 k3s=v1.33.13+k3s2 api=up context=default server=https://127.0.0.1:6443 nodes=lima-nomo-floor-spike`. An arm64 image saved by Docker on the Mac, streamed over ssh and imported with `sudo -n k3s ctr --namespace k8s.io images import --digests`, ran in a pod with `imagePullPolicy: Never`. The rebuild order (`helm uninstall cilium --wait`, `k3s-uninstall.sh`, the reboot, k3s, Cilium) worked, with k3s again in 11 s. Idle with k3s, Cilium and Relay the guest used about 1.2 GiB, 0.2 to 0.5 cores and 4.3 GB of disk; the 4 CPUs, 8 GiB and 40 GiB of M0.09's `lima.yaml` are an estimate, not measured. Not run: M0.09's `vm.sh` and `rebuild.sh` themselves, Lima's kept `lima.yaml` and `lima-version`, the operator image and chart, the suites, and this spike's experiments. | The spike's logs and result (outside the repository); M0.09-T17 and T18 | T12 steps 5 and 6, T11 step 4, D11, D12 |
| Cilium and Hubble on the Lima VM, verified on this Mac on 2026-12-11 (spike): Cilium 1.18.17 from `oci://quay.io/cilium/charts/cilium:1.18.17@sha256:46a9b218...` with the Spark's values unchanged, installed by helm through the tunnel: `helm install --wait` returned after 5 to 7 s with every Cilium pod still Pending (on one node the chart's `maxUnavailable` lets helm's check pass), so only a Cilium status wait shows readiness. The workstation's cilium CLI v0.18.9 through the tunnel (`cilium status --wait`) reported `Cilium: OK`, `Operator: OK`, `Envoy DaemonSet: OK`, `Hubble Relay: OK` and `ClusterMesh: disabled` at 74 s, and at 88 s after a rebuild; the node was Ready. The VM has no cilium CLI (`command -v cilium` fails), so M0.09's `node.sh cilium-status` uses its in-cluster check there (rollouts and `cilium-dbg status --brief`, which must print `OK`); that branch has not run. The operator set `Valid=True` ("Policy validation succeeded") on a simple CNP within 2 s and `Valid=False` ("rule must have at least one of Ingress, IngressDeny, Egress, EgressDeny") on one whose four rule lists were empty, the condition `wait_valid` and experiment C read. Hubble Relay answered through `kubectl port-forward --address 127.0.0.1 svc/hubble-relay 14245:80` (through the tunnel): `hubble status` printed `Connected Nodes: 1/1`, and `hubble observe --last 5` printed flows; `hubble_up` takes the same route on port 4318 with kubectl's default address `localhost`, which kubectl binds on the loopback only (127.0.0.1 and ::1, from kubectl's documentation). | The spike's logs and result (outside the repository); `kubectl port-forward --help` | T12 steps 5 to 7, `k3s_checks`, `hubble_up`, D12 |
| The spike's k3s target as this plan writes it on 2026-12-11: every script extracted from the plan passes `bash -n` under `/bin/bash` 3.2.57 and bash 5.3.20; T1 step 6 prints exactly the expected lines under both; `selftest.sh` prints `selftest passed` with `k3s-results-dir: ok`, and fails as T7 step 3 says when `k3s) RESULTS_DIR="$RESULTS_DIR/k3s" ;;` becomes `k3s) ;;`; T12 step 2 prints exactly its expected lines, including `no ssh or limactl`; the `bash -c` bodies of T11, T12 and the README section pass `bash -n`, and the rebuild command refuses (exit 2) when `NOMO_K3S_HOST` is not `lima` (checked against a stand-in for `hack/k3s/lib.sh`, not M0.09's); the Go files of T9 are `gofmt -l` clean; the YAML files parse. `k3s_context` and `k3s_checks`, sourced from the extracted `lib.sh` with `SPIKE_TARGET=k3s` against a simulated `kubectl` under both bashes, pass the floor cluster (one arm64 node, v1.33.13+k3s2, the four `cilium-config` keys, Relay ready) with the spike's own leftovers (a non-default-deny CNP in `spike-vis`, the CCNP `probe-cluster-nmt-probe`), and stop with their `FATAL` line for: another k3s version, two nodes, an amd64 node, a `nomothetes-*` VAP, a `nomothetes-*` Deployment, a non-default-deny CNP outside the spike (in `spec` and in `specs`), another managed CCNP, correlation off, Relay not ready, and no `K3S_KUBECONFIG`. The experiments and `buffer_covers` were not dry-run again on the k3s target (their logic did not change). No cluster, VM, Lima binary or ssh was used. | Scripts extracted from this plan and run (here, 2026-12-11) | T1, T7, T9, T11, T12 |
| The spike's facts folded into this plan on 2026-12-11, after the spike: the 18 bash blocks of T11 and T12 (the README section's included), extracted from this plan, pass `bash -n` under `/bin/bash` 3.2.57 and bash 5.3.20, and so do the `bash -c` bodies inside them. Against a stand-in for `hack/k3s/lib.sh`, `vm.sh` and `rebuild.sh` (not M0.09's) and a fake `kubectl` and `hubble`, under both bashes: the README's rebuild command calls `vm.sh up`, then `rebuild.sh --destroy=lima-nomo-floor`, and refuses with exit 2 when `NOMO_K3S_HOST` is not `lima`; the README's Hubble command opens the tunnel, runs `hubble observe --server 127.0.0.1:14245 ...`, stops its port-forward and closes the tunnel. `buffer_covers`' `sed` reads the spike's `Current/Max Flows: 957/4,095 (23.37%)` as `957 4095`. The statements about `hack/k3s` were checked against M0.09-T17's interface as M0.09's revision of that day writes it (names, `vm.sh` subcommands, the tunnel, `wait_reboot`, `rebuild.sh` on a VM without k3s, `node.sh cilium-status`). No VM, cluster, Lima binary or ssh was used. | Scripts extracted from this plan and run (here, 2026-12-11) | T11 step 4, T12 |
