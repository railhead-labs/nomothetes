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
  `github-token`, or list users instead. Without it, `verify` cannot read
  the team and does not count that member's approval: CLS-001 stays
  blocking (exit 1), and the output says why.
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
| 2 | usage: `command` is not `lint` or `verify`, `base` is empty and the run is not for a pull request, or `base` holds a character other than letters, digits, `.`, `_`, `/` and `-` or starts with `-`. `nomo` also exits 2 for a `cilium-minor` other than 18, 19 or 20, or a `--changed` value that starts with `-` |
| 3 | inconclusive (VER-001: the live status is not written by the operator for this generation). No consent clears it; run `verify` again once the operator has reconciled the policy |
| 4 | environment: a missing token, an event file that cannot be read or has no head commit SHA, a Git problem, or a cluster or GitHub API problem when no blocking finding already fails the run (exit 4 then replaces 0 or 3). An unreachable cluster or unreadable reviews usually leave CLS-001 unapproved, so such a run exits 1 and lists the problem |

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
