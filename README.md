# Nomothetes

Declarative Cilium network policy for Kubernetes, with real status, evidence
and admission-enforced ownership. Fully open source (Apache-2.0) and
self-hosted.

**Status:** pre-release, milestone M0. Do not use it in production.

**Requires:** Kubernetes 1.33 or later and Cilium 1.18, 1.19 or 1.20.

## Parts

- `nomothetes-operator`: one Deployment per cluster.
- `nomo`: the CLI for people, CI and Claude Code.
- The `nomothetes` Claude Code plugin: one skill, reference files and hooks.

The design is in `docs/plans/2026-12-01-nomothetes-design.md`.

## Build

You need Go (go.mod pins the toolchain; an older `go` downloads it), make,
and docker plus kind for the end-to-end tests.

    make build          # bin/nomo and bin/nomothetes-operator
    make test           # unit tests
    make envtest        # API server tests; downloads envtest binaries
    make envtest-matrix # the same on Kubernetes 1.33.0, 1.36.2 and 1.37.0
    make lint           # gofmt check and golangci-lint

## Licence

Apache-2.0. See `LICENSE`.
