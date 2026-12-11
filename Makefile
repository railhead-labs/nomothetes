# Nomothetes build. Run `make help` for the targets.
# The flags are in SHELL too because GNU make 3.81 (the macOS default) ignores .SHELLFLAGS.
SHELL := /usr/bin/env bash -eu -o pipefail
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help

# go.mod pins the toolchain (go1.27.4); auto lets an older local go fetch it.
export GOTOOLCHAIN := auto

MODULE := github.com/nomothetes/nomothetes
LOCALBIN ?= $(CURDIR)/bin

## Tool versions (M0.01). Change them only in a dedicated commit.
CONTROLLER_GEN_VERSION ?= v0.23.0
SETUP_ENVTEST_VERSION ?= v0.25.3
GOLANGCI_LINT_VERSION ?= v2.15.0

## envtest: the Kubernetes floor (1.33) plus the newest two minors, from an index
## pinned to a commit. The first entry must equal version.EnvtestFloorVersion.
ENVTEST_INDEX ?= https://raw.githubusercontent.com/kubernetes-sigs/controller-tools/1031496fc98a4f51010c3bdfdeb57b5d67bea7bd/envtest-releases.yaml
ENVTEST_K8S_VERSION ?= 1.37.0
ENVTEST_K8S_VERSIONS ?= 1.33.0 1.36.2 1.37.0

CONTROLLER_GEN := $(LOCALBIN)/controller-gen-$(CONTROLLER_GEN_VERSION)
SETUP_ENVTEST := $(LOCALBIN)/setup-envtest-$(SETUP_ENVTEST_VERSION)
GOLANGCI_LINT := $(LOCALBIN)/golangci-lint-$(GOLANGCI_LINT_VERSION)

VERSION ?= dev
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -X $(MODULE)/internal/version.version=$(VERSION) \
	-X $(MODULE)/internal/version.commit=$(COMMIT) \
	-X $(MODULE)/internal/version.date=$(DATE)

.PHONY: help
help: ## Show this help.
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  %-18s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

.PHONY: generate
generate: $(CONTROLLER_GEN) ## Generate deepcopy code for api/.
	$(CONTROLLER_GEN) object:headerFile=hack/boilerplate.go.txt paths=./api/...

.PHONY: manifests
manifests: $(CONTROLLER_GEN) ## Generate CRDs into config/crd/bases.
	$(CONTROLLER_GEN) crd paths=./api/... output:crd:artifacts:config=config/crd/bases

.PHONY: bundles
bundles: manifests ## Copy the generated CRDs into internal/bundles (lint embeds them).
	cp config/crd/bases/policy.nomothetes.io_managedpolicies.yaml config/crd/bases/policy.nomothetes.io_clustermanagedpolicies.yaml internal/bundles/crds/nomothetes/

.PHONY: verify-generated
verify-generated: generate manifests ## Fail if generated files are stale (needs git).
	git diff --exit-code -- api config/crd
	@untracked="$$(git ls-files --others --exclude-standard -- api config/crd)"; if [ -n "$$untracked" ]; then echo "untracked generated files:"; echo "$$untracked"; exit 1; fi

.PHONY: test
test: ## Unit tests. No envtest, no cluster.
	go test -count=1 ./...

.PHONY: envtest
envtest: $(SETUP_ENVTEST) ## envtest suites (build tag envtest) against ENVTEST_K8S_VERSION.
	KUBEBUILDER_ASSETS="$$($(SETUP_ENVTEST) use $(ENVTEST_K8S_VERSION) --index $(ENVTEST_INDEX) --bin-dir $(LOCALBIN)/k8s -p path)" \
		go test -tags envtest -count=1 ./...

.PHONY: envtest-matrix
envtest-matrix: ## envtest suites against every version in ENVTEST_K8S_VERSIONS.
	for v in $(ENVTEST_K8S_VERSIONS); do $(MAKE) --no-print-directory envtest ENVTEST_K8S_VERSION=$$v; done

.PHONY: fmt-check
fmt-check: ## List Go files that gofmt would change; fail if any.
	@out="$$(gofmt -l $$(find . -name '*.go' -not -path './bin/*'))"; \
	if [ -n "$$out" ]; then echo "gofmt -l reports:"; echo "$$out"; exit 1; fi

.PHONY: lint
lint: fmt-check $(GOLANGCI_LINT) ## gofmt check plus golangci-lint.
	$(GOLANGCI_LINT) run ./...

.PHONY: build
build: ## Build bin/nomo and bin/nomothetes-operator.
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(LOCALBIN)/nomo ./cmd/nomo
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(LOCALBIN)/nomothetes-operator ./cmd/operator

.PHONY: e2e
e2e: ## kind e2e suites (build tag e2e). Needs a cluster from `make kind-up` (M0.09).
	go test -tags e2e -count=1 -timeout 60m ./test/e2e/...

.PHONY: kind-up
kind-up: ## Create the kind cluster with Cilium (script from M0.09).
	hack/kind/up.sh

.PHONY: kind-down
kind-down: ## Delete the kind cluster (script from M0.09).
	hack/kind/down.sh

.PHONY: tools
tools: $(CONTROLLER_GEN) $(SETUP_ENVTEST) $(GOLANGCI_LINT) ## Install the pinned tools into bin/.

$(LOCALBIN):
	mkdir -p $(LOCALBIN)

$(CONTROLLER_GEN): | $(LOCALBIN)
	GOBIN=$(LOCALBIN) go install sigs.k8s.io/controller-tools/cmd/controller-gen@$(CONTROLLER_GEN_VERSION)
	mv $(LOCALBIN)/controller-gen $@

$(SETUP_ENVTEST): | $(LOCALBIN)
	GOBIN=$(LOCALBIN) go install sigs.k8s.io/controller-runtime/tools/setup-envtest@$(SETUP_ENVTEST_VERSION)
	mv $(LOCALBIN)/setup-envtest $@

$(GOLANGCI_LINT): | $(LOCALBIN)
	GOBIN=$(LOCALBIN) go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
	mv $(LOCALBIN)/golangci-lint $@

## Chart and image (M0.04).
IMG ?= ghcr.io/nomothetes/nomothetes-operator:dev

.PHONY: chart
chart: manifests ## Regenerate the chart's CRD, admission and family RBAC templates.
	go run ./hack/genchart

.PHONY: chart-test
chart-test: ## helm lint plus the chart tests (needs helm 3.19+ on PATH).
	helm lint --strict charts/nomothetes --namespace nomothetes-system
	NOMO_REQUIRE_HELM=1 go test -count=1 ./test/chart/ ./internal/chartgen/

.PHONY: docker-build
docker-build: ## Build the operator image as $(IMG).
	docker build -t $(IMG) --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) .
