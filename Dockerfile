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
