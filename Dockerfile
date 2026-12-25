FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
ARG TARGETOS=linux TARGETARCH=amd64 VERSION=dev REVISION=unknown
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
    -ldflags "-s -w -X main.version=$VERSION -X main.revision=$REVISION" \
    -o /kube-netcheck ./cmd/kube-netcheck

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /kube-netcheck /kube-netcheck
USER 65532:65532
ENTRYPOINT ["/kube-netcheck"]
