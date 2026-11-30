.PHONY: test vet build clean

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X cdnmesh/internal/build.Version=$(VERSION)

vet:
	go vet ./...

test:
	go test -race ./...

build:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/cdn-mesh-linux-arm64 ./cmd/cdn-mesh
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/cdn-mesh-linux-amd64 ./cmd/cdn-mesh
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/cdn-mesh-windows-amd64.exe ./cmd/cdn-mesh
	cd bin && sha256sum * > SHA256SUMS 2>/dev/null || true

clean:
	rm -rf bin
