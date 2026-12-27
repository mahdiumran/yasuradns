# Go 1.26 for yasuradns only (stdlib security fixes); the system `go` stays untouched for other projects.
GO ?= /usr/local/go1.26/bin/go
LDFLAGS ?=

.PHONY: build test web fmt vet

build:
	GOTOOLCHAIN=local CGO_ENABLED=0 $(GO) build -ldflags "$(LDFLAGS)" -o bin/yasuradns ./cmd/yasuradns

test:
	GOTOOLCHAIN=local $(GO) test ./...

vet:
	GOTOOLCHAIN=local $(GO) vet ./...

web:
	cd web && npm run build

fmt:
	$(dir $(GO))gofmt -w cmd internal
