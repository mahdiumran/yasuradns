.PHONY: build test web fmt vet

build:
	CGO_ENABLED=0 go build -o bin/dnsku ./cmd/dnsku

test:
	go test ./...

vet:
	go vet ./...

web:
	cd web && npm run build

fmt:
	gofmt -w cmd internal
