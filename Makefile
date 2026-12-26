.PHONY: build test web fmt vet

build:
	GOTOOLCHAIN=local CGO_ENABLED=0 go build -o bin/dnsku ./cmd/dnsku

test:
	GOTOOLCHAIN=local go test ./...

vet:
	GOTOOLCHAIN=local go vet ./...

web:
	cd web && npm run build

fmt:
	gofmt -w cmd internal
