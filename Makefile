.PHONY: help lint test build proto check

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-14s %s\n", $$1, $$2}'

lint: ## Run Go, Rust, and JSON Schema checks
	@test -z "$$(gofmt -l orchestrator/)" || (echo "Unformatted Go files:"; gofmt -l orchestrator/; exit 1)
	cd orchestrator && CGO_ENABLED=0 go vet ./...
	cd agent && cargo fmt --check
	cd agent && cargo clippy --all-targets -- -D warnings
	@for f in schemas/*.json; do python3 -m json.tool "$$f" >/dev/null || exit 1; done

test: ## Run Go (CGO_ENABLED=0) and Rust unit tests
	cd orchestrator && CGO_ENABLED=0 go test -v ./...
	cd agent && cargo test

build: ## Build static meteor orchestrator and meteor-bot agent
	@mkdir -p bin
	cd orchestrator && CGO_ENABLED=0 go build -o ../bin/meteor ./cmd/meteor
	cd agent && cargo build

proto: ## Generate Go protobuf stubs from proto/
	@command -v protoc >/dev/null || (echo "protoc not found"; exit 1)
	@command -v protoc-gen-go >/dev/null || (echo "protoc-gen-go not found"; exit 1)
	@command -v protoc-gen-go-grpc >/dev/null || (echo "protoc-gen-go-grpc not found"; exit 1)
	protoc -I proto/meteor/c2/v1 \
		--go_out=orchestrator/pkg/c2v1 --go_opt=paths=source_relative \
		--go-grpc_out=orchestrator/pkg/c2v1 --go-grpc_opt=paths=source_relative \
		proto/meteor/c2/v1/agent.proto

check: lint test build ## Run all lint, test, and build checks
