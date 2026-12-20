.PHONY: help lint test test-web build build-web build-agent-linux-musl build-agent-windows build-agents stage-artifacts proto check

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-18s %s\n", $$1, $$2}'

lint: ## Run Go, Rust, Web TypeScript, and JSON Schema checks
	@test -z "$$(gofmt -l orchestrator/)" || (echo "Unformatted Go files:"; gofmt -l orchestrator/; exit 1)
	cd orchestrator && CGO_ENABLED=0 go vet ./...
	@if command -v golangci-lint >/dev/null 2>&1; then cd orchestrator && CGO_ENABLED=0 golangci-lint run; fi
	cd agent && cargo fmt --check
	cd agent && cargo clippy --all-targets -- -D warnings
	@if [ -d web ]; then cd web && bun install --frozen-lockfile && bun run typecheck; fi
	@for f in schemas/*.json; do python3 -m json.tool "$$f" >/dev/null || exit 1; done

test: ## Run Go (CGO_ENABLED=0) and Rust unit/integration tests
	cd orchestrator && CGO_ENABLED=0 go test -v ./...
	cd agent && cargo test

test-web: ## Run Web Dashboard TypeScript checks and Vitest suite
	cd web && bun install --frozen-lockfile && bun run typecheck && bun run test

build: ## Build static meteor orchestrator and meteor-bot agent
	@mkdir -p bin
	cd orchestrator && CGO_ENABLED=0 go build -o ../bin/meteor ./cmd/meteor
	cd agent && cargo build

build-web: ## Build production Web Dashboard SPA bundle (web/dist)
	cd web && bun install --frozen-lockfile && bun run build

build-agent-linux-musl: ## Cross-compile static meteor-bot for x86_64-unknown-linux-musl
	@mkdir -p bin
	cd agent && CC_x86_64_unknown_linux_musl=musl-gcc cargo build --release --target x86_64-unknown-linux-musl
	cp agent/target/x86_64-unknown-linux-musl/release/meteor-bot bin/meteor-bot-linux-amd64

build-agent-windows: ## Cross-compile meteor-bot PE executable for x86_64-pc-windows-gnu
	@mkdir -p bin
	cd agent && CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc cargo build --release --target x86_64-pc-windows-gnu
	cp agent/target/x86_64-pc-windows-gnu/release/meteor-bot.exe bin/meteor-bot-windows-amd64.exe

build-agents: build-agent-linux-musl build-agent-windows ## Cross-compile Linux musl and Windows PE meteor-bot binaries

stage-artifacts: build build-agents ## Sync cross-compiled meteor-bot binaries into ~/.meteor/cache/artifacts/
	./bin/meteor artifact sync --from-dir ./bin

proto: ## Generate Go protobuf stubs from proto/
	@command -v protoc >/dev/null || (echo "protoc not found"; exit 1)
	@command -v protoc-gen-go >/dev/null || (echo "protoc-gen-go not found"; exit 1)
	@command -v protoc-gen-go-grpc >/dev/null || (echo "protoc-gen-go-grpc not found"; exit 1)
	protoc -I proto/meteor/c2/v1 \
		--go_out=orchestrator/pkg/c2v1 --go_opt=paths=source_relative \
		--go-grpc_out=orchestrator/pkg/c2v1 --go-grpc_opt=paths=source_relative \
		proto/meteor/c2/v1/agent.proto

check: lint test-web build-web test build ## Run all lint, web, test, and build checks
