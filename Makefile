.PHONY: setup check verify fmt-check test vet race portability

setup:
	git config --local core.hooksPath .githooks
	@echo "Local Git hooks enabled."

fmt-check:
	@./scripts/check-format.sh

test:
	go test ./...

vet:
	go vet ./...

check: fmt-check test vet

race:
	go test -race ./...

portability:
	@set -e; for target in darwin/arm64 linux/amd64 linux/arm64 windows/amd64 windows/arm64; do \
		os=$${target%/*}; arch=$${target#*/}; \
		echo "Cross-compiling $$target without CGO"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build ./...; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -o /dev/null ./testdata/mcp-server; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go test -c -o /dev/null ./internal/spike; \
	done

verify: check race portability
	go mod verify
