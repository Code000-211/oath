.PHONY: build test test-race test-contract bench clean install-local

CGO_ENABLED ?= 0
BIN_DIR := bin

build:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=$(CGO_ENABLED) go build -trimpath -o $(BIN_DIR)/oath ./cmd/oath
	@ln -sf oath $(BIN_DIR)/git-oath
	CGO_ENABLED=$(CGO_ENABLED) go build -trimpath -o $(BIN_DIR)/oath-bench ./cmd/oath-bench

test:
	CGO_ENABLED=$(CGO_ENABLED) go test -count=1 ./...

test-race:
	go test -race -count=1 ./...

test-contract: build
	OATH_CHECK_FULL_CONTRACT=1 CGO_ENABLED=$(CGO_ENABLED) go test -v -count=1 ./tests/contract/...

bench: build
	./$(BIN_DIR)/oath-bench --pairs 4 --files 64 --json

clean:
	rm -rf $(BIN_DIR)
