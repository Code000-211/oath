.PHONY: build test test-contract clean install-local

CGO_ENABLED ?= 0
BIN_DIR := bin

build:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=$(CGO_ENABLED) go build -trimpath -o $(BIN_DIR)/oath ./cmd/oath
	@ln -sf oath $(BIN_DIR)/git-oath

test:
	CGO_ENABLED=$(CGO_ENABLED) go test -count=1 ./...

test-race:
	go test -race -count=1 ./...

test-contract: build
	CGO_ENABLED=$(CGO_ENABLED) go test -v -count=1 ./tests/contract/...

clean:
	rm -rf $(BIN_DIR)
