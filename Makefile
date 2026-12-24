MODULE := github.com/mmrzaf/vigil
VERSION ?= $(shell git describe --tags --dirty --always 2>/dev/null | sed 's/^v//' | grep . || echo dev)
# A build with changes that no commit holds says so.
COMMIT ?= $(shell git describe --always --abbrev=12 --exclude='*' --dirty=-changed 2>/dev/null || echo none)
# The build date is the commit date, so rebuilding a commit gives the same binary.
SOURCE_DATE_EPOCH ?= $(shell git log -1 --format=%ct 2>/dev/null || echo 0)
DATE ?= $(shell date -u -d @$(SOURCE_DATE_EPOCH) +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w \
	-X $(MODULE)/internal/version.Version=$(VERSION) \
	-X $(MODULE)/internal/version.Commit=$(COMMIT) \
	-X $(MODULE)/internal/version.Date=$(DATE)

.DEFAULT_GOAL := help
.PHONY: help build check test race fuzz bpf tools dist range-tools clean

help: ## Show the available commands
	@grep -E '^[a-z-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-12s %s\n", $$1, $$2}'

build: ## Build bin/vigil
	@mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o bin/vigil ./cmd/vigil

check: ## Run every check that needs no virtual machine
	./scripts/check.sh

test: ## Run the tests
	go test ./...

race: ## Run the tests with the race detector
	go test -race ./...

fuzz: ## Fuzz every parser for a few seconds
	./scripts/fuzz.sh

bpf: ## Compile the kernel programs (needs clang 19)
	./scripts/build-bpf.sh

tools: ## Fetch the compiler and virtual machine tools into a cache, without root
	./range/tools.sh

range-tools: build ## Build what the attack range needs
	CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -o bin/victim ./range/victim
	CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -o bin/probe ./range/probe

dist: ## Build a release into dist/, with VERSION=1.2.3
	VERSION="$(VERSION)" ./scripts/dist.sh

clean: ## Remove build output
	$(RM) -r bin dist coverage.out
