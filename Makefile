BINARY := package-checker
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
DIST_DIR ?= dist

GO ?= go
GOFLAGS ?=
GOLANGCI_LINT ?= golangci-lint
GORELEASER ?= goreleaser
PROGRAM_VERSION = $(word 3,$(shell $(GO) run . --version))
PREVIOUS_RELEASE_TAG = $(shell git describe --tags --abbrev=0 2>/dev/null)
HOST_OS := $(shell uname -s | tr A-Z a-z)
LDFLAGS := -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)
LINUX_LDFLAGS := $(LDFLAGS) -bindnow
HARDENING_FLAGS := -trimpath -buildmode=pie

ifeq ($(HOST_OS),linux)
BUILD_FLAGS := $(HARDENING_FLAGS) -ldflags "$(LINUX_LDFLAGS)"
else
BUILD_FLAGS := $(HARDENING_FLAGS) -ldflags "$(LDFLAGS)"
endif

.PHONY: all build fmt-check lint test vet fix check check-hardening snapshot clean release linux linux-amd64 linux-arm64 darwin darwin-amd64 darwin-arm64 windows windows-amd64

all: build

build:
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 $(GO) build $(GOFLAGS) $(BUILD_FLAGS) -o $(DIST_DIR)/$(BINARY) .

fmt-check:
	$(GOLANGCI_LINT) fmt --diff

lint:
	$(GOLANGCI_LINT) run ./...

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

fix:
	$(GO) fix ./...

check: fmt-check lint test vet

check-hardening: release
	$(GO) run ./internal/checkhardening $(DIST_DIR)/$(BINARY)-*-amd64* $(DIST_DIR)/$(BINARY)-*-arm64*

snapshot:
	GORELEASER_PREVIOUS_TAG=$(PREVIOUS_RELEASE_TAG) GORELEASER_CURRENT_TAG=v$(PROGRAM_VERSION) $(GORELEASER) release --snapshot --clean

release: linux darwin windows

linux: linux-amd64 linux-arm64

linux-amd64:
	@mkdir -p $(DIST_DIR)
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 $(GO) build $(GOFLAGS) $(HARDENING_FLAGS) -ldflags "$(LINUX_LDFLAGS)" -o $(DIST_DIR)/$(BINARY)-linux-amd64 .

linux-arm64:
	@mkdir -p $(DIST_DIR)
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 $(GO) build $(GOFLAGS) $(HARDENING_FLAGS) -ldflags "$(LINUX_LDFLAGS)" -o $(DIST_DIR)/$(BINARY)-linux-arm64 .

darwin: darwin-amd64 darwin-arm64

darwin-amd64:
	@mkdir -p $(DIST_DIR)
	GOOS=darwin GOARCH=amd64 CGO_ENABLED=0 $(GO) build $(GOFLAGS) $(HARDENING_FLAGS) -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY)-darwin-amd64 .

darwin-arm64:
	@mkdir -p $(DIST_DIR)
	GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 $(GO) build $(GOFLAGS) $(HARDENING_FLAGS) -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY)-darwin-arm64 .

windows: windows-amd64

windows-amd64:
	@mkdir -p $(DIST_DIR)
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 $(GO) build $(GOFLAGS) $(HARDENING_FLAGS) -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY)-windows-amd64.exe .

clean:
	rm -rf $(DIST_DIR)
