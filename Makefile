VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
BUILD_TIME ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.buildTime=$(BUILD_TIME) -X main.commit=$(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)

.PHONY: build clean test install build-linux build-linux-arm64 build-all prepare integration

PYTHON ?= python3
build build-linux build-linux-arm64 test integration: prepare
prepare:
	$(PYTHON) tools/prepare.py

integration:
	go test -race -count=1 -timeout 300s -tags "integration with_quic with_utls" -run '^TestLocal(Continuity|WeakLink|Load|Reload|PanelRecovery|ReportRecovery|Churn|Accounting|Protocols|VMessWS|FinalReport|UDP|Relay|ConcurrentSync|Rate)$$' ./internal/service

# Build for current platform
build:
	go build -ldflags "$(LDFLAGS)" -tags "with_quic with_utls with_wireguard with_gvisor with_clash_api" -o micloud-node ./cmd/micloud-node
	go build -ldflags "$(LDFLAGS)" -o xbctl ./cmd/xbctl

# Build for Linux amd64
build-linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -tags "with_quic with_utls with_wireguard with_gvisor with_acme with_clash_api" -o micloud-node-linux-amd64 ./cmd/micloud-node
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o xbctl-linux-amd64 ./cmd/xbctl

# Build for Linux arm64
build-linux-arm64:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -tags "with_quic with_utls with_wireguard with_gvisor with_acme with_clash_api" -o micloud-node-linux-arm64 ./cmd/micloud-node
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o xbctl-linux-arm64 ./cmd/xbctl

# Build all platforms
build-all: build-linux build-linux-arm64

# Run tests
test:
	go test -v -race -count=1 ./internal/...

# Clean build artifacts
clean:
	rm -f xboard-node-linux-* micloud-node xbctl micloud-node-linux-* xbctl-linux-*

# Keep existing single-node installation paths on upgrades.
INSTALL_NAME := $(shell if [ -f /etc/systemd/system/micloud-node.service ]; then echo micloud-node; elif [ -f /etc/systemd/system/xboard-node.service ] || { [ ! -f /etc/micloud-node/config.yml ] && [ -f /etc/xboard-node/config.yml ]; }; then echo xboard-node; else echo micloud-node; fi)
install: build
	sudo cp micloud-node /usr/local/bin/$(INSTALL_NAME)
	sudo cp xbctl /usr/local/bin/
	sudo mkdir -p /etc/$(INSTALL_NAME)
	@if [ ! -f /etc/$(INSTALL_NAME)/config.yml ]; then \
		sudo cp config.yml.example /etc/$(INSTALL_NAME)/config.yml; \
		echo "Config copied to /etc/$(INSTALL_NAME)/config.yml - please edit it"; \
	fi
