.PHONY: build test package clean

BIN_DIR=bin
DIST_DIR=dist
VERSION ?= $(shell v=$$(git describe --tags --exact-match 2>/dev/null | sed 's/^v//'); echo $${v:-0.1.0})
NFPM ?= $(shell command -v nfpm 2>/dev/null || echo "go run github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.49.0")
PKG_ARCHES ?= amd64 arm64

build:
	mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 go build -ldflags="-s -w" -o $(BIN_DIR)/conntrack-probe ./cmd/conntrack-probe

test:
	go test -race -v ./...

package:
	mkdir -p $(DIST_DIR)
	chmod +x packaging/scripts/*.sh
	sed 's|/usr/local/bin/|/usr/bin/|g' deploy/conntrack-probe.service > $(DIST_DIR)/conntrack-probe.service
	@set -e; for arch in $(PKG_ARCHES); do \
		echo "==> Building binary and packages for $$arch (version $(VERSION))"; \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build -ldflags="-s -w" -o $(DIST_DIR)/conntrack-probe-$$arch ./cmd/conntrack-probe ; \
		sed -e "s|\$${ARCH}|$$arch|g" -e "s|\$${VERSION}|$(VERSION)|g" packaging/nfpm.yaml > $(DIST_DIR)/nfpm-$$arch.yaml ; \
		$(NFPM) package --config $(DIST_DIR)/nfpm-$$arch.yaml --packager deb --target $(DIST_DIR)/ ; \
		$(NFPM) package --config $(DIST_DIR)/nfpm-$$arch.yaml --packager rpm --target $(DIST_DIR)/ ; \
	done

clean:
	rm -rf $(BIN_DIR) $(DIST_DIR)
