BINARY := mcp-audit
VERSION ?= dev
DIST := dist
LDFLAGS := -s -w -X github.com/batoisystems/mcp-audit/internal/app.Version=$(VERSION)

.PHONY: test fmt build clean release-snapshot

fmt:
	gofmt -w cmd internal

test:
	go test ./...

build:
	mkdir -p $(DIST)
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST)/$(BINARY) ./cmd/mcp-audit

release-snapshot: clean test
	mkdir -p $(DIST)
	GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST)/$(BINARY) ./cmd/mcp-audit
	tar -C $(DIST) -czf $(DIST)/$(BINARY)_$(VERSION)_darwin_arm64.tar.gz $(BINARY)
	GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST)/$(BINARY) ./cmd/mcp-audit
	tar -C $(DIST) -czf $(DIST)/$(BINARY)_$(VERSION)_darwin_amd64.tar.gz $(BINARY)
	GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST)/$(BINARY) ./cmd/mcp-audit
	tar -C $(DIST) -czf $(DIST)/$(BINARY)_$(VERSION)_linux_amd64.tar.gz $(BINARY)
	GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST)/$(BINARY) ./cmd/mcp-audit
	tar -C $(DIST) -czf $(DIST)/$(BINARY)_$(VERSION)_linux_arm64.tar.gz $(BINARY)
	rm -f $(DIST)/$(BINARY)
	shasum -a 256 $(DIST)/*.tar.gz > $(DIST)/checksums.txt
	@if [ -n "$$MCP_AUDIT_SIGNING_KEY" ]; then \
		echo "Signing checksums with openssl"; \
		openssl dgst -sha256 -sign "$$MCP_AUDIT_SIGNING_KEY" -out $(DIST)/checksums.txt.sig $(DIST)/checksums.txt; \
	else \
		echo "MCP_AUDIT_SIGNING_KEY not set; skipping signature"; \
	fi

clean:
	rm -rf $(DIST)
