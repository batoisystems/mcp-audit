BINARY := mcp-audit
VERSION ?= dev
DIST := dist
LDFLAGS := -s -w -X github.com/batoi/mcp-audit/internal/app.Version=$(VERSION)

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

clean:
	rm -rf $(DIST)
