BINARY := mcp-audit
VERSION ?= dev
DIST := dist

.PHONY: test fmt build clean release-snapshot

fmt:
	gofmt -w cmd internal

test:
	go test ./...

build:
	go build -trimpath -o $(DIST)/$(BINARY) ./cmd/mcp-audit

release-snapshot: clean test
	mkdir -p $(DIST)
	GOOS=darwin GOARCH=arm64 go build -trimpath -o $(DIST)/$(BINARY)_darwin_arm64 ./cmd/mcp-audit
	GOOS=darwin GOARCH=amd64 go build -trimpath -o $(DIST)/$(BINARY)_darwin_amd64 ./cmd/mcp-audit
	GOOS=linux GOARCH=amd64 go build -trimpath -o $(DIST)/$(BINARY)_linux_amd64 ./cmd/mcp-audit
	GOOS=linux GOARCH=arm64 go build -trimpath -o $(DIST)/$(BINARY)_linux_arm64 ./cmd/mcp-audit

clean:
	rm -rf $(DIST)
