package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"

	"github.com/batoi/mcp-audit/internal/probe"
)

func runProbe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	url := fs.String("url", "", "HTTP MCP endpoint to probe")
	stdio := fs.String("stdio", "", "stdio command to probe; requires future explicit execution support")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *stdio != "" {
		fmt.Fprintln(stderr, "stdio probing is not implemented because it would execute a local command; use scan for static review")
		return 2
	}
	if *url == "" {
		fmt.Fprintln(stderr, "probe requires --url")
		return 2
	}
	result := probe.DiscoverHTTP(context.Background(), *url)
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(result); err != nil {
		fmt.Fprintf(stderr, "failed to write probe result: %v\n", err)
		return 2
	}
	if result.Error != "" {
		return 1
	}
	return 0
}
