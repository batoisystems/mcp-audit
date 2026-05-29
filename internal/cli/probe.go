package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/batoisystems/mcp-audit/internal/probe"
)

func runProbe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	url := fs.String("url", "", "HTTP MCP endpoint to probe")
	stdio := fs.String("stdio", "", "stdio command to probe; requires future explicit execution support")
	allowCommandExecution := fs.Bool("allow-command-execution", false, "allow stdio probing to execute a local command")
	timeout := fs.Duration("timeout", 10*time.Second, "probe timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *stdio != "" {
		if !*allowCommandExecution {
			fmt.Fprintln(stderr, "stdio probing requires --allow-command-execution because it executes a local command")
			return 2
		}
		result := probe.DiscoverStdio(context.Background(), *stdio, *timeout)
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
