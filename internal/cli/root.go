package cli

import (
	"fmt"
	"io"

	"github.com/batoisystems/mcp-audit/internal/app"
)

func Execute(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stdout)
		return 0
	}
	switch args[0] {
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "%s %s\n", app.Name, app.Version)
		return 0
	case "scan":
		return runScan(args[1:], stdout, stderr)
	case "probe":
		return runProbe(args[1:], stdout, stderr)
	case "policy":
		return runPolicy(args[1:], stdout, stderr)
	case "sbom":
		return runSBOM(args[1:], stdout, stderr)
	case "help", "--help", "-h":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n", args[0])
		usage(stderr)
		return 2
	}
}

func usage(out io.Writer) {
	fmt.Fprintln(out, `mcp-audit audits Model Context Protocol servers and agent toolchains.

Usage:
  mcp-audit version
  mcp-audit scan --path .
  mcp-audit scan --config ./mcp.json --format markdown --out report.md
  mcp-audit scan --path . --format sarif --out results.sarif --fail-on high
  mcp-audit policy check --config ./mcp.json --policy ./policy.yaml
  mcp-audit probe --url http://localhost:3000/mcp
  mcp-audit probe --stdio "node server.js" --allow-command-execution
  mcp-audit sbom --path . --out sbom.cdx.json

Global scan flags:
  --format markdown|json|sarif|guard
  --out <file>
  --fail-on critical|high|medium|low|none
  --policy <policy.yaml>
  --rules <ruleset.yaml>
  --baseline <baseline.json>
  --quiet`)
}
