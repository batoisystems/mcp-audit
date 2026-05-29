package cli

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/batoisystems/mcp-audit/internal/config"
	"github.com/batoisystems/mcp-audit/internal/policy"
	"github.com/batoisystems/mcp-audit/internal/report"
	"github.com/batoisystems/mcp-audit/internal/rules"
)

func runPolicy(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "check" {
		fmt.Fprintln(stderr, "usage: mcp-audit policy check --config ./mcp.json --policy ./policy.yaml")
		return 2
	}
	fs := flag.NewFlagSet("policy check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "MCP config file to check")
	path := fs.String("path", "", "path to scan")
	policyPath := fs.String("policy", "", "policy YAML file")
	format := fs.String("format", "markdown", "report format: markdown, json, sarif")
	outPath := fs.String("out", "", "output file")
	failOn := fs.String("fail-on", "", "severity threshold override")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *policyPath == "" {
		fmt.Fprintln(stderr, "policy check requires --policy")
		return 2
	}
	targetPath := *path
	if *configPath != "" {
		targetPath = *configPath
	}
	if targetPath == "" {
		targetPath = "."
	}
	target, err := config.LoadConfig(targetPath)
	if err != nil {
		fmt.Fprintf(stderr, "policy check failed: %v\n", err)
		return 2
	}
	loadedPolicy, err := policy.Load(*policyPath)
	if err != nil {
		fmt.Fprintf(stderr, "failed to load policy: %v\n", err)
		return 2
	}
	findings := policy.Apply(policy.Evaluate(target, loadedPolicy), loadedPolicy, time.Now())
	result := report.NewResult(target, findings)
	output := stdout
	var file *os.File
	if *outPath != "" {
		file, err = createOutputFile(*outPath)
		if err != nil {
			fmt.Fprintf(stderr, "failed to create report: %v\n", err)
			return 2
		}
		defer file.Close()
		output = file
	}
	if err := report.Write(*format, result, output); err != nil {
		fmt.Fprintf(stderr, "failed to write report: %v\n", err)
		return 2
	}
	threshold := loadedPolicy.FailOn
	if *failOn != "" {
		threshold = rules.Severity(strings.ToLower(*failOn))
	}
	if exceedsThreshold(findings, threshold) {
		return 1
	}
	return 0
}
