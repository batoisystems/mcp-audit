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

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("path", "", "path to scan")
	configPath := fs.String("config", "", "MCP config file to scan")
	format := fs.String("format", "markdown", "report format: markdown, json, sarif, guard")
	outPath := fs.String("out", "", "output file")
	failOn := fs.String("fail-on", "none", "severity threshold: critical, high, medium, low, none")
	policyPath := fs.String("policy", "", "policy YAML file")
	rulesPath := fs.String("rules", "", "comma-separated YAML rule file paths")
	baselinePath := fs.String("baseline", "", "baseline JSON suppression file")
	quiet := fs.Bool("quiet", false, "suppress informational stderr output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	failOnSet := false
	fs.Visit(func(flag *flag.Flag) {
		if flag.Name == "fail-on" {
			failOnSet = true
		}
	})
	targetPath := *path
	if *configPath != "" {
		targetPath = *configPath
	}
	if targetPath == "" {
		targetPath = "."
	}
	target, err := config.LoadConfig(targetPath)
	if err != nil {
		fmt.Fprintf(stderr, "scan failed: %v\n", err)
		return 2
	}
	var loadedPolicy policy.Policy
	if *policyPath != "" {
		loadedPolicy, err = policy.Load(*policyPath)
		if err != nil {
			fmt.Fprintf(stderr, "failed to load policy: %v\n", err)
			return 2
		}
		if !failOnSet && loadedPolicy.FailOn != "" {
			*failOn = string(loadedPolicy.FailOn)
		}
	}
	ruleFiles := splitCSV(*rulesPath)
	engine, err := rules.NewEngineWithRuleFiles(ruleFiles)
	if err != nil {
		fmt.Fprintf(stderr, "failed to load rules: %v\n", err)
		return 2
	}
	findings := engine.Scan(target)
	if *policyPath != "" {
		findings = append(findings, policy.Evaluate(target, loadedPolicy)...)
		findings = policy.Apply(findings, loadedPolicy, time.Now())
	}
	if *baselinePath != "" {
		baseline, err := policy.LoadBaseline(*baselinePath)
		if err != nil {
			fmt.Fprintf(stderr, "failed to load baseline: %v\n", err)
			return 2
		}
		findings = policy.ApplyBaseline(findings, baseline, time.Now())
	}
	result := report.NewResult(target, findings)
	var output io.Writer = stdout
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
	if *outPath != "" && !*quiet {
		fmt.Fprintf(stderr, "wrote %s report to %s\n", *format, *outPath)
	}
	if exceedsThreshold(findings, rules.Severity(strings.ToLower(*failOn))) {
		if !*quiet {
			fmt.Fprintf(stderr, "mcp-audit found findings at or above %s\n", *failOn)
		}
		return 1
	}
	return 0
}

func splitCSV(value string) []string {
	var out []string
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func exceedsThreshold(findings []rules.Finding, threshold rules.Severity) bool {
	if threshold == "" || threshold == "none" {
		return false
	}
	rank := rules.SeverityRank(threshold)
	if rank == 0 {
		return false
	}
	for _, finding := range findings {
		if rules.SeverityRank(finding.Severity) >= rank {
			return true
		}
	}
	return false
}
