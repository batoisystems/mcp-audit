package rules

import (
	"fmt"

	"github.com/batoisystems/mcp-audit/internal/mcp"
)

type Engine struct {
	rules []Rule
}

type Rule interface {
	Check(server mcp.Server) []Finding
}

func NewEngine() Engine {
	return Engine{rules: Builtin()}
}

func NewEngineWithRuleFiles(paths []string) (Engine, error) {
	engine := NewEngine()
	for _, path := range paths {
		loaded, err := LoadYAMLRules(path)
		if err != nil {
			return Engine{}, fmt.Errorf("load rules %s: %w", path, err)
		}
		engine.rules = append(engine.rules, loaded...)
	}
	return engine, nil
}

func (e Engine) Scan(target mcp.ScanTarget) []Finding {
	var findings []Finding
	for _, server := range target.Servers {
		for _, rule := range e.rules {
			findings = append(findings, rule.Check(server)...)
		}
	}
	return findings
}
