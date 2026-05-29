package rules

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/batoisystems/mcp-audit/internal/mcp"
	"gopkg.in/yaml.v3"
)

type YAMLRuleFile struct {
	Rules []YAMLRule `yaml:"rules"`
}

type YAMLRule struct {
	ID          string        `yaml:"id"`
	Title       string        `yaml:"title"`
	Severity    Severity      `yaml:"severity"`
	Category    string        `yaml:"category"`
	Target      string        `yaml:"target"`
	Match       YAMLCondition `yaml:"match"`
	Message     string        `yaml:"message"`
	Remediation string        `yaml:"remediation"`
	References  []string      `yaml:"references"`
	Tags        []string      `yaml:"tags"`
}

type YAMLCondition struct {
	Any      []YAMLCondition `yaml:"any"`
	All      []YAMLCondition `yaml:"all"`
	Field    string          `yaml:"field"`
	Regex    string          `yaml:"regex"`
	Contains string          `yaml:"contains"`
	Equals   string          `yaml:"equals"`
	Exists   *bool           `yaml:"exists"`
}

func LoadYAMLRules(path string) ([]Rule, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var file YAMLRuleFile
	if err := yaml.Unmarshal(data, &file); err != nil {
		return nil, err
	}
	if len(file.Rules) == 0 {
		var single YAMLRule
		if err := yaml.Unmarshal(data, &single); err != nil {
			return nil, err
		}
		if single.ID != "" {
			file.Rules = []YAMLRule{single}
		}
	}
	rules := make([]Rule, 0, len(file.Rules))
	for _, rule := range file.Rules {
		if rule.ID == "" {
			return nil, fmt.Errorf("rule id is required")
		}
		if rule.Title == "" {
			rule.Title = rule.ID
		}
		if rule.Severity == "" {
			rule.Severity = SeverityMedium
		}
		rules = append(rules, yamlRule{rule: rule})
	}
	return rules, nil
}

type yamlRule struct {
	rule YAMLRule
}

func (r yamlRule) Check(server mcp.Server) []Finding {
	if !r.matchesServer(server) {
		return nil
	}
	description := r.rule.Message
	if description == "" {
		description = r.rule.Title
	}
	target := server.Name
	if r.rule.Target != "" {
		target = server.Name + "." + r.rule.Target
	}
	return []Finding{{
		ID:          r.rule.ID,
		Title:       r.rule.Title,
		Description: description,
		Severity:    r.rule.Severity,
		Category:    r.rule.Category,
		Target:      target,
		Evidence:    []Evidence{{Path: server.SourcePath, Snippet: fieldValues(server, r.rule.Target)}},
		Remediation: r.rule.Remediation,
		References:  r.rule.References,
		Metadata: map[string]string{
			"server":    server.Name,
			"transport": server.Transport,
		},
	}}
}

func (r yamlRule) matchesServer(server mcp.Server) bool {
	return matchCondition(r.rule.Match, server)
}

func matchCondition(condition YAMLCondition, server mcp.Server) bool {
	if len(condition.Any) > 0 {
		for _, child := range condition.Any {
			if matchCondition(child, server) {
				return true
			}
		}
		return false
	}
	if len(condition.All) > 0 {
		for _, child := range condition.All {
			if !matchCondition(child, server) {
				return false
			}
		}
		return true
	}
	values := fieldValueList(server, condition.Field)
	if condition.Exists != nil {
		return (*condition.Exists && len(values) > 0) || (!*condition.Exists && len(values) == 0)
	}
	for _, value := range values {
		lower := strings.ToLower(value)
		if condition.Equals != "" && strings.EqualFold(value, condition.Equals) {
			return true
		}
		if condition.Contains != "" && strings.Contains(lower, strings.ToLower(condition.Contains)) {
			return true
		}
		if condition.Regex != "" {
			matched, err := regexp.MatchString(condition.Regex, value)
			if err == nil && matched {
				return true
			}
		}
	}
	return false
}

func fieldValues(server mcp.Server, field string) string {
	return strings.Join(fieldValueList(server, field), " ")
}

func fieldValueList(server mcp.Server, field string) []string {
	switch strings.ToLower(field) {
	case "name", "server.name":
		return nonempty(server.Name)
	case "command", "server.command":
		return nonempty(server.Command)
	case "args", "server.args":
		return server.Args
	case "env", "server.env":
		out := make([]string, 0, len(server.Env))
		for key, value := range server.Env {
			out = append(out, key+"="+value)
		}
		return out
	case "transport", "server.transport":
		return nonempty(server.Transport)
	case "url", "server.url":
		return nonempty(server.URL)
	case "tools", "tool", "tool.name", "tools.name":
		out := make([]string, 0, len(server.Tools))
		for _, tool := range server.Tools {
			out = append(out, tool.Name)
		}
		return out
	case "tool.description", "tools.description":
		out := make([]string, 0, len(server.Tools))
		for _, tool := range server.Tools {
			out = append(out, tool.Description)
		}
		return out
	case "tool.text", "tools.text":
		out := make([]string, 0, len(server.Tools))
		for _, tool := range server.Tools {
			out = append(out, tool.Name+" "+tool.Description)
		}
		return out
	case "auth", "auth.type":
		return nonempty(server.Auth.Type)
	default:
		return nil
	}
}

func nonempty(value string) []string {
	if value == "" {
		return nil
	}
	return []string{value}
}
