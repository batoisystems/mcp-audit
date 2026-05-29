package policy

import (
	"os"
	"strings"
	"time"

	"github.com/batoi/mcp-audit/internal/rules"
	"gopkg.in/yaml.v3"
)

type Policy struct {
	Version      string         `yaml:"version"`
	FailOn       rules.Severity `yaml:"fail_on"`
	Suppressions []Suppression  `yaml:"suppressions"`
}

type Suppression struct {
	ID      string `yaml:"id" json:"id"`
	Target  string `yaml:"target" json:"target"`
	Reason  string `yaml:"reason" json:"reason"`
	Expires string `yaml:"expires" json:"expires"`
}

func Load(path string) (Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, err
	}
	var policy Policy
	if err := yaml.Unmarshal(data, &policy); err != nil {
		return Policy{}, err
	}
	return policy, nil
}

func Apply(findings []rules.Finding, policy Policy, now time.Time) []rules.Finding {
	if len(policy.Suppressions) == 0 {
		return findings
	}
	out := make([]rules.Finding, 0, len(findings))
	for _, finding := range findings {
		if isSuppressed(finding, policy.Suppressions, now) {
			continue
		}
		out = append(out, finding)
	}
	return out
}

func isSuppressed(finding rules.Finding, suppressions []Suppression, now time.Time) bool {
	for _, suppression := range suppressions {
		if suppression.ID != "" && suppression.ID != finding.ID {
			continue
		}
		if suppression.Target != "" && suppression.Target != finding.Target && !strings.Contains(finding.Target, suppression.Target) {
			continue
		}
		if suppression.Expires != "" {
			expires, err := time.Parse("2006-01-02", suppression.Expires)
			if err != nil || now.After(expires.Add(24*time.Hour-time.Nanosecond)) {
				continue
			}
		}
		return true
	}
	return false
}
