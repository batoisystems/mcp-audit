package policy

import (
	"encoding/json"
	"os"
	"time"

	"github.com/batoisystems/mcp-audit/internal/rules"
)

type Baseline struct {
	Suppressions []Suppression `json:"suppressions"`
	Findings     []Suppression `json:"findings"`
}

func LoadBaseline(path string) (Baseline, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Baseline{}, err
	}
	var baseline Baseline
	if err := json.Unmarshal(data, &baseline); err != nil {
		return Baseline{}, err
	}
	if err := validateSuppressions(append(append([]Suppression{}, baseline.Suppressions...), baseline.Findings...)); err != nil {
		return Baseline{}, err
	}
	return baseline, nil
}

func ApplyBaseline(findings []rules.Finding, baseline Baseline, now time.Time) []rules.Finding {
	suppressions := append([]Suppression{}, baseline.Suppressions...)
	suppressions = append(suppressions, baseline.Findings...)
	if len(suppressions) == 0 {
		return findings
	}
	return applySuppressions(findings, suppressions, now)
}
