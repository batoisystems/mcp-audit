package util

import (
	"regexp"
	"strings"
)

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(api[_-]?key|token|secret|password|passwd|pwd|client[_-]?secret|private[_-]?key)`),
	regexp.MustCompile(`(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----`),
	regexp.MustCompile(`(?i)^[a-z0-9_]*://[^:\s]+:[^@\s]+@`),
	regexp.MustCompile(`(?i)^(sk|pk|ghp|github_pat|xox[baprs])-`),
}

func LooksSensitiveName(name string) bool {
	for _, pattern := range secretPatterns[:1] {
		if pattern.MatchString(name) {
			return true
		}
	}
	return false
}

func LooksSensitiveValue(value string) bool {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return false
	}
	if strings.HasPrefix(trimmed, "${") || strings.HasPrefix(trimmed, "$") {
		return false
	}
	for _, pattern := range secretPatterns {
		if pattern.MatchString(trimmed) {
			return true
		}
	}
	if len(trimmed) >= 24 && regexp.MustCompile(`^[A-Za-z0-9_\-+/=.]+$`).MatchString(trimmed) {
		return true
	}
	return false
}

func Redact(value string) string {
	if value == "" {
		return ""
	}
	if len(value) <= 8 {
		return "[REDACTED]"
	}
	return value[:4] + "...[REDACTED]"
}
