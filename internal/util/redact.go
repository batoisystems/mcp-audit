package util

import (
	"regexp"
	"strings"
)

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(api[_-]?key|token|secret|password|passwd|pwd|client[_-]?secret|private[_-]?key)`),
	regexp.MustCompile(`(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----`),
	regexp.MustCompile(`(?i)^[a-z0-9_]*://[^:\s]+:[^@\s]+@`),
	regexp.MustCompile(`(?i)^(sk|pk|ghp|github_pat|xox[baprs])-[A-Za-z0-9_\-]{8,}`),
}

var secretValuePatterns = []*regexp.Regexp{
	secretPatterns[1],
	secretPatterns[2],
	secretPatterns[3],
}

type sensitiveStringPattern struct {
	pattern     *regexp.Regexp
	prefixGroup int
	secretGroup int
	suffixGroup int
}

var sensitiveStringPatterns = []sensitiveStringPattern{
	{pattern: regexp.MustCompile(`(?i)(\b[A-Za-z0-9_.-]*(api[_-]?key|token|secret|password|passwd|pwd|client[_-]?secret|private[_-]?key)[A-Za-z0-9_.-]*\s*[:=]\s*)([^\s,"'&]+)`), prefixGroup: 1, secretGroup: 3},
	{pattern: regexp.MustCompile("(?i)([?&][^=\\s&]*(api[_-]?key|token|secret|password|passwd|pwd|client[_-]?secret|private[_-]?key)[^=\\s&]*=)([^&\\s\"'`]+)"), prefixGroup: 1, secretGroup: 3},
	{pattern: regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://[^:\s/@]+:)([^@\s]+)(@)`), prefixGroup: 1, secretGroup: 2, suffixGroup: 3},
	{pattern: regexp.MustCompile(`\b((sk|pk|ghp|github_pat|xox[baprs])-[A-Za-z0-9_\-]{8,})`), secretGroup: 1},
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
	for _, pattern := range secretValuePatterns {
		if pattern.MatchString(trimmed) {
			return true
		}
	}
	if len(trimmed) >= 32 && !strings.ContainsAny(trimmed, "/.") && regexp.MustCompile(`^[A-Za-z0-9_\-+=]+$`).MatchString(trimmed) {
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

func RedactSensitiveString(value string) (string, bool) {
	if value == "" {
		return value, false
	}
	if LooksSensitiveValue(value) {
		return Redact(value), true
	}
	redacted := value
	for _, item := range sensitiveStringPatterns {
		redacted = item.pattern.ReplaceAllStringFunc(redacted, func(match string) string {
			groups := item.pattern.FindStringSubmatch(match)
			if item.secretGroup >= len(groups) {
				return Redact(match)
			}
			out := ""
			if item.prefixGroup > 0 && item.prefixGroup < len(groups) {
				out += groups[item.prefixGroup]
			}
			out += Redact(groups[item.secretGroup])
			if item.suffixGroup > 0 && item.suffixGroup < len(groups) {
				out += groups[item.suffixGroup]
			}
			return out
		})
	}
	return redacted, redacted != value
}
