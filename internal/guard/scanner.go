package guard

import (
	"regexp"
	"regexp/syntax"
)

// Finding is one deterministic high-risk content match.
type Finding struct {
	Code     string
	Decision string
}

var deterministicRules = []struct {
	code     string
	decision string
	pattern  *regexp.Regexp
}{
	{"private_key", DecisionDeny, regexp.MustCompile(`-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----`)},
	{"bearer_token", DecisionDeny, regexp.MustCompile(`(?i)\bbearer\s+[a-z0-9._~+/=-]{12,}`)},
	{"known_token", DecisionDeny, regexp.MustCompile(`\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{12,}|AKIA[A-Z0-9]{16})\b`)},
	{"jwt", DecisionDeny, regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)},
	{"credential_assignment", DecisionDeny, regexp.MustCompile(`(?i)\b(?:api[_ -]?key|secret|password|passwd|access[_ -]?token|client[_ -]?secret)\s*[:=]\s*[^\s,;]{8,}`)},
	{"credential_url", DecisionDeny, regexp.MustCompile(`\b[a-z][a-z0-9+.-]*://[^\s/:]+:[^\s/@]+@`)},
	{"social_security_number", DecisionReview, regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)},
}

// Scan blocks obvious secrets before any model call. It returns codes only,
// never matched content.
func Scan(text string) []Finding {
	findings := make([]Finding, 0, 2)
	for _, rule := range deterministicRules {
		if !rule.pattern.MatchString(text) {
			continue
		}
		findings = append(findings, Finding{Code: rule.code, Decision: rule.decision})
	}
	if containsLuhnCandidate(text) {
		findings = append(findings, Finding{Code: "payment_card", Decision: DecisionReview})
	}
	return findings
}

func containsLuhnCandidate(text string) bool {
	// Spaces and hyphens can group one number. Check word boundaries and
	// the checksum on the same maximal run, including its first/last digit.
	var digits [19]byte
	count, first, end := 0, 0, 0
	for i := 0; i <= len(text); i++ {
		if i < len(text) {
			c := text[i]
			if c >= '0' && c <= '9' {
				if count == 0 {
					first = i
				}
				if count < len(digits) {
					digits[count] = c
				}
				count++
				end = i + 1
				continue
			}
			if c == ' ' || c == '-' {
				continue
			}
		}
		if count >= 13 && count <= len(digits) &&
			(first == 0 || !syntax.IsWordChar(rune(text[first-1]))) &&
			(end == len(text) || !syntax.IsWordChar(rune(text[end]))) &&
			luhn(string(digits[:count])) {
			return true
		}
		count = 0
	}
	return false
}

func luhn(digits string) bool {
	sum := 0
	parity := len(digits) % 2
	for i, r := range digits {
		if r < '0' || r > '9' {
			return false
		}
		value := int(r - '0')
		if i%2 == parity {
			value *= 2
			if value > 9 {
				value -= 9
			}
		}
		sum += value
	}
	return sum%10 == 0
}
