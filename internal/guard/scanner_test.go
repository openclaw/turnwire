package guard

import (
	"strings"
	"testing"
)

func TestScanBlocksSecretsBeforeModel(t *testing.T) {
	tests := []string{
		strings.Join([]string{"Authorization: Bearer", "abcdefghijklmnopqrstuvwxyz"}, " "),
		strings.Join([]string{"api", "key=abcdefghijklmnop"}, "_"),
		strings.Join([]string{"-----BEGIN", "PRIVATE KEY-----"}, " "),
		strings.Join([]string{"eyJabcdefghij", "abcdefghijkl", "abcdefghijkl"}, "."),
	}
	for _, text := range tests {
		findings := Scan(text)
		if len(findings) == 0 || findings[0].Decision != DecisionDeny {
			t.Fatalf("Scan(%q) = %#v", text, findings)
		}
	}
}

func TestScanReviewsLuhnPaymentCard(t *testing.T) {
	findings := Scan("card 4111 1111 1111 1111")
	if len(findings) == 0 || findings[0].Code != "payment_card" || findings[0].Decision != DecisionReview {
		t.Fatalf("findings = %#v", findings)
	}
}

func TestCardChecksumAndBoundariesApplyToSameCandidate(t *testing.T) {
	for _, tc := range []struct {
		text string
		want bool
	}{
		{"x4111111111111111y / 4111111111111112", false},
		{"4111111111111112 / x4111111111111111y", false},
		{"4111111111111112 / 4111-1111-1111-1111", true},
		{"_4111111111111111 / 4111111111111112", false},
		{"4111111111111111_ / 4111111111111112", false},
		{"(4111 1111 1111 1111)", true},
	} {
		var found bool
		for _, finding := range Scan(tc.text) {
			if finding.Code == "payment_card" {
				found = true
			}
		}
		if found != tc.want {
			t.Errorf("Scan(%q) payment-card match = %v, want %v", tc.text, found, tc.want)
		}
	}
}
