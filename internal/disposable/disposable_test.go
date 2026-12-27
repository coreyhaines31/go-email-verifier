package disposable

import (
	"strings"
	"testing"
)

func TestMatchesAnExactEntry(t *testing.T) {
	if got, ok := Match("mailinator.com"); !ok || got != "mailinator.com" {
		t.Fatalf("Match = %q, %v", got, ok)
	}
}

func TestMatchesASubdomainNamingTheEntry(t *testing.T) {
	if got, ok := Match("inbox.mailinator.com"); !ok || got != "mailinator.com" {
		t.Fatalf("Match = %q, %v", got, ok)
	}
}

func TestADomainThatOnlyEndsWithAnEntrysTextDoesNotMatch(t *testing.T) {
	// "mymailinator.com" ends with "mailinator.com" but is a different domain.
	if got, ok := Match("mymailinator.com"); ok {
		t.Fatalf("matched %q", got)
	}
}

func TestOrdinaryDomainsAndBareTLDsDoNotMatch(t *testing.T) {
	for _, d := range []string{"gmail.com", "example.org", "com", ""} {
		if got, ok := Match(d); ok {
			t.Errorf("Match(%q) = %q", d, got)
		}
	}
}

func TestFirstAndLastEntriesMatchAndCountIsTheWholeList(t *testing.T) {
	lines := strings.Fields(raw)
	for _, d := range []string{lines[0], lines[len(lines)-1]} {
		if got, ok := Match(d); !ok || got != d {
			t.Errorf("Match(%q) = %q, %v", d, got, ok)
		}
	}
	if Count() != len(lines) {
		t.Fatalf("Count() = %d, list has %d lines", Count(), len(lines))
	}
	if Count() <= 10000 {
		t.Fatalf("Count() = %d", Count())
	}
}
