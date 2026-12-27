package address

import (
	"strings"
	"testing"
)

func problemOf(s string) error {
	_, err := Parse(s)
	return err
}

func mustParse(t *testing.T, s string) Parsed {
	t.Helper()
	p, err := Parse(s)
	if err != nil {
		t.Fatalf("Parse(%q): %v", s, err)
	}
	return p
}

func expectProblems(t *testing.T, cases map[string]Problem) {
	t.Helper()
	for in, want := range cases {
		if got := problemOf(in); got != want {
			t.Errorf("Parse(%q) = %v, want %v (%q)", in, got, int(want), want)
		}
	}
}

func TestSplitsAtLastAtLowercasesOnlyDomain(t *testing.T) {
	p := mustParse(t, "  First.Last+Tag@Mail.Example.CO.uk ")
	if p.Local != "First.Last+Tag" || p.Domain != "mail.example.co.uk" {
		t.Fatalf("got %+v", p)
	}
}

func TestSecondAtBelongsToLocalPart(t *testing.T) {
	// Splitting at the first @ instead would blame the domain.
	expectProblems(t, map[string]Problem{"a@b@example.com": BadLocalChar})
}

func TestAcceptsAtextSpecials(t *testing.T) {
	p := mustParse(t, "o'brien!#$%&*/=?^_`{|}~-x@example.com")
	if p.Local != "o'brien!#$%&*/=?^_`{|}~-x" {
		t.Fatalf("local = %q", p.Local)
	}
}

func TestLocalPartLimitIs64(t *testing.T) {
	if p := mustParse(t, strings.Repeat("a", 64)+"@example.com"); len(p.Local) != 64 {
		t.Fatalf("local length %d", len(p.Local))
	}
	expectProblems(t, map[string]Problem{strings.Repeat("a", 65) + "@example.com": LocalTooLong})
}

func TestLabelLimitIs63(t *testing.T) {
	if p := mustParse(t, "x@"+strings.Repeat("b", 63)+".com"); len(p.Domain) != 67 {
		t.Fatalf("domain length %d", len(p.Domain))
	}
	expectProblems(t, map[string]Problem{"x@" + strings.Repeat("b", 64) + ".com": LabelTooLong})
}

func TestWholeAddressLimitIs254(t *testing.T) {
	// 64 + 1 + 189 = 254 characters, with labels under 63.
	domain := strings.Repeat("c", 60) + "." + strings.Repeat("d", 60) + "." + strings.Repeat("e", 63) + ".com"
	if len(domain) != 189 {
		t.Fatalf("fixture domain is %d long", len(domain))
	}
	local := strings.Repeat("a", 64)
	if p := mustParse(t, local+"@"+domain); p.Domain != domain {
		t.Fatalf("domain = %q", p.Domain)
	}
	expectProblems(t, map[string]Problem{local + "@x" + domain: TooLong})
}

func TestLocalDotRules(t *testing.T) {
	expectProblems(t, map[string]Problem{
		"a..b@example.com": BadLocalDots,
		".a@example.com":   BadLocalDots,
		"a.@example.com":   BadLocalDots,
	})
	if p := mustParse(t, "a.b.c@example.com"); p.Local != "a.b.c" {
		t.Fatalf("local = %q", p.Local)
	}
}

func TestDomainLabelRules(t *testing.T) {
	expectProblems(t, map[string]Problem{
		"a@-example.com":    BadHyphen,
		"a@example-.com":    BadHyphen,
		"a@exa_mple.com":    BadDomainChar,
		"a@example..com":    EmptyLabel,
		"a@example.com.":    EmptyLabel,
		"a@localhost":       SingleLabel,
		"a@192.168.0.1":     NumericTLD,
		"a@.":               EmptyLabel,
		"a@exa mple.com":    BadDomainChar,
		"a@[192.0.2.1]":     IPLiteral,
		"a@example.com\x00": BadDomainChar,
	})
	for _, ok := range []string{"a@xn--bcher-kva.example", "a@1password.com"} {
		if p := mustParse(t, ok); p.Domain != ok[2:] {
			t.Errorf("Parse(%q).Domain = %q", ok, p.Domain)
		}
	}
}

func TestEachMissingPieceHasItsOwnReason(t *testing.T) {
	expectProblems(t, map[string]Problem{
		"":             Empty,
		"   ":          Empty,
		"example.com":  MissingAt,
		"@example.com": EmptyLocal,
		"a@":           EmptyDomain,
	})
}

func TestUnsupportedFormsSaySo(t *testing.T) {
	expectProblems(t, map[string]Problem{
		`"john doe"@example.com`: QuotedLocal,
		"a@[192.0.2.1]":          IPLiteral,
		"josé@example.com":       NonASCII,
	})
}

func TestWhitespaceAndControlCharactersInsideAreRefused(t *testing.T) {
	expectProblems(t, map[string]Problem{
		"a b@example.com":       BadLocalChar,
		"a\r\nRCPT@example.com": BadLocalChar,
		"a@exa mple.com":        BadDomainChar,
		"a\tb@example.com":      BadLocalChar,
	})
}

func TestEveryProblemHasADescription(t *testing.T) {
	for p := Empty; p <= NumericTLD; p++ {
		if p.Error() == "" {
			t.Errorf("problem %d has no description", int(p))
		}
	}
	if MissingAt.Error() != "the address has no @" {
		t.Fatalf("MissingAt = %q", MissingAt.Error())
	}
}
