// Package address checks address syntax. It accepts the dot-atom form of RFC 5321/5322,
// which is what real mail systems hand out: local@domain, where domain is a DNS host name
// with at least two labels. Quoted local parts, IP-literal domains and internationalized
// (non-ASCII) addresses are refused with their own reason, because v1 can't probe them
// reliably.
package address

import "strings"

// RFC 5321 limits a path to 256 octets including the angle brackets, so 254 for the address.
const (
	MaxAddress = 254
	MaxLocal   = 64
	MaxDomain  = 253
	MaxLabel   = 63
)

// Parsed is an address split at its last @. Domain is lowercased. Local keeps its case,
// because only the receiving server decides whether its local parts are case-sensitive.
type Parsed struct {
	Local  string
	Domain string
}

// Problem says why an address isn't valid syntax. Its Error text is a short sentence for people.
type Problem int

const (
	Empty Problem = iota + 1
	TooLong
	MissingAt
	EmptyLocal
	LocalTooLong
	QuotedLocal
	BadLocalChar
	BadLocalDots
	EmptyDomain
	DomainTooLong
	IPLiteral
	NonASCII
	EmptyLabel
	LabelTooLong
	BadDomainChar
	BadHyphen
	SingleLabel
	NumericTLD
)

var descriptions = map[Problem]string{
	Empty:         "the address is empty",
	TooLong:       "the address is longer than 254 characters",
	MissingAt:     "the address has no @",
	EmptyLocal:    "nothing comes before the @",
	LocalTooLong:  "the part before the @ is longer than 64 characters",
	QuotedLocal:   "quoted local parts are not supported in v1",
	BadLocalChar:  "the part before the @ has a character that isn't allowed",
	BadLocalDots:  "the part before the @ starts or ends with a dot, or has two dots in a row",
	EmptyDomain:   "nothing comes after the @",
	DomainTooLong: "the domain is longer than 253 characters",
	IPLiteral:     "IP-address domains like [192.0.2.1] are not supported in v1",
	NonASCII:      "internationalized (non-ASCII) addresses are not supported in v1",
	EmptyLabel:    "the domain has an empty label (two dots in a row, or a leading or trailing dot)",
	LabelTooLong:  "a domain label is longer than 63 characters",
	BadDomainChar: "the domain has a character other than letters, digits, hyphens and dots",
	BadHyphen:     "a domain label starts or ends with a hyphen",
	SingleLabel:   "the domain needs at least two labels, like example.com",
	NumericTLD:    "the top-level domain is all digits",
}

func (p Problem) Error() string { return descriptions[p] }

// Parse splits and checks input after trimming surrounding whitespace. Its error is a Problem.
func Parse(input string) (Parsed, error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return Parsed{}, Empty
	}
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return Parsed{}, NonASCII
		}
	}
	if len(s) > MaxAddress {
		return Parsed{}, TooLong
	}
	at := strings.LastIndexByte(s, '@')
	if at < 0 {
		return Parsed{}, MissingAt
	}
	local, domain := s[:at], strings.ToLower(s[at+1:])
	if err := checkLocal(local); err != nil {
		return Parsed{}, err
	}
	if err := CheckDomain(domain); err != nil {
		return Parsed{}, err
	}
	return Parsed{Local: local, Domain: domain}, nil
}

// CheckDomain checks a host name the way Parse checks the part after the @. name must be
// lowercase. Its error is a Problem.
func CheckDomain(name string) error {
	if name == "" {
		return EmptyDomain
	}
	if name[0] == '[' {
		return IPLiteral
	}
	if len(name) > MaxDomain {
		return DomainTooLong
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		if err := checkLabel(labels[0]); err != nil {
			return err
		}
		return SingleLabel
	}
	for _, label := range labels {
		if err := checkLabel(label); err != nil {
			return err
		}
	}
	if allDigits(labels[len(labels)-1]) {
		return NumericTLD
	}
	return nil
}

func checkLocal(local string) error {
	if local == "" {
		return EmptyLocal
	}
	if len(local) > MaxLocal {
		return LocalTooLong
	}
	if local[0] == '"' {
		return QuotedLocal
	}
	last := len(local) - 1
	for i := 0; i < len(local); i++ {
		c := local[i]
		if c == '.' {
			if i == 0 || i == last || local[i-1] == '.' {
				return BadLocalDots
			}
		} else if !isAtext(c) {
			return BadLocalChar
		}
	}
	return nil
}

func checkLabel(label string) error {
	if label == "" {
		return EmptyLabel
	}
	if len(label) > MaxLabel {
		return LabelTooLong
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		if !isAlpha(c) && !isDigit(c) && c != '-' {
			return BadDomainChar
		}
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return BadHyphen
	}
	return nil
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			return false
		}
	}
	return true
}

func isAlpha(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// isAtext reports RFC 5322 atext: letters, digits and !#$%&'*+-/=?^_`{|}~.
func isAtext(c byte) bool {
	return isAlpha(c) || isDigit(c) || strings.IndexByte("!#$%&'*+-/=?^_`{|}~", c) >= 0
}
