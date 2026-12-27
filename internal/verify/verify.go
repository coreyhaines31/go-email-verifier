// Package verify runs every check for one address and turns the results into a verdict:
//
//   - deliverable: the mail server accepted the address and rejected a random one.
//   - undeliverable: bad syntax, no such domain, no mail servers, or the server rejected it.
//   - risky: the domain is on the disposable list, and nothing made it undeliverable.
//   - unknown: anything else, including catch-all domains, greylisting, timeouts and
//     unreachable servers. The verifier never guesses.
package verify

import (
	"crypto/rand"
	"encoding/hex"
	"net/netip"
	"strings"

	"github.com/coreyhaines31/go-email-verifier/internal/address"
	"github.com/coreyhaines31/go-email-verifier/internal/disposable"
	"github.com/coreyhaines31/go-email-verifier/internal/dns"
	"github.com/coreyhaines31/go-email-verifier/internal/resolver"
	"github.com/coreyhaines31/go-email-verifier/internal/smtp"
)

// Options says how to check.
type Options struct {
	DNS       resolver.Options
	SMTP      smtp.Options
	ProbeSMTP bool
}

// Verdict is the overall answer for an address.
type Verdict string

const (
	Deliverable   Verdict = "deliverable"
	Undeliverable Verdict = "undeliverable"
	Risky         Verdict = "risky"
	Unknown       Verdict = "unknown"
)

type SyntaxReport struct {
	Valid  bool   `json:"valid"`
	Local  string `json:"local"`
	Domain string `json:"domain"`
	// Reason is why it isn't valid, or "".
	Reason string `json:"reason"`
}

type MailServer struct {
	Preference uint16   `json:"preference"`
	Host       string   `json:"host"`
	Addresses  []string `json:"addresses"`
}

type DomainReport struct {
	// Status is "ok", "not_found", "null_mx", "no_mail_servers", "dns_error" or "skipped".
	Status string `json:"status"`
	// MXSource is "mx" when MX records name the servers, "implicit" when the domain's own
	// address is used because it has no MX records, else "".
	MXSource    string       `json:"mx_source"`
	MailServers []MailServer `json:"mail_servers"`
	// Error is the DNS failure, or "".
	Error string `json:"error"`
}

type DisposableReport struct {
	Disposable bool `json:"disposable"`
	// Matched is the list entry that matched, or "".
	Matched string `json:"matched"`
}

type AttemptReport struct {
	Host    string `json:"host"`
	IP      string `json:"ip"`
	Outcome string `json:"outcome"`
}

type SMTPReport struct {
	Mailbox  smtp.Mailbox  `json:"mailbox"`
	CatchAll smtp.CatchAll `json:"catch_all"`
	// TLS is anything but "encrypted" when the probe ran without encryption.
	TLS smtp.TLSState `json:"tls"`
	// Server is the MX host that gave the deciding reply, or "".
	Server       string          `json:"server"`
	Code         *int            `json:"code"`
	EnhancedCode string          `json:"enhanced_code"`
	Reply        string          `json:"reply"`
	Attempts     []AttemptReport `json:"attempts"`
}

type Report struct {
	Address    string           `json:"address"`
	Verdict    Verdict          `json:"verdict"`
	Reason     string           `json:"reason"`
	Syntax     SyntaxReport     `json:"syntax"`
	Domain     DomainReport     `json:"domain"`
	Disposable DisposableReport `json:"disposable"`
	SMTP       SMTPReport       `json:"smtp"`
}

// Check checks input. decoyLocal is the local part to use for the catch-all check.
func Check(opts Options, input, decoyLocal string) Report {
	parsed, err := address.Parse(input)
	if err != nil {
		return Report{
			Address:    strings.TrimSpace(input),
			Verdict:    Undeliverable,
			Reason:     "invalid syntax: " + err.Error(),
			Syntax:     SyntaxReport{Reason: err.Error()},
			Domain:     DomainReport{Status: "skipped", MailServers: []MailServer{}},
			Disposable: DisposableReport{},
			SMTP:       skippedSMTP(),
		}
	}
	r := Report{
		Address: parsed.Local + "@" + parsed.Domain,
		Syntax:  SyntaxReport{Valid: true, Local: parsed.Local, Domain: parsed.Domain},
		SMTP:    skippedSMTP(),
	}
	r.Disposable.Matched, r.Disposable.Disposable = disposable.Match(parsed.Domain)

	route, err := resolver.MailRoute(opts.DNS, parsed.Domain)
	if err != nil {
		r.Domain = DomainReport{Status: "dns_error", MailServers: []MailServer{}, Error: err.Error()}
		r.Verdict, r.Reason = withDisposable(Unknown, "DNS lookup failed: "+err.Error(), r.Disposable)
		return r
	}
	var hosts []dns.MX
	switch route.Kind {
	case resolver.RouteNoDomain:
		return dead(r, "not_found", "the domain doesn't exist")
	case resolver.RouteNullMX:
		return dead(r, "null_mx", "the domain says it accepts no mail (null MX)")
	case resolver.RouteNoMailHosts:
		return dead(r, "no_mail_servers", "the domain has no mail servers")
	case resolver.RouteImplicit:
		r.Domain.MXSource, hosts = "implicit", []dns.MX{{Preference: 0, Host: parsed.Domain}}
	default:
		r.Domain.MXSource, hosts = "mx", route.Records
	}
	r.Domain.Status = "ok"

	// Resolve the hosts the probe may try; list the rest without addresses.
	r.Domain.MailServers = []MailServer{}
	var targets []smtp.Target
	for i, h := range hosts {
		var addrs []netip.Addr
		if i < smtp.MaxHosts {
			if addrs, err = resolver.Addresses(opts.DNS, h.Host); err != nil {
				r.Domain.Error = "couldn't resolve " + h.Host + ": " + err.Error()
			}
			targets = append(targets, smtp.Target{Host: h.Host, Addrs: addrs})
		}
		texts := []string{}
		for _, ip := range addrs {
			texts = append(texts, ip.String())
		}
		r.Domain.MailServers = append(r.Domain.MailServers, MailServer{Preference: h.Preference, Host: h.Host, Addresses: texts})
	}

	if !opts.ProbeSMTP {
		r.Verdict, r.Reason = withDisposable(Unknown, "mail servers found; the mailbox wasn't probed", r.Disposable)
		return r
	}
	p := smtp.Probe(opts.SMTP, targets, r.Address, decoyLocal+"@"+parsed.Domain)
	verdict, why := Decide(p)
	r.Verdict, r.Reason = withDisposable(verdict, why, r.Disposable)
	r.SMTP = SMTPReport{Mailbox: p.Mailbox, CatchAll: p.CatchAll, TLS: p.TLS, Server: p.Host, Attempts: []AttemptReport{}}
	for _, a := range p.Attempts {
		r.SMTP.Attempts = append(r.SMTP.Attempts, AttemptReport{Host: a.Host, IP: a.IP, Outcome: a.Outcome})
	}
	if p.Reply != nil {
		code := p.Reply.Code
		r.SMTP.Code, r.SMTP.EnhancedCode, r.SMTP.Reply = &code, p.Reply.Enhanced, p.Reply.Summary()
	}
	return r
}

// RandomDecoy is a random local part for the catch-all check, such as
// "verify-probe-1f2e3d4c5b6a".
func RandomDecoy() string {
	var b [6]byte
	rand.Read(b[:])
	return "verify-probe-" + hex.EncodeToString(b[:])
}

// Decide says which verdict a finished probe supports, and why.
func Decide(p smtp.Result) (Verdict, string) {
	said := ""
	if p.Reply != nil {
		said = " (" + p.Reply.Summary() + ")"
	}
	switch p.Mailbox {
	case smtp.Accepted:
		switch p.CatchAll {
		case smtp.CatchAllNo:
			return Deliverable, "the mail server accepted the address and rejected a random one"
		case smtp.CatchAllYes:
			return Unknown, "the domain accepts mail for any address (catch-all), so this mailbox can't be confirmed"
		case smtp.CatchAllUnknown:
			return Unknown, "the mail server accepted the address, but catch-all couldn't be ruled out"
		}
		return Unknown, "the mail server accepted the address; the catch-all check was off, so it can't be confirmed"
	case smtp.Rejected:
		return Undeliverable, "the mail server rejected the address" + said
	case smtp.Greylisted:
		return Unknown, "the mail server greylisted the probe" + said + "; try again in a few minutes"
	case smtp.TempFailure:
		return Unknown, "the mail server had a temporary failure" + said + "; try again later"
	case smtp.Blocked:
		return Unknown, "the mail server refused to answer" + said
	case smtp.Unreachable:
		return Unknown, "couldn't reach any mail server on the SMTP port (many networks block outbound port 25)"
	case smtp.ProtocolError:
		return Unknown, "a mail server replied with something that isn't SMTP"
	}
	return Unknown, "the mailbox wasn't probed"
}

func dead(r Report, status, reason string) Report {
	r.Domain = DomainReport{Status: status, MailServers: []MailServer{}}
	r.Verdict, r.Reason = Undeliverable, reason
	return r
}

func withDisposable(v Verdict, reason string, d DisposableReport) (Verdict, string) {
	if !d.Disposable || v == Undeliverable {
		return v, reason
	}
	return Risky, "disposable domain (matches " + d.Matched + "); " + reason
}

func skippedSMTP() SMTPReport {
	return SMTPReport{Mailbox: smtp.Skipped, CatchAll: smtp.CatchAllNotChecked, TLS: smtp.TLSNotChecked, Attempts: []AttemptReport{}}
}
