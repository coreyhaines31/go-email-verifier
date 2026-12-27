package verify

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coreyhaines31/go-email-verifier/internal/address"
	"github.com/coreyhaines31/go-email-verifier/internal/resolver"
	"github.com/coreyhaines31/go-email-verifier/internal/smtp"
	"github.com/coreyhaines31/go-email-verifier/internal/testkit"
)

// exampleZone is the usual fixture: example.test has one MX, mx.example.test, at 127.0.0.1.
func exampleZone() testkit.Zone {
	return testkit.Zone{
		Records: []testkit.RR{
			testkit.MX("example.test", 10, "mx.example.test"),
			testkit.A("mx.example.test", "127.0.0.1"),
			testkit.MX("mailinator.com", 10, "mx.example.test"),
			testkit.A("implicit.test", "127.0.0.1"),
			testkit.MX("nomail.test", 0, ""),
		},
		NXDomain: []string{"gone.test"},
		ServFail: []string{"broken.test"},
	}
}

type runOpts struct {
	noSMTP bool
	// smtpPort replaces the fake server's port when set.
	smtpPort int
}

// run checks addr against a fake nameserver serving zone and a fake SMTP server running
// script, and returns the report and the commands the SMTP server received.
func run(t *testing.T, zone testkit.Zone, script testkit.SMTPScript, addr string, o runOpts) (Report, []string) {
	t.Helper()
	ns := testkit.StartDNS(t, zone)
	mx := testkit.StartSMTP(t, "127.0.0.1", 0, script)
	port := mx.Port()
	if o.smtpPort != 0 {
		port = o.smtpPort
	}
	opts := Options{
		DNS:       resolver.Options{Server: ns.Addr, Timeout: 2 * time.Second, Attempts: 1},
		SMTP:      smtp.Options{Port: port, Helo: "verifier.test", Timeout: 2 * time.Second, CheckCatchAll: true, Roots: testkit.TestRoots()},
		ProbeSMTP: !o.noSMTP,
	}
	r := Check(opts, addr, "decoy-abc")
	return r, mx.Seen()
}

func compact(t *testing.T, r Report) string {
	t.Helper()
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(b.String())
}

func acceptUser() testkit.SMTPScript {
	return testkit.SMTPScript{Rcpt: []testkit.RcptRule{{Address: "user@example.test", Reply: "250 2.1.5 OK"}}}
}

func TestAnAcceptedMailboxOnADomainThatRejectsRandomAddressesIsDeliverable(t *testing.T) {
	r, seen := run(t, exampleZone(), acceptUser(), " User@Example.TEST ", runOpts{})
	if r.Verdict != Deliverable || r.Address != "User@example.test" || !r.Syntax.Valid {
		t.Fatalf("got %+v", r)
	}
	d := r.Domain
	if d.Status != "ok" || d.MXSource != "mx" || len(d.MailServers) != 1 || d.MailServers[0].Host != "mx.example.test" ||
		!slices.Equal(d.MailServers[0].Addresses, []string{"127.0.0.1"}) {
		t.Fatalf("domain %+v", d)
	}
	s := r.SMTP
	if r.Disposable.Disposable || s.Mailbox != smtp.Accepted || s.CatchAll != smtp.CatchAllNo || s.Server != "mx.example.test" ||
		s.Code == nil || *s.Code != 250 || s.EnhancedCode != "2.1.5" || s.TLS != smtp.TLSNotOffered {
		t.Fatalf("smtp %+v", s)
	}
	want := []string{"EHLO verifier.test", "MAIL FROM:<>", "RCPT TO:<User@example.test>", "RCPT TO:<decoy-abc@example.test>", "QUIT"}
	if !slices.Equal(seen, want) {
		t.Fatalf("seen %q", seen)
	}
}

func TestAServerThatOffersSTARTTLSIsProbedOverTLSCheckedAgainstItsMXName(t *testing.T) {
	script := acceptUser()
	script.EHLO = testkit.EHLOStartTLS
	script.StartTLS = "220 2.0.0 Ready to start TLS"
	r, seen := run(t, exampleZone(), script, "user@example.test", runOpts{})
	if r.Verdict != Deliverable || r.SMTP.TLS != smtp.TLSEncrypted || !slices.Contains(seen, testkit.SeenTLS) {
		t.Fatalf("got %+v, seen %q", r, seen)
	}
	if !strings.Contains(compact(t, r), `"tls":"encrypted"`) {
		t.Fatal(compact(t, r))
	}
}

func TestARejectedMailboxIsUndeliverable(t *testing.T) {
	r, _ := run(t, exampleZone(), testkit.SMTPScript{}, "nobody@example.test", runOpts{})
	if r.Verdict != Undeliverable || r.SMTP.Mailbox != smtp.Rejected ||
		r.Reason != "the mail server rejected the address (550 5.1.1 No such user here)" {
		t.Fatalf("got %+v", r)
	}
}

func TestACatchAllDomainIsUnknownNotDeliverable(t *testing.T) {
	r, _ := run(t, exampleZone(), testkit.SMTPScript{RcptDefault: "250 OK"}, "anyone@example.test", runOpts{})
	if r.Verdict != Unknown || r.SMTP.Mailbox != smtp.Accepted || r.SMTP.CatchAll != smtp.CatchAllYes {
		t.Fatalf("got %+v", r)
	}
}

func TestGreylistingIsUnknownWithARetryHint(t *testing.T) {
	r, _ := run(t, exampleZone(), testkit.SMTPScript{RcptDefault: "451 4.7.1 Greylisted, please try again later"}, "user@example.test", runOpts{})
	if r.Verdict != Unknown || r.SMTP.Mailbox != smtp.Greylisted || !strings.Contains(r.Reason, "try again in a few minutes") {
		t.Fatalf("got %+v", r)
	}
}

func TestAnUnreachableMailServerIsUnknownWithTheAttemptRecorded(t *testing.T) {
	r, seen := run(t, exampleZone(), testkit.SMTPScript{}, "user@example.test", runOpts{smtpPort: testkit.ClosedPort(t)})
	if r.Verdict != Unknown || r.SMTP.Mailbox != smtp.Unreachable || len(r.SMTP.Attempts) != 1 ||
		r.SMTP.Attempts[0].Outcome != "connection refused" || len(seen) != 0 {
		t.Fatalf("got %+v, seen %q", r, seen)
	}
}

func TestADomainThatDoesNotExistIsUndeliverableWithoutAnSMTPProbe(t *testing.T) {
	r, seen := run(t, exampleZone(), testkit.SMTPScript{}, "user@gone.test", runOpts{})
	if r.Verdict != Undeliverable || r.Domain.Status != "not_found" || r.SMTP.Mailbox != smtp.Skipped || len(seen) != 0 {
		t.Fatalf("got %+v, seen %q", r, seen)
	}
}

func TestANullMXIsUndeliverable(t *testing.T) {
	r, _ := run(t, exampleZone(), testkit.SMTPScript{}, "user@nomail.test", runOpts{})
	if r.Verdict != Undeliverable || r.Domain.Status != "null_mx" {
		t.Fatalf("got %+v", r)
	}
}

func TestADomainWithNoMailServersIsUndeliverable(t *testing.T) {
	r, _ := run(t, exampleZone(), testkit.SMTPScript{}, "user@empty.test", runOpts{})
	if r.Verdict != Undeliverable || r.Domain.Status != "no_mail_servers" || r.Reason != "the domain has no mail servers" {
		t.Fatalf("got %+v", r)
	}
}

func TestADomainWithoutMXRecordsIsProbedAtItsOwnAddress(t *testing.T) {
	script := testkit.SMTPScript{Rcpt: []testkit.RcptRule{{Address: "user@implicit.test", Reply: "250 OK"}}}
	r, _ := run(t, exampleZone(), script, "user@implicit.test", runOpts{})
	ms := r.Domain.MailServers
	if r.Domain.MXSource != "implicit" || ms[0].Host != "implicit.test" || ms[0].Preference != 0 || r.Verdict != Deliverable {
		t.Fatalf("got %+v", r)
	}
}

func TestADisposableDomainIsRiskyEvenWhenTheMailboxIsAccepted(t *testing.T) {
	script := testkit.SMTPScript{Rcpt: []testkit.RcptRule{{Address: "temp@mailinator.com", Reply: "250 OK"}}}
	r, _ := run(t, exampleZone(), script, "temp@mailinator.com", runOpts{})
	if !r.Disposable.Disposable || r.Disposable.Matched != "mailinator.com" || r.SMTP.CatchAll != smtp.CatchAllNo ||
		r.Verdict != Risky || !strings.HasPrefix(r.Reason, "disposable domain (matches mailinator.com); ") {
		t.Fatalf("got %+v", r)
	}
}

func TestADisposableDomainThatRejectsTheMailboxStaysUndeliverable(t *testing.T) {
	r, _ := run(t, exampleZone(), testkit.SMTPScript{}, "temp@mailinator.com", runOpts{})
	if !r.Disposable.Disposable || r.Verdict != Undeliverable {
		t.Fatalf("got %+v", r)
	}
}

func TestADNSFailureIsUnknownNotUndeliverable(t *testing.T) {
	r, _ := run(t, exampleZone(), testkit.SMTPScript{}, "user@broken.test", runOpts{})
	if r.Verdict != Unknown || r.Domain.Status != "dns_error" || r.Domain.Error != "the nameserver couldn't answer (SERVFAIL)" {
		t.Fatalf("got %+v", r)
	}
}

func TestWithoutTheSMTPProbeAGoodDomainIsUnknownAndNoServerIsContacted(t *testing.T) {
	r, seen := run(t, exampleZone(), acceptUser(), "user@example.test", runOpts{noSMTP: true})
	if r.Verdict != Unknown || !slices.Equal(r.Domain.MailServers[0].Addresses, []string{"127.0.0.1"}) ||
		r.SMTP.Mailbox != smtp.Skipped || len(seen) != 0 {
		t.Fatalf("got %+v, seen %q", r, seen)
	}
}

func TestBadSyntaxStopsBeforeTheNetworkAndTheJSONShapeIsStable(t *testing.T) {
	r, seen := run(t, exampleZone(), testkit.SMTPScript{}, "not-an-address", runOpts{})
	if r.Verdict != Undeliverable || len(seen) != 0 {
		t.Fatalf("got %+v, seen %q", r, seen)
	}
	want := `{"address":"not-an-address","verdict":"undeliverable","reason":"invalid syntax: the address has no @","syntax":{"valid":false,"local":"","domain":"","reason":"the address has no @"},"domain":{"status":"skipped","mx_source":"","mail_servers":[],"error":""},"disposable":{"disposable":false,"matched":""},"smtp":{"mailbox":"skipped","catch_all":"not_checked","tls":"not_checked","server":"","code":null,"enhanced_code":"","reply":"","attempts":[]}}`
	if got := compact(t, r); got != want {
		t.Fatalf("JSON\n got %s\nwant %s", got, want)
	}
}

func TestTheDecoyIsRandomAndLooksLikeAPlainLocalPart(t *testing.T) {
	a, b := RandomDecoy(), RandomDecoy()
	if a == b || !strings.HasPrefix(a, "verify-probe-") || len(a) != 25 {
		t.Fatalf("decoys %q %q", a, b)
	}
	if p, err := address.Parse(a + "@example.com"); err != nil || p.Local != a {
		t.Fatalf("decoy doesn't parse: %v", err)
	}
}
