package render

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/coreyhaines31/go-email-verifier/internal/verify"
)

func sample() verify.Report {
	code := 250
	return verify.Report{
		Address: "user@example.test",
		Verdict: verify.Unknown,
		Reason:  "the domain accepts mail for any address (catch-all), so this mailbox can't be confirmed",
		Syntax:  verify.SyntaxReport{Valid: true, Local: "user", Domain: "example.test"},
		Domain: verify.DomainReport{
			Status:   "ok",
			MXSource: "mx",
			MailServers: []verify.MailServer{
				{Preference: 10, Host: "mx1.example.test", Addresses: []string{"192.0.2.1", "2001:db8::1"}},
				{Preference: 20, Host: "mx2.example.test", Addresses: []string{}},
			},
		},
		SMTP: verify.SMTPReport{
			Mailbox:      "accepted",
			CatchAll:     "yes",
			TLS:          "encrypted",
			Server:       "mx1.example.test",
			Code:         &code,
			EnhancedCode: "2.1.5",
			Reply:        "250 2.1.5 OK",
			Attempts:     []verify.AttemptReport{{Host: "mx1.example.test", IP: "192.0.2.1:25", Outcome: "RCPT TO: 250 2.1.5 OK"}},
		},
	}
}

func TestTextOutputListsEveryCheckUnderTheAddress(t *testing.T) {
	want := `user@example.test
  verdict      UNKNOWN
  reason       the domain accepts mail for any address (catch-all), so this mailbox can't be confirmed
  syntax       valid
  domain       exists; mail servers from MX records
  mail servers 10 mx1.example.test  192.0.2.1, 2001:db8::1
               20 mx2.example.test
  disposable   no
  mailbox      accepted by mx1.example.test: 250 2.1.5 OK
  catch-all    yes (the server accepts any address)
  tls          STARTTLS (TLS 1.3, certificate verified)
  attempts     mx1.example.test (192.0.2.1:25): RCPT TO: 250 2.1.5 OK
`
	if got := Text(sample()); got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

func TestSkippedChecksReadAsNotChecked(t *testing.T) {
	r := sample()
	r.Domain = verify.DomainReport{Status: "skipped", MailServers: []verify.MailServer{}}
	r.SMTP.Mailbox, r.SMTP.CatchAll, r.SMTP.TLS, r.SMTP.Attempts = "skipped", "not_checked", "not_checked", nil
	got := Text(r)
	for _, line := range []string{"  domain       not checked\n", "  mailbox      not checked\n", "  catch-all    not checked\n", "  tls          not checked\n"} {
		if !strings.Contains(got, line) {
			t.Errorf("missing %q in\n%s", line, got)
		}
	}
	if strings.Contains(got, "mail servers") || strings.Contains(got, "attempts") {
		t.Fatalf("empty sections printed:\n%s", got)
	}
}

func TestDomainAndMailboxLinesCoverEveryState(t *testing.T) {
	r := sample()
	r.Domain = verify.DomainReport{Status: "dns_error", Error: "the nameserver didn't answer in time"}
	r.Disposable = verify.DisposableReport{Disposable: true, Matched: "mailinator.com"}
	r.SMTP.Mailbox, r.SMTP.Server, r.SMTP.TLS = "temporary_failure", "", "failed"
	got := Text(r)
	for _, line := range []string{
		"  domain       lookup failed (the nameserver didn't answer in time)\n",
		"  disposable   yes (matches mailinator.com)\n",
		"  mailbox      temporary failure: 250 2.1.5 OK\n",
		"  tls          STARTTLS failed (see attempts); checked without encryption\n",
	} {
		if !strings.Contains(got, line) {
			t.Errorf("missing %q in\n%s", line, got)
		}
	}
}

func TestJSONIsAnObjectForOneReportAndAnArrayForSeveral(t *testing.T) {
	one := JSON([]verify.Report{sample()})
	if !strings.HasPrefix(string(one), "{\n  \"address\": \"user@example.test\",\n  \"verdict\": \"unknown\",") || !strings.HasSuffix(string(one), "}\n") {
		t.Fatalf("one:\n%s", one)
	}
	two := JSON([]verify.Report{sample(), sample()})
	var decoded []verify.Report
	if err := json.Unmarshal(two, &decoded); err != nil || len(decoded) != 2 {
		t.Fatalf("two: %v\n%s", err, two)
	}
	r := sample()
	r.SMTP.Reply = "550 5.1.1 <a@b.c>: no"
	if got := string(JSON([]verify.Report{r})); !strings.Contains(got, `"reply": "550 5.1.1 <a@b.c>: no"`) {
		t.Fatalf("angle brackets escaped:\n%s", got)
	}
}
