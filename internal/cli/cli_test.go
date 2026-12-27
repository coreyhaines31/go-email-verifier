package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coreyhaines31/go-email-verifier/internal/testkit"
	"github.com/coreyhaines31/go-email-verifier/internal/verify"
)

func usageOf(args ...string) string {
	_, err := ParseArgs(args)
	var u *UsageError
	if !errors.As(err, &u) {
		return ""
	}
	return u.Message
}

func TestDefaults(t *testing.T) {
	cfg, err := ParseArgs([]string{"a@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cfg.Addresses, []string{"a@example.com"}) || cfg.JSON || !cfg.ProbeSMTP || !cfg.CatchAll || cfg.DNSServer != "" ||
		cfg.Helo != "" || cfg.MailFrom != "" || cfg.SMTPPort != 25 || cfg.Timeout != 10*time.Second {
		t.Fatalf("got %+v", cfg)
	}
}

func TestOptionsTakeValuesSeparatelyOrAfterEqualsInAnyOrder(t *testing.T) {
	cfg, err := ParseArgs([]string{
		"--json", "a@example.com", "--dns-server=127.0.0.1:5353", "--helo", "mail.example.org",
		"--from=Probe@Example.ORG", "--smtp-port", "2525", "--timeout=3", "--no-catch-all", "b@example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.JSON || cfg.CatchAll || !slices.Equal(cfg.Addresses, []string{"a@example.com", "b@example.com"}) ||
		cfg.DNSServer != "127.0.0.1:5353" || cfg.Helo != "mail.example.org" || cfg.MailFrom != "Probe@example.org" ||
		cfg.SMTPPort != 2525 || cfg.Timeout != 3*time.Second {
		t.Fatalf("got %+v", cfg)
	}
}

func TestABareNameserverIPGetsPort53(t *testing.T) {
	for in, want := range map[string]string{"9.9.9.9": "9.9.9.9:53", "::1": "[::1]:53", "[::1]:5353": "[::1]:5353"} {
		cfg, err := ParseArgs([]string{"--dns-server", in, "x@example.com"})
		if err != nil || cfg.DNSServer != want {
			t.Errorf("%s: got %q, %v", in, cfg.DNSServer, err)
		}
	}
}

func TestDoubleDashEndsTheOptions(t *testing.T) {
	cfg, err := ParseArgs([]string{"--", "--json"})
	if err != nil || cfg.JSON || !slices.Equal(cfg.Addresses, []string{"--json"}) {
		t.Fatalf("got %+v, %v", cfg, err)
	}
}

func TestBadCommandLinesSayWhatIsWrong(t *testing.T) {
	cases := [][2]string{
		{"unknown option --bogus", usageOf("--bogus")},
		{"unknown option --bogus", usageOf("--bogus=1")},
		{"--helo needs a value", usageOf("--helo")},
		{"--smtp-port needs a number from 1 to 65535", usageOf("--smtp-port", "70000")},
		{"--smtp-port needs a number from 1 to 65535", usageOf("--smtp-port", "-1")},
		{"--timeout needs a number of seconds from 1 to 300", usageOf("--timeout", "0")},
		{"--timeout needs a number of seconds from 1 to 300", usageOf("--timeout", "301")},
		{"--dns-server needs an IP address, like 1.1.1.1 or 127.0.0.1:5353", usageOf("--dns-server", "dns.google")},
		{"--from isn't a valid address: the address has no @", usageOf("--from", "nope")},
	}
	for _, c := range cases {
		if c[0] != c[1] {
			t.Errorf("got %q, want %q", c[1], c[0])
		}
	}
}

func TestEHLOAndMAILFROMValuesCannotSmuggleSMTPCommands(t *testing.T) {
	for _, v := range []string{"x\r\nRCPT TO:<a@b.c>", "two words"} {
		if got := usageOf("--helo", v); got != "--helo needs a host name like mail.example.com" {
			t.Errorf("--helo %q: %q", v, got)
		}
	}
	if got := usageOf("--from", "a\r\nDATA@example.com"); !strings.HasPrefix(got, "--from isn't a valid address") {
		t.Errorf("--from: %q", got)
	}
}

func TestTheDefaultEHLONameIsTheMachinesFQDNNeverLocalhost(t *testing.T) {
	cases := map[string]string{
		"Build-1.Example.ORG":   "build-1.example.org",
		"localhost":             DefaultHelo,
		"localhost.localdomain": DefaultHelo,
		// A bare name isn't fully qualified, so servers would distrust it.
		"buildbox":             DefaultHelo,
		"":                     DefaultHelo,
		"bad name.example.org": DefaultHelo,
		"trailing.dot.":        DefaultHelo,
	}
	for host, want := range cases {
		if got := defaultHelo(host); got != want {
			t.Errorf("defaultHelo(%q) = %q, want %q", host, got, want)
		}
	}
	if DefaultHelo != "verifier.local" {
		t.Fatal(DefaultHelo)
	}
}

func TestExitStatus(t *testing.T) {
	cases := []struct {
		verdicts []verify.Verdict
		want     int
	}{
		{[]verify.Verdict{verify.Deliverable, verify.Deliverable}, 0},
		{[]verify.Verdict{verify.Deliverable, verify.Unknown, verify.Undeliverable}, 1},
		{[]verify.Verdict{verify.Deliverable, verify.Risky}, 2},
		{[]verify.Verdict{verify.Unknown}, 2},
	}
	for _, c := range cases {
		if got := ExitStatus(c.verdicts); got != c.want {
			t.Errorf("ExitStatus(%v) = %d, want %d", c.verdicts, got, c.want)
		}
	}
}

// runCLI runs the command against a fake nameserver and a fake SMTP server.
func runCLI(t *testing.T, script testkit.SMTPScript, args ...string) (int, string, string, []string) {
	t.Helper()
	ns := testkit.StartDNS(t, testkit.Zone{
		Records: []testkit.RR{
			testkit.MX("example.test", 10, "mx.example.test"),
			testkit.A("mx.example.test", "127.0.0.1"),
		},
		NXDomain: []string{"gone.test"},
	})
	mx := testkit.StartSMTP(t, "127.0.0.1", 0, script)
	all := append([]string{"--dns-server", ns.Addr, "--smtp-port", strconv.Itoa(mx.Port()), "--helo", "verifier.test", "--timeout", "3"}, args...)
	var out, errOut bytes.Buffer
	code := Run(all, &out, &errOut)
	return code, out.String(), errOut.String(), mx.Seen()
}

func TestADeliverableAddressExitsZeroWithATextReport(t *testing.T) {
	script := testkit.SMTPScript{Rcpt: []testkit.RcptRule{{Address: "user@example.test", Reply: "250 2.1.5 OK"}}}
	code, out, _, seen := runCLI(t, script, "user@example.test")
	if code != 0 || !strings.HasPrefix(out, "user@example.test\n  verdict      DELIVERABLE\n") ||
		!strings.Contains(out, "  mail servers 10 mx.example.test  127.0.0.1\n") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if len(seen) != 5 || !strings.HasPrefix(seen[3], "RCPT TO:<verify-probe-") {
		t.Fatalf("seen %q", seen)
	}
}

func TestSeveralAddressesPrintAJSONArrayAndAnyUndeliverableExitsOne(t *testing.T) {
	script := testkit.SMTPScript{RcptDefault: "250 OK"}
	code, out, _, _ := runCLI(t, script, "--json", "anyone@example.test", "user@gone.test", "bad@@x")
	var reports []verify.Report
	if err := json.Unmarshal([]byte(out), &reports); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if code != 1 || len(reports) != 3 || reports[0].Verdict != verify.Unknown || reports[0].SMTP.CatchAll != "yes" ||
		reports[1].Domain.Status != "not_found" || reports[2].Syntax.Valid {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

func TestNoSMTPContactsNoMailServerAndExitsTwo(t *testing.T) {
	code, out, _, seen := runCLI(t, testkit.SMTPScript{}, "--no-smtp", "--json", "user@example.test")
	if code != 2 || !strings.Contains(out, `"mailbox": "skipped"`) || len(seen) != 0 {
		t.Fatalf("exit %d, seen %q:\n%s", code, seen, out)
	}
}

func TestTextReportsAreSeparatedByABlankLine(t *testing.T) {
	code, out, _, _ := runCLI(t, testkit.SMTPScript{}, "a@", "b@")
	if code != 1 || !strings.Contains(out, "\n\nb@\n") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

func TestUsageErrorsGoToStderrWithExit64(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := Run([]string{"--frobnicate"}, &out, &errOut); code != ExitUsage || out.Len() != 0 ||
		errOut.String() != "email-verifier: unknown option --frobnicate\nRun 'email-verifier --help' for usage.\n" {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}
}
