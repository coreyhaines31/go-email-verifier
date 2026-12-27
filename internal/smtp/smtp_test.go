package smtp

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coreyhaines31/go-email-verifier/internal/testkit"
)

func replyOf(t *testing.T, raw string) Reply {
	t.Helper()
	var r Reader
	r.Feed([]byte(raw))
	got, err := r.Next()
	if err != nil || got == nil {
		t.Fatalf("Next(%q) = %v, %v", raw, got, err)
	}
	return *got
}

func isBad(raw string) bool {
	var r Reader
	r.Feed([]byte(raw))
	_, err := r.Next()
	var bad *BadReplyError
	return errors.As(err, &bad)
}

func target(host, ip string) Target {
	return Target{Host: host, Addrs: []netip.Addr{netip.MustParseAddr(ip)}}
}

func opts(port int, timeout time.Duration) Options {
	return Options{Port: port, Helo: "verifier.test", Timeout: timeout, CheckCatchAll: true, Roots: x509.NewCertPool()}
}

// probeFake probes "user@example.test" at host (127.0.0.1) with o against a fake server
// running script. o.Port is replaced by the server's.
func probeFake(t *testing.T, script testkit.SMTPScript, o Options, host string) (Result, []string) {
	t.Helper()
	s := testkit.StartSMTP(t, "127.0.0.1", 0, script)
	o.Port = s.Port()
	p := Probe(o, []Target{target(host, "127.0.0.1")}, "user@example.test", "decoy-123@example.test")
	return p, s.Seen()
}

func tlsOpts() Options {
	o := opts(0, 3*time.Second)
	o.Roots = testkit.TestRoots()
	return o
}

func startTLSScript() testkit.SMTPScript {
	return testkit.SMTPScript{
		EHLO:     testkit.EHLOStartTLS,
		StartTLS: "220 2.0.0 Ready to start TLS",
		Rcpt:     []testkit.RcptRule{{Address: "user@example.test", Reply: "250 2.1.5 OK"}},
	}
}

func expectSeen(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("server saw\n  %q\nwant\n  %q", got, want)
	}
	if slices.Contains(got, "DATA") {
		t.Fatal("the probe sent DATA")
	}
}

func TestSTARTTLSShowsUpAsAnEHLOKeywordInAnyCase(t *testing.T) {
	cases := map[string]bool{
		"250-mx.example hello\r\n250-STARTTLS\r\n250 8BITMIME\r\n": true,
		"250-mx.example\r\n250 starttls\r\n":                       true,
		"250-mx.example hello\r\n250-SIZE 100\r\n250 8BITMIME\r\n": false,
		"250-mx.example\r\n250 STARTTLSX\r\n":                      false,
		"502 STARTTLS\r\n":                                         false,
	}
	for raw, want := range cases {
		if got := OffersSTARTTLS(replyOf(t, raw)); got != want {
			t.Errorf("OffersSTARTTLS(%q) = %v", raw, got)
		}
	}
}

func TestMultiLineRepliesSplitAcrossReads(t *testing.T) {
	var r Reader
	r.Feed([]byte("250-mx.example hello\r\n25"))
	if got, err := r.Next(); got != nil || err != nil {
		t.Fatalf("early reply %v %v", got, err)
	}
	r.Feed([]byte("0-SIZE 100\r\n250 8BITMIME\r\n"))
	got, err := r.Next()
	if err != nil || got == nil || *got != (Reply{250, "", "mx.example hello SIZE 100 8BITMIME"}) {
		t.Fatalf("got %v %v", got, err)
	}
	if got, _ := r.Next(); got != nil {
		t.Fatalf("extra reply %v", got)
	}
}

func TestPipelinedRepliesComeOutOneAtATimeInOrder(t *testing.T) {
	var r Reader
	r.Feed([]byte("250 2.1.0 ok\r\n550 5.1.1 nope\n"))
	a, _ := r.Next()
	b, _ := r.Next()
	if a == nil || b == nil || *a != (Reply{250, "2.1.0", "ok"}) || *b != (Reply{550, "5.1.1", "nope"}) {
		t.Fatalf("got %v %v", a, b)
	}
}

func TestEnhancedCodesOnlyCountWhenTheirClassMatchesTheReply(t *testing.T) {
	cases := map[string]Reply{
		"550 5.1.1 <a@b.c>: Recipient address rejected\r\n": {550, "5.1.1", "<a@b.c>: Recipient address rejected"},
		"550 2.1.5 odd\r\n": {550, "", "2.1.5 odd"},
		"451 4.7.1\r\n":     {451, "4.7.1", ""},
		"250\r\n":           {250, "", ""},
		"550 5.1.10 RESOLVER.ADR.RecipientNotFound\r\n": {550, "5.1.10", "RESOLVER.ADR.RecipientNotFound"},
		"550 5.1 short\r\n":                             {550, "", "5.1 short"},
	}
	for raw, want := range cases {
		if got := replyOf(t, raw); got != want {
			t.Errorf("%q: got %+v, want %+v", raw, got, want)
		}
	}
}

func TestSummaryPutsThePartsBackTogether(t *testing.T) {
	for _, s := range []string{"550 5.1.1 no such user", "250 ok", "221"} {
		if got := replyOf(t, s+"\r\n").Summary(); got != s {
			t.Errorf("Summary = %q, want %q", got, s)
		}
	}
}

func TestNonSMTPLinesAreRefused(t *testing.T) {
	for _, raw := range []string{
		"hello there\r\n",
		"2x0 nope\r\n",
		"250_bad separator\r\n",
		"999 out of range\r\n",
		"199 too low\r\n",
		// A continuation line must keep the first line's code.
		"250-first\r\n251 second\r\n",
		strings.Repeat("x", MaxLine+1),
		strings.Repeat("250-x\r\n", MaxLines+1) + "250 end\r\n",
	} {
		if !isBad(raw) {
			t.Errorf("accepted %.40q", raw)
		}
	}
}

func TestRCPTRepliesMapToMailboxStates(t *testing.T) {
	cases := map[string]Mailbox{
		"250 2.1.5 OK":            Accepted,
		"251 forwarding":          Accepted,
		"550 5.1.1 no such user":  Rejected,
		"550 mailbox unavailable": Rejected,
		"553 5.1.3 bad address":   Rejected,
		"550 5.7.1 Client host blocked using zen.spamhaus.org": Blocked,
		"554 Transaction failed":                               Blocked,
		"554 5.1.1 unknown user":                               Rejected,
		"450 4.2.0 Recipient address rejected: Greylisted, see https://postgrey.schweikert.ch/": Greylisted,
		"451 4.7.1 Please try again later (graylisting)":                                        Greylisted,
		"452 4.3.1 Insufficient system storage":                                                 TempFailure,
		"252 2.1.5 Cannot VRFY user, but will accept message":                                   Blocked,
	}
	for raw, want := range cases {
		if got := ClassifyRCPT(replyOf(t, raw+"\r\n")); got != want {
			t.Errorf("%q: %v, want %v", raw, got, want)
		}
	}
	decoys := map[string]CatchAll{"250 OK": CatchAllYes, "550 5.1.1 nope": CatchAllNo, "451 later": CatchAllUnknown, "550 5.7.1 no": CatchAllUnknown}
	for raw, want := range decoys {
		if got := ClassifyDecoy(replyOf(t, raw+"\r\n")); got != want {
			t.Errorf("decoy %q: %v, want %v", raw, got, want)
		}
	}
}

func TestAnAcceptedAddressWithARejectedDecoyIsNotCatchAllAndDATAIsNeverSent(t *testing.T) {
	script := testkit.SMTPScript{Rcpt: []testkit.RcptRule{{Address: "user@example.test", Reply: "250 2.1.5 Recipient OK"}}}
	p, seen := probeFake(t, script, opts(0, 3*time.Second), "mx.example.test")
	if p.Mailbox != Accepted || p.CatchAll != CatchAllNo || p.Host != "mx.example.test" {
		t.Fatalf("got %+v", p)
	}
	if p.Reply == nil || p.Reply.Summary() != "250 2.1.5 Recipient OK" {
		t.Fatalf("reply %v", p.Reply)
	}
	// The server didn't offer STARTTLS, so the probe went on in the clear and says so.
	if p.TLS != TLSNotOffered {
		t.Fatalf("tls %v", p.TLS)
	}
	expectSeen(t, seen, "EHLO verifier.test", "MAIL FROM:<>", "RCPT TO:<user@example.test>", "RCPT TO:<decoy-123@example.test>", "QUIT")
}

func TestAServerThatAcceptsTheDecoyTooIsCatchAll(t *testing.T) {
	p, _ := probeFake(t, testkit.SMTPScript{RcptDefault: "250 OK"}, opts(0, 3*time.Second), "mx.example.test")
	if p.Mailbox != Accepted || p.CatchAll != CatchAllYes {
		t.Fatalf("got %+v", p)
	}
}

func TestARejectedAddressSkipsTheCatchAllCheck(t *testing.T) {
	p, seen := probeFake(t, testkit.SMTPScript{}, opts(0, 3*time.Second), "mx.example.test")
	if p.Mailbox != Rejected || p.CatchAll != CatchAllNotChecked {
		t.Fatalf("got %+v", p)
	}
	expectSeen(t, seen, "EHLO verifier.test", "MAIL FROM:<>", "RCPT TO:<user@example.test>", "QUIT")
}

func TestGreylistingIsReportedAsGreylisted(t *testing.T) {
	script := testkit.SMTPScript{RcptDefault: "450 4.2.0 <user@example.test>: Recipient address rejected: Greylisted for 5 minutes"}
	p, _ := probeFake(t, script, opts(0, 3*time.Second), "mx.example.test")
	if p.Mailbox != Greylisted || p.CatchAll != CatchAllNotChecked {
		t.Fatalf("got %+v", p)
	}
}

func TestFallsBackToHELOWhenEHLOIsRefusedAndSendsTheConfiguredSender(t *testing.T) {
	script := testkit.SMTPScript{EHLO: "502 5.5.1 EHLO not supported", RcptDefault: "250 OK"}
	o := opts(0, 3*time.Second)
	o.MailFrom = "probe@verifier.test"
	o.CheckCatchAll = false
	p, seen := probeFake(t, script, o, "mx.example.test")
	if p.Mailbox != Accepted || p.CatchAll != CatchAllNotChecked {
		t.Fatalf("got %+v", p)
	}
	expectSeen(t, seen, "EHLO verifier.test", "HELO verifier.test", "MAIL FROM:<probe@verifier.test>", "RCPT TO:<user@example.test>", "QUIT")
}

func TestNobodyListeningIsUnreachableWithTheReasonPerAttempt(t *testing.T) {
	port := testkit.ClosedPort(t)
	p := Probe(opts(port, 2*time.Second), []Target{target("mx.example.test", "127.0.0.1")}, "user@example.test", "d@example.test")
	if p.Mailbox != Unreachable || len(p.Attempts) != 1 {
		t.Fatalf("got %+v", p)
	}
	if a := p.Attempts[0]; a.Outcome != "connection refused" || a.IP != fmt.Sprintf("127.0.0.1:%d", port) {
		t.Fatalf("attempt %+v", a)
	}
}

func TestAHostWithoutAddressesIsRecordedAndSkipped(t *testing.T) {
	p := Probe(opts(25, time.Second), []Target{{Host: "mx.example.test"}}, "user@example.test", "d@example.test")
	if p.Mailbox != Unreachable || len(p.Attempts) != 1 || p.Attempts[0].Outcome != "no address records" {
		t.Fatalf("got %+v", p)
	}
}

func TestAtMostThreeHostsAndTwoAddressesEachAreTried(t *testing.T) {
	port := testkit.ClosedPort(t)
	three := []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.1")}
	targets := []Target{{"a.test", three}, {"b.test", three}, {"c.test", three}, {"d.test", three}}
	p := Probe(opts(port, time.Second), targets, "user@example.test", "d@example.test")
	if len(p.Attempts) != 6 || p.Attempts[5].Host != "c.test" {
		t.Fatalf("attempts %+v", p.Attempts)
	}
}

func TestAServerThatNeverGreetsTimesOutAsUnreachable(t *testing.T) {
	p, _ := probeFake(t, testkit.SMTPScript{Silent: true}, opts(0, 300*time.Millisecond), "mx.example.test")
	if p.Mailbox != Unreachable || p.Attempts[0].Outcome != "no reply to the greeting in time" {
		t.Fatalf("got %+v", p)
	}
}

func TestAServerThatTalksGarbageIsAProtocolError(t *testing.T) {
	p, _ := probeFake(t, testkit.SMTPScript{Greeting: "SSH-2.0-OpenSSH_9.6"}, opts(0, 3*time.Second), "mx.example.test")
	if p.Mailbox != ProtocolError || !strings.HasPrefix(p.Attempts[0].Outcome, "the reply to the greeting isn't SMTP") {
		t.Fatalf("got %+v", p)
	}
}

func TestARefusingFirstMXMovesOnToTheNextOne(t *testing.T) {
	// Both servers share a port on two loopback addresses, since the port is per probe.
	s1 := testkit.StartSMTP(t, "127.0.0.1", 0, testkit.SMTPScript{Greeting: "554 5.7.1 mx1.example.test refuses your IP"})
	s2 := testkit.StartSMTP(t, "127.0.0.2", s1.Port(), testkit.SMTPScript{RcptDefault: "250 OK"})
	targets := []Target{target("mx1.example.test", "127.0.0.1"), target("mx2.example.test", "127.0.0.2")}
	p := Probe(opts(s1.Port(), 3*time.Second), targets, "user@example.test", "d@example.test")
	s1.Seen()
	s2.Seen()
	if p.Mailbox != Accepted || p.Host != "mx2.example.test" || len(p.Attempts) != 2 {
		t.Fatalf("got %+v", p)
	}
	if p.Attempts[0].Outcome != "greeting: 554 5.7.1 mx1.example.test refuses your IP" {
		t.Fatalf("attempt %+v", p.Attempts[0])
	}
}

func TestWhenEveryMXRefusesTheSessionTheProbeIsBlocked(t *testing.T) {
	p, _ := probeFake(t, testkit.SMTPScript{Mail: "553 5.7.1 Sender rejected"}, opts(0, 3*time.Second), "mx.example.test")
	if p.Mailbox != Blocked || p.Reply == nil || p.Reply.Code != 553 {
		t.Fatalf("got %+v", p)
	}
}

func TestATemporaryRefusalOfTheSessionIsATemporaryFailure(t *testing.T) {
	p, _ := probeFake(t, testkit.SMTPScript{Greeting: "421 4.3.2 Service not available, closing channel"}, opts(0, 3*time.Second), "mx.example.test")
	if p.Mailbox != TempFailure || p.TLS != TLSNotChecked {
		t.Fatalf("got %+v", p)
	}
}

func TestSTARTTLSWhenOfferedTLSBeforeMAILFROMThenEHLOAgain(t *testing.T) {
	p, seen := probeFake(t, startTLSScript(), tlsOpts(), testkit.TLSHost)
	if p.TLS != TLSEncrypted || p.Mailbox != Accepted || p.CatchAll != CatchAllNo || len(p.Attempts) != 1 {
		t.Fatalf("got %+v", p)
	}
	// The fake server reads everything after SeenTLS through TLS, so MAIL FROM and both RCPT
	// TOs went over the encrypted session.
	expectSeen(t, seen,
		"EHLO verifier.test", "STARTTLS", testkit.SeenTLS, "EHLO verifier.test",
		"MAIL FROM:<>", "RCPT TO:<user@example.test>", "RCPT TO:<decoy-123@example.test>", "QUIT")
}

func TestAnUntrustedCertificateReconnectsInTheClearSayingSTARTTLSFailed(t *testing.T) {
	// An empty pool, so the test CA isn't trusted.
	p, seen := probeFake(t, startTLSScript(), opts(0, 3*time.Second), testkit.TLSHost)
	if p.TLS != TLSFailed || p.Mailbox != Accepted || len(p.Attempts) != 2 {
		t.Fatalf("got %+v", p)
	}
	first := p.Attempts[0].Outcome
	if !strings.HasPrefix(first, "STARTTLS failed: certificate not trusted") || !strings.HasSuffix(first, "; retrying without TLS") {
		t.Fatalf("first attempt %q", first)
	}
	if p.Attempts[1].Outcome != "RCPT TO: 250 2.1.5 OK" {
		t.Fatalf("second attempt %q", p.Attempts[1].Outcome)
	}
	expectSeen(t, seen,
		"EHLO verifier.test", "STARTTLS", testkit.SeenTLSFailed,
		"EHLO verifier.test", "MAIL FROM:<>", "RCPT TO:<user@example.test>", "RCPT TO:<decoy-123@example.test>", "QUIT")
}

func TestACertificateForAnotherNameFailsSTARTTLSToo(t *testing.T) {
	// The test CA is trusted, but its certificate names mx.example.test, not this host.
	p, seen := probeFake(t, startTLSScript(), tlsOpts(), "mx2.example.test")
	if p.TLS != TLSFailed || p.Mailbox != Accepted {
		t.Fatalf("got %+v", p)
	}
	if !strings.HasPrefix(p.Attempts[0].Outcome, "STARTTLS failed: certificate not trusted") {
		t.Fatalf("first attempt %q", p.Attempts[0].Outcome)
	}
	if !slices.Contains(seen, testkit.SeenTLSFailed) || slices.Contains(seen, testkit.SeenTLS) {
		t.Fatalf("seen %q", seen)
	}
}

func TestARefusedSTARTTLSGoesOnInTheClearOnTheSameConnection(t *testing.T) {
	script := startTLSScript()
	script.StartTLS = "454 4.7.0 TLS not available due to temporary reason"
	p, seen := probeFake(t, script, tlsOpts(), testkit.TLSHost)
	if p.TLS != TLSRefused || p.Mailbox != Accepted {
		t.Fatalf("got %+v", p)
	}
	expectSeen(t, seen, "EHLO verifier.test", "STARTTLS", "MAIL FROM:<>", "RCPT TO:<user@example.test>", "RCPT TO:<decoy-123@example.test>", "QUIT")
}

func TestRepliesSentInTheClearAfterTheSTARTTLS220AreNotTrusted(t *testing.T) {
	// A man in the middle could append these to be read as if they came over TLS.
	script := startTLSScript()
	script.StartTLS = "220 2.0.0 Ready to start TLS\r\n250 2.1.5 injected"
	p, seen := probeFake(t, script, tlsOpts(), testkit.TLSHost)
	if p.TLS != TLSFailed || p.Mailbox != Accepted {
		t.Fatalf("got %+v", p)
	}
	if p.Attempts[0].Outcome != "STARTTLS failed: the server sent more after its STARTTLS reply; retrying without TLS" {
		t.Fatalf("first attempt %q", p.Attempts[0].Outcome)
	}
	if slices.Contains(seen, testkit.SeenTLS) {
		t.Fatalf("seen %q", seen)
	}
}
