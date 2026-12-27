// Package smtp is the SMTP probe. It connects to a domain's mail servers in preference order,
// says EHLO, switches to TLS with STARTTLS when the server offers it, gives a sender with MAIL
// FROM, and asks RCPT TO for the address. It never sends DATA, so no message is ever sent, and
// it ends every session with QUIT.
//
// When the server accepts the address, the probe asks RCPT TO once more for a random address
// at the same domain. A server that accepts that too accepts every address ("catch-all"), so
// its yes says nothing about the real mailbox.
package smtp

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/coreyhaines31/go-email-verifier/internal/netio"
)

// MaxHosts is how many MX hosts the probe tries before giving up.
const MaxHosts = 3

// Options says how to probe.
type Options struct {
	Port int
	// Helo is the name given in EHLO. Many servers check that it resolves; use a name you control.
	Helo string
	// MailFrom is the MAIL FROM address. Empty sends the null reverse path <>.
	MailFrom string
	// Timeout limits connecting and each reply.
	Timeout       time.Duration
	CheckCatchAll bool
	// Roots are the CAs a STARTTLS certificate must chain to; nil means the system's. When the
	// check fails, the probe reconnects and goes on without TLS.
	Roots *x509.CertPool
}

// Target is a mail server and its addresses, in the order to try them.
type Target struct {
	Host  string
	Addrs []netip.Addr
}

// Mailbox is what the server said about the mailbox.
type Mailbox string

const (
	// Accepted means RCPT TO got 250 or 251.
	Accepted Mailbox = "accepted"
	// Rejected means RCPT TO got a permanent "no such mailbox" kind of failure.
	Rejected Mailbox = "rejected"
	// Greylisted means RCPT TO got a temporary failure that mentions greylisting.
	Greylisted Mailbox = "greylisted"
	// TempFailure is any other temporary (4xx) failure.
	TempFailure Mailbox = "temporary_failure"
	// Blocked means the server refused the probe by policy (5.7.x, a 554, or it refused the
	// session), so it said nothing about the mailbox.
	Blocked Mailbox = "blocked"
	// Unreachable means no server could be reached or none finished the greeting in time.
	Unreachable Mailbox = "unreachable"
	// ProtocolError means a server replied with something that isn't SMTP.
	ProtocolError Mailbox = "protocol_error"
	// Skipped means the probe didn't run.
	Skipped Mailbox = "skipped"
)

// CatchAll says whether the server accepts mail for any address at the domain.
type CatchAll string

const (
	// CatchAllYes means it accepted a random address too, so the mailbox's status is unknown.
	CatchAllYes CatchAll = "yes"
	// CatchAllNo means it rejected a random address.
	CatchAllNo CatchAll = "no"
	// CatchAllUnknown means the check ran but got no clear answer.
	CatchAllUnknown CatchAll = "unknown"
	// CatchAllNotChecked means the address wasn't accepted or the check is off.
	CatchAllNotChecked CatchAll = "not_checked"
)

// TLSState is what happened with STARTTLS (RFC 3207) on the server that decided the probe.
type TLSState string

const (
	// TLSEncrypted means the session switched to TLS 1.3, with a verified certificate, before
	// MAIL FROM.
	TLSEncrypted TLSState = "encrypted"
	// TLSNotOffered means the server didn't offer STARTTLS.
	TLSNotOffered TLSState = "not_offered"
	// TLSRefused means the server offered STARTTLS but refused the command.
	TLSRefused TLSState = "refused"
	// TLSFailed means the TLS handshake failed, so the probe reconnected without encryption.
	TLSFailed TLSState = "failed"
	// TLSNotChecked means no session got as far as EHLO.
	TLSNotChecked TLSState = "not_checked"
)

// Attempt is one connection attempt and how it ended.
type Attempt struct {
	Host    string
	IP      string
	Outcome string
}

// Result is the probe's result. Host and Reply come from the server that decided Mailbox, if any.
type Result struct {
	Mailbox  Mailbox
	CatchAll CatchAll
	TLS      TLSState
	Host     string
	Reply    *Reply
	Attempts []Attempt
}

// OffersSTARTTLS reports whether an EHLO reply lists the STARTTLS extension.
func OffersSTARTTLS(ehlo Reply) bool {
	if ehlo.Code != 250 {
		return false
	}
	for _, w := range strings.Split(ehlo.Text, " ") {
		if strings.EqualFold(w, "STARTTLS") {
			return true
		}
	}
	return false
}

// ClassifyRCPT maps a RCPT TO reply to the mailbox status it means.
func ClassifyRCPT(r Reply) Mailbox {
	switch {
	case r.Code == 250 || r.Code == 251:
		return Accepted
	case r.Code >= 400 && r.Code < 500:
		return temporary(r)
	case r.Code >= 500:
		if strings.HasPrefix(r.Enhanced, "5.7.") || r.Code == 554 && r.Enhanced == "" {
			return Blocked
		}
		return Rejected
	}
	// 252 "cannot verify" and anything else in 2xx or 3xx: the server won't say.
	return Blocked
}

// ClassifyDecoy maps the RCPT TO reply for the random decoy address to what it says about
// catch-all.
func ClassifyDecoy(r Reply) CatchAll {
	switch ClassifyRCPT(r) {
	case Accepted:
		return CatchAllYes
	case Rejected:
		return CatchAllNo
	}
	return CatchAllUnknown
}

// Probe asks each target in turn about address. decoy is the random address for the
// catch-all check, at the same domain.
func Probe(opts Options, targets []Target, address, decoy string) Result {
	var attempts []Attempt
	var refusal *Reply
	refusalTLS := TLSNotChecked
	sawGarbage := false
	for i, t := range targets {
		if i >= MaxHosts {
			break
		}
		if len(t.Addrs) == 0 {
			attempts = append(attempts, Attempt{Host: t.Host, Outcome: "no address records"})
			continue
		}
		// At most two addresses per host, so one dead host can't eat the whole budget.
	addrs:
		for _, ip := range t.Addrs[:min(len(t.Addrs), 2)] {
			addr := netip.AddrPortFrom(ip, uint16(opts.Port)).String()
			s, err := session(opts, t.Host, addr, address, decoy, true)
			// A failed handshake leaves nothing to talk to, so reconnect and go on in the clear,
			// as mail servers do with each other.
			tlsFailed := false
			if err == nil && s.kind == tlsFailedSession {
				attempts = append(attempts, Attempt{t.Host, addr, "STARTTLS failed: " + s.detail + "; retrying without TLS"})
				tlsFailed = true
				s, err = session(opts, t.Host, addr, address, decoy, false)
			}
			tlsState := s.tls
			if tlsFailed {
				tlsState = TLSFailed
			}
			switch {
			case err != nil:
				var se *sessionError
				if errors.As(err, &se) && se.kind == protocolErr {
					sawGarbage = true
				}
				attempts = append(attempts, Attempt{t.Host, addr, err.Error()})
			case s.kind == decided:
				attempts = append(attempts, Attempt{t.Host, addr, "RCPT TO: " + s.reply.Summary()})
				return Result{Mailbox: s.mailbox, CatchAll: s.catchAll, TLS: tlsState, Host: t.Host, Reply: &s.reply, Attempts: attempts}
			case s.kind == refused:
				attempts = append(attempts, Attempt{t.Host, addr, s.stage + ": " + s.reply.Summary()})
				refusal, refusalTLS = &s.reply, tlsState
				break addrs
			default:
				attempts = append(attempts, Attempt{t.Host, addr, "STARTTLS failed: " + s.detail})
			}
		}
	}
	mailbox := Unreachable
	switch {
	case refusal != nil && refusal.Code >= 400 && refusal.Code < 500:
		mailbox = temporary(*refusal)
	case refusal != nil:
		mailbox = Blocked
	case sawGarbage:
		mailbox = ProtocolError
	}
	return Result{Mailbox: mailbox, CatchAll: CatchAllNotChecked, TLS: refusalTLS, Reply: refusal, Attempts: attempts}
}

type errKind int

const (
	networkErr errKind = iota
	timeoutErr
	closedErr
	protocolErr
)

// sessionError is why a session ended before the server said anything about the mailbox.
type sessionError struct {
	kind   errKind
	stage  string
	detail string
}

func (e *sessionError) Error() string {
	switch e.kind {
	case timeoutErr:
		return "no reply to " + e.stage + " in time"
	case closedErr:
		return "the server closed the connection before replying to " + e.stage
	}
	return e.detail
}

type sessionKind int

const (
	decided sessionKind = iota
	refused
	// tlsFailedSession means the server agreed to STARTTLS but the handshake failed, which
	// leaves the connection unusable.
	tlsFailedSession
)

type sessionResult struct {
	kind     sessionKind
	mailbox  Mailbox
	catchAll CatchAll
	reply    Reply
	stage    string
	tls      TLSState
	detail   string
}

// conn is a connection that starts in the clear and can switch to TLS in place.
type conn struct {
	c       net.Conn
	r       Reader
	timeout time.Duration
}

// session runs one SMTP session with the server at addr, named host. With starttls, it
// switches to TLS when the server offers it.
func session(opts Options, host, addr, rcpt, decoy string, starttls bool) (sessionResult, error) {
	c, err := net.DialTimeout("tcp", addr, opts.Timeout)
	if err != nil {
		return sessionResult{}, &sessionError{kind: networkErr, detail: netio.Describe(err)}
	}
	sc := &conn{c: c, timeout: opts.Timeout}
	defer func() { sc.c.Close() }()
	return sc.dialog(opts, host, rcpt, decoy, starttls)
}

func (c *conn) dialog(opts Options, host, rcpt, decoy string, starttls bool) (sessionResult, error) {
	greeting, err := c.readReply("the greeting")
	if err != nil {
		return sessionResult{}, err
	}
	if greeting.Code != 220 {
		return sessionResult{kind: refused, reply: greeting, stage: "greeting", tls: TLSNotChecked}, nil
	}
	tlsState := TLSNotOffered
	hello, err := c.command("EHLO "+opts.Helo, "EHLO")
	if err != nil {
		return sessionResult{}, err
	}
	if hello.Code != 250 {
		helo, err := c.command("HELO "+opts.Helo, "HELO")
		if err != nil {
			return sessionResult{}, err
		}
		if helo.Code != 250 {
			c.quit()
			return sessionResult{kind: refused, reply: helo, stage: "HELO", tls: TLSNotChecked}, nil
		}
	} else if starttls && OffersSTARTTLS(hello) {
		answer, err := c.command("STARTTLS", "STARTTLS")
		if err != nil {
			return sessionResult{}, err
		}
		if answer.Code == 220 {
			// Anything after the 220 arrived in the clear, before TLS, so trusting it would let
			// an attacker inject replies into the encrypted session (RFC 3207 section 4.2).
			if c.r.Buffered() > 0 {
				return sessionResult{kind: tlsFailedSession, detail: "the server sent more after its STARTTLS reply"}, nil
			}
			if detail := c.startTLS(host, opts.Roots); detail != "" {
				return sessionResult{kind: tlsFailedSession, detail: detail}, nil
			}
			tlsState = TLSEncrypted
			// RFC 3207 section 4.2: forget what the server said before TLS and greet it again.
			c.r = Reader{}
			again, err := c.command("EHLO "+opts.Helo, "EHLO after STARTTLS")
			if err != nil {
				return sessionResult{}, err
			}
			if again.Code != 250 {
				c.quit()
				return sessionResult{kind: refused, reply: again, stage: "EHLO after STARTTLS", tls: tlsState}, nil
			}
		} else {
			tlsState = TLSRefused
		}
	}
	mail, err := c.command("MAIL FROM:<"+opts.MailFrom+">", "MAIL FROM")
	if err != nil {
		return sessionResult{}, err
	}
	if mail.Code != 250 {
		c.quit()
		return sessionResult{kind: refused, reply: mail, stage: "MAIL FROM", tls: tlsState}, nil
	}
	reply, err := c.command("RCPT TO:<"+rcpt+">", "RCPT TO")
	if err != nil {
		return sessionResult{}, err
	}
	mailbox := ClassifyRCPT(reply)
	catchAll := CatchAllNotChecked
	if mailbox == Accepted && opts.CheckCatchAll {
		catchAll = CatchAllUnknown
		if d, err := c.command("RCPT TO:<"+decoy+">", "RCPT TO"); err == nil {
			catchAll = ClassifyDecoy(d)
		}
	}
	c.quit()
	return sessionResult{kind: decided, mailbox: mailbox, catchAll: catchAll, reply: reply, tls: tlsState}, nil
}

// startTLS runs a TLS 1.3 client handshake on the clear connection, checking the server's
// certificate against roots for host. It returns why it failed, or "".
func (c *conn) startTLS(host string, roots *x509.CertPool) string {
	tc := tls.Client(c.c, &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS13})
	tc.SetDeadline(time.Now().Add(c.timeout))
	if err := tc.Handshake(); err != nil {
		return describeTLS(err)
	}
	tc.SetDeadline(time.Time{})
	c.c = tc
	return ""
}

func (c *conn) command(line string, stage string) (Reply, error) {
	c.c.SetWriteDeadline(time.Now().Add(c.timeout))
	if _, err := io.WriteString(c.c, line+"\r\n"); err != nil {
		return Reply{}, connError(err, stage)
	}
	return c.readReply(stage)
}

func (c *conn) readReply(stage string) (Reply, error) {
	buf := make([]byte, 4096)
	for {
		got, err := c.r.Next()
		if err != nil {
			var bad *BadReplyError
			errors.As(err, &bad)
			return Reply{}, &sessionError{kind: protocolErr, detail: "the reply to " + stage + " isn't SMTP: " + bad.Line}
		}
		if got != nil {
			return *got, nil
		}
		c.c.SetReadDeadline(time.Now().Add(c.timeout))
		n, err := c.c.Read(buf)
		c.r.Feed(buf[:n])
		if n == 0 && err != nil {
			return Reply{}, connError(err, stage)
		}
	}
}

// quit says QUIT and waits briefly for the goodbye. The session's answer is already in hand,
// so a server that hangs up instead of saying goodbye changes nothing.
func (c *conn) quit() {
	c.timeout = min(c.timeout, 2*time.Second)
	c.command("QUIT", "QUIT")
}

func connError(err error, stage string) error {
	switch {
	case netio.IsTimeout(err):
		return &sessionError{kind: timeoutErr, stage: stage}
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return &sessionError{kind: closedErr, stage: stage}
	}
	return &sessionError{kind: networkErr, detail: netio.Describe(err)}
}

// describeTLS puts a handshake failure in words, such as "certificate not trusted (unknown
// authority)".
func describeTLS(err error) string {
	var unknown x509.UnknownAuthorityError
	var name x509.HostnameError
	var invalid x509.CertificateInvalidError
	var verify *tls.CertificateVerificationError
	var alert tls.AlertError
	switch {
	case errors.As(err, &unknown):
		return "certificate not trusted (unknown authority)"
	case errors.As(err, &name):
		return "certificate not trusted (it doesn't name " + name.Host + ")"
	case errors.As(err, &invalid):
		return "certificate not trusted (" + invalid.Error() + ")"
	case errors.As(err, &verify):
		return "certificate not trusted (" + verify.Err.Error() + ")"
	case errors.As(err, &alert):
		return fmt.Sprintf("the server sent TLS alert %d", uint8(alert))
	case netio.IsTimeout(err):
		return "no TLS handshake in time"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "the server closed the connection during TLS"
	}
	return "TLS handshake failed: " + err.Error()
}

func temporary(r Reply) Mailbox {
	t := strings.ToLower(r.Text)
	for _, w := range []string{"greylist", "graylist", "grey-list", "gray-list"} {
		if strings.Contains(t, w) {
			return Greylisted
		}
	}
	return TempFailure
}
