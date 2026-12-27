package testkit

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// RcptRule is the reply to RCPT TO for one address (lowercase, without angle brackets).
type RcptRule struct {
	Address string
	Reply   string
}

// SMTPScript says how the fake server behaves. Replies are raw text without the final CRLF;
// put "\r\n" between the lines of a multi-line reply. An empty field uses its default.
type SMTPScript struct {
	Greeting    string // default "220 fake.test ESMTP ready"
	EHLO        string // default DefaultEHLO
	HELO        string // default "250 fake.test"
	Mail        string // default "250 2.1.0 Sender OK"
	Rcpt        []RcptRule
	RcptDefault string // default "550 5.1.1 No such user here"
	// StartTLS is the reply to STARTTLS. A reply starting with 220 starts a TLS handshake.
	// Offer the extension by listing it in EHLO, as EHLOStartTLS does.
	StartTLS string // default "502 5.5.1 STARTTLS not supported"
	// EHLOTLS is the reply to EHLO once the session is encrypted.
	EHLOTLS string // default "250-fake.test hello again\r\n250 8BITMIME"
	// Silent accepts the connection but never says anything.
	Silent bool
}

const (
	// DefaultEHLO is an EHLO reply without STARTTLS.
	DefaultEHLO = "250-fake.test hello\r\n250-SIZE 10240000\r\n250 8BITMIME"
	// EHLOStartTLS is an EHLO reply that offers STARTTLS.
	EHLOStartTLS = "250-fake.test hello\r\n250-SIZE 10240000\r\n250-STARTTLS\r\n250 8BITMIME"
	// SeenTLS is what the server records when its TLS handshake finished.
	SeenTLS = "(tls established)"
	// SeenTLSFailed is what the server records when its TLS handshake failed.
	SeenTLSFailed = "(tls failed)"
)

func or(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// SMTPServer is a fake SMTP server that serves connections one after another and records
// every command line it receives.
type SMTPServer struct {
	// Addr is "IP:PORT".
	Addr string

	script SMTPScript
	ln     net.Listener
	mu     sync.Mutex
	seen   []string
	done   chan struct{}
	once   sync.Once
}

// StartSMTP serves script on ip ("127.0.0.1", say) and port (0 picks one) until Seen is
// called or the test ends.
func StartSMTP(t testing.TB, ip string, port int, script SMTPScript) *SMTPServer {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	s := &SMTPServer{Addr: ln.Addr().String(), script: script, ln: ln, done: make(chan struct{})}
	go s.serve()
	t.Cleanup(func() { s.Seen() })
	return s
}

// Port is the port the server listens on.
func (s *SMTPServer) Port() int { return ln2port(s.ln) }

func ln2port(ln net.Listener) int { return ln.Addr().(*net.TCPAddr).Port }

// Seen stops the server, waits for the connection in progress, and returns the command lines
// received, in order, with SeenTLS or SeenTLSFailed after a STARTTLS that it agreed to.
func (s *SMTPServer) Seen() []string {
	s.once.Do(func() { s.ln.Close() })
	<-s.done
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.seen...)
}

func (s *SMTPServer) record(line string) {
	s.mu.Lock()
	s.seen = append(s.seen, line)
	s.mu.Unlock()
}

func (s *SMTPServer) serve() {
	defer close(s.done)
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.converse(c)
	}
}

func (s *SMTPServer) converse(c net.Conn) {
	defer func() { c.Close() }()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	sc := s.script
	if sc.Silent {
		// Hold the connection until the client gives up.
		io.Copy(io.Discard, c)
		return
	}
	say := func(reply string) bool {
		_, err := io.WriteString(c, reply+"\r\n")
		return err == nil
	}
	if !say(or(sc.Greeting, "220 fake.test ESMTP ready")) {
		return
	}
	r := bufio.NewReader(c)
	encrypted := false
	for {
		raw, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line := strings.TrimSpace(raw)
		s.record(line)
		verb, _, _ := strings.Cut(line, " ")
		verb = strings.ToUpper(verb)
		var reply string
		switch {
		case verb == "EHLO" && encrypted:
			reply = or(sc.EHLOTLS, "250-fake.test hello again\r\n250 8BITMIME")
		case verb == "EHLO":
			reply = or(sc.EHLO, DefaultEHLO)
		case verb == "HELO":
			reply = or(sc.HELO, "250 fake.test")
		case verb == "STARTTLS":
			answer := or(sc.StartTLS, "502 5.5.1 STARTTLS not supported")
			if !say(answer) {
				return
			}
			if !strings.HasPrefix(answer, "220") {
				continue
			}
			tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{pki().leaf}, MinVersion: tls.VersionTLS13})
			if err := tc.Handshake(); err != nil {
				s.record(SeenTLSFailed)
				return
			}
			s.record(SeenTLS)
			// Whatever arrived in the clear after STARTTLS is dropped with the old reader.
			c, r, encrypted = tc, bufio.NewReader(tc), true
			continue
		case strings.HasPrefix(verb, "MAIL"):
			reply = or(sc.Mail, "250 2.1.0 Sender OK")
		case strings.HasPrefix(verb, "RCPT"):
			reply = rcptReply(sc, line)
		case verb == "RSET" || verb == "NOOP":
			reply = "250 2.0.0 OK"
		case verb == "DATA":
			reply = "354 go ahead"
		case verb == "QUIT":
			say("221 2.0.0 bye")
			return
		default:
			reply = "502 5.5.2 command not recognized"
		}
		if !say(reply) {
			return
		}
	}
}

func rcptReply(sc SMTPScript, line string) string {
	open, end := strings.IndexByte(line, '<'), strings.LastIndexByte(line, '>')
	address := ""
	if open >= 0 && end > open {
		address = strings.ToLower(line[open+1 : end])
	}
	for _, r := range sc.Rcpt {
		if r.Address == address {
			return r.Reply
		}
	}
	return or(sc.RcptDefault, "550 5.1.1 No such user here")
}

// ClosedPort is a loopback port with nothing listening on it.
func ClosedPort(t testing.TB) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln2port(ln)
	ln.Close()
	return port
}
