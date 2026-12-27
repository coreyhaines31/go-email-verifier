// Package cli is the email-verifier command: it reads the command line, checks each address
// and prints the reports.
package cli

import (
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/coreyhaines31/go-email-verifier/internal/address"
	"github.com/coreyhaines31/go-email-verifier/internal/disposable"
	"github.com/coreyhaines31/go-email-verifier/internal/render"
	"github.com/coreyhaines31/go-email-verifier/internal/resolver"
	"github.com/coreyhaines31/go-email-verifier/internal/smtp"
	"github.com/coreyhaines31/go-email-verifier/internal/verify"
)

const Version = "0.1.0"

// DefaultHelo is the EHLO name when --helo isn't given and the machine's hostname isn't a
// fully qualified name. .local is reserved for local networks (RFC 6762), so it never names
// someone's domain.
const DefaultHelo = "verifier.local"

// ExitUsage is the exit status for a command line that can't be run.
const ExitUsage = 64

const help = `email-verifier: check whether email addresses can receive mail

Usage: email-verifier [options] ADDRESS...

Checks each address's syntax, its domain and mail servers (MX), whether the domain
is a known disposable-email domain, and whether its mail server accepts the mailbox
(an SMTP RCPT TO probe that never sends a message). When the mail server offers
STARTTLS, the probe switches to TLS before asking about the mailbox.

Options:
  --json              Print JSON instead of text (an object, or an array for several addresses)
  --no-smtp           Skip the SMTP probe: syntax, DNS and disposable checks only
  --no-catch-all      Skip the random-address catch-all check
  --dns-server IP     Nameserver to ask, as IP or IP:PORT (default: /etc/resolv.conf)
  --helo NAME         Name to give in EHLO (default: this machine's hostname when it's a
                      fully qualified name, else verifier.local). Use a host name you control.
  --from ADDRESS      MAIL FROM address (default: the null sender <>)
  --smtp-port PORT    SMTP port to probe (default: 25)
  --timeout SECONDS   Time limit for each network step (default: 10)
  -h, --help          Show this help
  --version           Show the version

Exit status: 0 when every address is deliverable, 1 when any is undeliverable,
2 otherwise (risky or unknown), 64 for a usage error.
`

// Config is what the command line asked for.
type Config struct {
	Addresses []string
	JSON      bool
	ProbeSMTP bool
	CatchAll  bool
	// DNSServer is "IP:PORT", or "" for the system's nameserver.
	DNSServer string
	// Helo is the --helo value, or "" for the machine's name.
	Helo     string
	MailFrom string
	SMTPPort int
	Timeout  time.Duration
	Help     bool
	Version  bool
}

// UsageError is a command line that can't be run, and why.
type UsageError struct {
	Message string
}

func (e *UsageError) Error() string { return e.Message }

func usage(format string, args ...any) error {
	return &UsageError{Message: fmt.Sprintf(format, args...)}
}

// ParseArgs reads options and addresses. Options take their value as the next argument or
// after =; -- ends the options. Its error is a *UsageError.
func ParseArgs(args []string) (Config, error) {
	cfg := Config{ProbeSMTP: true, CatchAll: true, SMTPPort: 25, Timeout: 10 * time.Second}
	optionsDone := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if optionsDone || !strings.HasPrefix(arg, "-") || arg == "-" {
			cfg.Addresses = append(cfg.Addresses, arg)
			continue
		}
		if arg == "--" {
			optionsDone = true
			continue
		}
		name, inline, hasInline := strings.Cut(arg, "=")
		switch name {
		case "-h", "--help":
			cfg.Help = true
		case "--version":
			cfg.Version = true
		case "--json":
			cfg.JSON = true
		case "--no-smtp":
			cfg.ProbeSMTP = false
		case "--no-catch-all":
			cfg.CatchAll = false
		case "--dns-server", "--helo", "--from", "--smtp-port", "--timeout":
			value := inline
			if !hasInline {
				if i+1 >= len(args) {
					return cfg, usage("%s needs a value", name)
				}
				i++
				value = args[i]
			}
			if err := cfg.set(name, value); err != nil {
				return cfg, err
			}
		default:
			return cfg, usage("unknown option %s", name)
		}
	}
	return cfg, nil
}

func (cfg *Config) set(name, value string) error {
	switch name {
	case "--dns-server":
		if ap, err := netip.ParseAddrPort(value); err == nil {
			cfg.DNSServer = ap.String()
		} else if ip, err := netip.ParseAddr(value); err == nil {
			cfg.DNSServer = netip.AddrPortFrom(ip, 53).String()
		} else {
			return usage("--dns-server needs an IP address, like 1.1.1.1 or 127.0.0.1:5353")
		}
	case "--helo":
		if !isHostName(value) {
			return usage("--helo needs a host name like mail.example.com")
		}
		cfg.Helo = value
	case "--from":
		cfg.MailFrom = ""
		if value != "" {
			p, err := address.Parse(value)
			if err != nil {
				return usage("--from isn't a valid address: %v", err)
			}
			cfg.MailFrom = p.Local + "@" + p.Domain
		}
	case "--smtp-port":
		n, err := strconv.ParseUint(value, 10, 64)
		if err != nil || n == 0 || n > 65535 {
			return usage("--smtp-port needs a number from 1 to 65535")
		}
		cfg.SMTPPort = int(n)
	case "--timeout":
		n, err := strconv.ParseUint(value, 10, 64)
		if err != nil || n == 0 || n > 300 {
			return usage("--timeout needs a number of seconds from 1 to 300")
		}
		cfg.Timeout = time.Duration(n) * time.Second
	}
	return nil
}

// defaultHelo is the name to give in EHLO when --helo isn't given: hostname when it's a fully
// qualified name other than localhost, else DefaultHelo.
func defaultHelo(hostname string) string {
	host := strings.ToLower(strings.TrimSpace(hostname))
	fqdn := isHostName(host) && strings.Contains(host, ".") && !strings.HasPrefix(host, ".") && !strings.HasSuffix(host, ".")
	if !fqdn || host == "localhost" || strings.HasPrefix(host, "localhost.") {
		return DefaultHelo
	}
	return host
}

// isHostName allows letters, digits, hyphens and dots only, so the value can't break an SMTP
// command line.
func isHostName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

// ExitStatus is 0 when every verdict is deliverable, 1 when any is undeliverable, else 2.
func ExitStatus(verdicts []verify.Verdict) int {
	allDeliverable := true
	for _, v := range verdicts {
		if v == verify.Undeliverable {
			return 1
		}
		if v != verify.Deliverable {
			allDeliverable = false
		}
	}
	if allDeliverable {
		return 0
	}
	return 2
}

// Run runs the command with args (without the program name) and returns its exit status.
func Run(args []string, stdout, stderr io.Writer) int {
	fail := func(msg string) int {
		fmt.Fprintf(stderr, "email-verifier: %s\nRun 'email-verifier --help' for usage.\n", msg)
		return ExitUsage
	}
	cfg, err := ParseArgs(args)
	if err != nil {
		return fail(err.Error())
	}
	if cfg.Help {
		io.WriteString(stdout, help)
		return 0
	}
	if cfg.Version {
		fmt.Fprintf(stdout, "email-verifier %s (%d disposable domains bundled)\n", Version, disposable.Count())
		return 0
	}
	if len(cfg.Addresses) == 0 {
		return fail("give at least one address")
	}
	server := cfg.DNSServer
	if server == "" {
		var ok bool
		if server, ok = resolver.SystemNameserver(); !ok {
			fmt.Fprintln(stderr, "email-verifier: no IPv4 nameserver in /etc/resolv.conf; pass --dns-server")
			return ExitUsage
		}
	}
	helo := cfg.Helo
	if helo == "" {
		hostname, _ := os.Hostname()
		helo = defaultHelo(hostname)
	}
	opts := verify.Options{
		DNS: resolver.Options{Server: server, Timeout: min(cfg.Timeout, 5*time.Second), Attempts: 2},
		SMTP: smtp.Options{
			Port:          cfg.SMTPPort,
			Helo:          helo,
			MailFrom:      cfg.MailFrom,
			Timeout:       cfg.Timeout,
			CheckCatchAll: cfg.CatchAll,
		},
		ProbeSMTP: cfg.ProbeSMTP,
	}
	var reports []verify.Report
	var verdicts []verify.Verdict
	for i, a := range cfg.Addresses {
		r := verify.Check(opts, a, verify.RandomDecoy())
		verdicts = append(verdicts, r.Verdict)
		reports = append(reports, r)
		if !cfg.JSON {
			if i > 0 {
				io.WriteString(stdout, "\n")
			}
			io.WriteString(stdout, render.Text(r))
		}
	}
	if cfg.JSON {
		stdout.Write(render.JSON(reports))
	}
	return ExitStatus(verdicts)
}
