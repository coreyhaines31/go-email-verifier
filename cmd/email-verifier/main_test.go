package main

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestMain lets the smoke tests run this test binary as the real command, so they cover main
// and its exit status without building anything else.
func TestMain(m *testing.M) {
	if os.Getenv("EMAIL_VERIFIER_RUN_MAIN") == "1" {
		main()
		return
	}
	os.Exit(m.Run())
}

// The nameserver is a closed loopback port, so nothing leaves the machine.
const deadDNS = "127.0.0.1:9"

func TestSmoke(t *testing.T) {
	cases := []struct {
		name     string
		wantExit int
		wantText string
		args     []string
	}{
		{"help", 0, "Usage: email-verifier [options] ADDRESS...", []string{"--help"}},
		{"help names the default EHLO name", 0, "else verifier.local", []string{"--help"}},
		{"version names the bundled list", 0, "disposable domains bundled", []string{"--version"}},
		{"no addresses is a usage error", 64, "give at least one address", []string{"--json"}},
		{"unknown option is a usage error", 64, "unknown option --frobnicate", []string{"--frobnicate", "a@example.com"}},
		{"header injection in --helo is refused", 64, "--helo needs a host name", []string{"--helo", "a b", "a@example.com"}},
		{"bad syntax is undeliverable in JSON", 1, `"verdict": "undeliverable"`, []string{"--json", "--dns-server", deadDNS, "no-at-sign.example.com"}},
		{"bad syntax reason in text", 1, "invalid: the address has no @", []string{"--dns-server", deadDNS, "no-at-sign.example.com"}},
		{"an unreachable nameserver is unknown", 2, `"status": "dns_error"`, []string{"--json", "--timeout", "1", "--dns-server", deadDNS, "someone@example.com"}},
		{"several addresses print a JSON array", 1, `"address": "b@"`, []string{"--json", "--dns-server", deadDNS, "a@@x", "b@"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], c.args...)
			cmd.Env = append(os.Environ(), "EMAIL_VERIFIER_RUN_MAIN=1")
			out, err := cmd.CombinedOutput()
			code := 0
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				code = exit.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			if code != c.wantExit {
				t.Errorf("exit %d, want %d\n%s", code, c.wantExit, out)
			}
			if !strings.Contains(string(out), c.wantText) {
				t.Errorf("output lacks %q:\n%s", c.wantText, out)
			}
		})
	}
}
