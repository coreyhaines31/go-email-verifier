// Package render writes reports as readable text or as JSON.
package render

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/coreyhaines31/go-email-verifier/internal/verify"
)

// Text writes a report as indented lines under the address, ending with a newline.
func Text(r verify.Report) string {
	var b strings.Builder
	b.WriteString(r.Address + "\n")
	row := func(label, value string) { fmt.Fprintf(&b, "  %-12s %s\n", label, value) }
	rows := func(label string, values []string) {
		for i, v := range values {
			if i > 0 {
				label = ""
			}
			row(label, v)
		}
	}
	row("verdict", strings.ToUpper(string(r.Verdict)))
	row("reason", r.Reason)
	if r.Syntax.Valid {
		row("syntax", "valid")
	} else {
		row("syntax", "invalid: "+r.Syntax.Reason)
	}
	row("domain", domainLine(r.Domain))
	var servers []string
	for _, m := range r.Domain.MailServers {
		line := fmt.Sprintf("%d %s", m.Preference, m.Host)
		if len(m.Addresses) > 0 {
			line += "  " + strings.Join(m.Addresses, ", ")
		}
		servers = append(servers, line)
	}
	rows("mail servers", servers)
	if r.Disposable.Disposable {
		row("disposable", "yes (matches "+r.Disposable.Matched+")")
	} else {
		row("disposable", "no")
	}
	row("mailbox", mailboxLine(r.SMTP))
	row("catch-all", catchAllLine(string(r.SMTP.CatchAll)))
	row("tls", tlsLine(string(r.SMTP.TLS)))
	var attempts []string
	for _, a := range r.SMTP.Attempts {
		at := a.Host
		if a.IP != "" {
			at += " (" + a.IP + ")"
		}
		attempts = append(attempts, at+": "+a.Outcome)
	}
	rows("attempts", attempts)
	return b.String()
}

// JSON writes one report as an object and several as an array, indented, with a final newline.
func JSON(reports []verify.Report) []byte {
	var v any = reports
	if len(reports) == 1 {
		v = reports[0]
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	// Replies quote addresses in angle brackets; keep them readable.
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	enc.Encode(v)
	return b.Bytes()
}

func domainLine(d verify.DomainReport) string {
	var base string
	switch d.Status {
	case "ok":
		base = "exists; mail servers from MX records"
		if d.MXSource == "implicit" {
			base = "exists; no MX records, so its own address takes mail"
		}
	case "not_found":
		base = "doesn't exist (NXDOMAIN)"
	case "null_mx":
		base = "accepts no mail (null MX)"
	case "no_mail_servers":
		base = "exists but has no mail servers"
	case "dns_error":
		base = "lookup failed"
	default:
		base = "not checked"
	}
	if d.Error != "" {
		return base + " (" + d.Error + ")"
	}
	return base
}

func mailboxLine(m verify.SMTPReport) string {
	if m.Mailbox == "skipped" {
		return "not checked"
	}
	state := strings.ReplaceAll(string(m.Mailbox), "_", " ")
	switch {
	case m.Reply == "":
		return state
	case m.Server == "":
		return state + ": " + m.Reply
	}
	return state + " by " + m.Server + ": " + m.Reply
}

func tlsLine(t string) string {
	switch t {
	case "encrypted":
		return "STARTTLS (TLS 1.3, certificate verified)"
	case "not_offered":
		return "not offered by the server; checked without encryption"
	case "refused":
		return "the server refused STARTTLS; checked without encryption"
	case "failed":
		return "STARTTLS failed (see attempts); checked without encryption"
	}
	return "not checked"
}

func catchAllLine(c string) string {
	switch c {
	case "yes":
		return "yes (the server accepts any address)"
	case "not_checked":
		return "not checked"
	}
	return c
}
