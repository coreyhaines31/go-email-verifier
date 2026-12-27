package smtp

import (
	"bytes"
	"fmt"
	"strings"
)

const (
	// MaxLine is the longest reply line accepted; longer lines are refused as garbage.
	MaxLine = 4096
	// MaxLines is the most lines one multi-line reply may have.
	MaxLines = 128
)

// Reply is one server reply. Enhanced is the RFC 3463 status code, such as "5.1.1", or "".
// Text is every line's text joined by spaces, without the enhanced code.
type Reply struct {
	Code     int
	Enhanced string
	Text     string
}

// Summary is the reply as the server would show it, such as "550 5.1.1 no such user".
func (r Reply) Summary() string {
	s := fmt.Sprint(r.Code)
	if r.Enhanced != "" {
		s += " " + r.Enhanced
	}
	if r.Text != "" {
		s += " " + r.Text
	}
	return s
}

// BadReplyError is a reply line that isn't SMTP.
type BadReplyError struct {
	Line string
}

func (e *BadReplyError) Error() string { return "not SMTP: " + e.Line }

// Reader splits a byte stream into SMTP replies, handling multi-line replies (250-...) and
// replies split across reads.
type Reader struct {
	inbox    []byte
	code     int
	lines    []string
	enhanced string
}

// Feed adds bytes read from the server.
func (r *Reader) Feed(b []byte) { r.inbox = append(r.inbox, b...) }

// Buffered is how many fed bytes no reply has used yet.
func (r *Reader) Buffered() int { return len(r.inbox) }

// Next returns the next whole reply in what has been fed, or nil when it needs more bytes.
// Its error is a *BadReplyError.
func (r *Reader) Next() (*Reply, error) {
	for {
		nl := bytes.IndexByte(r.inbox, '\n')
		if nl < 0 {
			if len(r.inbox) > MaxLine {
				return nil, &BadReplyError{Line: fmt.Sprintf("(a line longer than %d bytes)", MaxLine)}
			}
			return nil, nil
		}
		end := nl
		if nl > 0 && r.inbox[nl-1] == '\r' {
			end = nl - 1
		}
		line := strings.ToValidUTF8(string(r.inbox[:end]), "�")
		r.inbox = r.inbox[nl+1:]
		if len(line) > MaxLine {
			return nil, &BadReplyError{Line: line[:80]}
		}
		if len(line) < 3 || !isDigit(line[0]) || !isDigit(line[1]) || !isDigit(line[2]) {
			return nil, &BadReplyError{Line: line}
		}
		code := int(line[0]-'0')*100 + int(line[1]-'0')*10 + int(line[2]-'0')
		if code < 200 || code > 599 || len(r.lines) > 0 && code != r.code {
			return nil, &BadReplyError{Line: line}
		}
		sep := byte(' ')
		if len(line) > 3 {
			sep = line[3]
		}
		if sep != ' ' && sep != '-' {
			return nil, &BadReplyError{Line: line}
		}
		text := ""
		if len(line) > 4 {
			text = strings.TrimSpace(line[4:])
		}
		enhanced, rest := splitEnhanced(text, code)
		if len(r.lines) == 0 {
			r.code, r.enhanced = code, enhanced
		}
		r.lines = append(r.lines, rest)
		if sep == '-' {
			if len(r.lines) > MaxLines {
				return nil, &BadReplyError{Line: fmt.Sprintf("(more than %d lines in one reply)", MaxLines)}
			}
			continue
		}
		reply := &Reply{Code: code, Enhanced: r.enhanced, Text: strings.TrimSpace(strings.Join(r.lines, " "))}
		r.lines, r.enhanced = nil, ""
		return reply, nil
	}
}

// splitEnhanced splits a leading RFC 3463 code like "5.1.1" off text when its class matches
// code.
func splitEnhanced(text string, code int) (string, string) {
	first, rest, _ := strings.Cut(text, " ")
	parts := strings.Split(first, ".")
	if len(parts) != 3 {
		return "", text
	}
	for _, p := range parts {
		if p == "" || len(p) > 3 {
			return "", text
		}
		for i := 0; i < len(p); i++ {
			if !isDigit(p[i]) {
				return "", text
			}
		}
	}
	if len(parts[0]) != 1 || parts[0][0] != byte('0'+code/100) {
		return "", text
	}
	return first, strings.TrimSpace(rest)
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
