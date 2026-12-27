// Package resolver is a stub DNS resolver that asks one recursive nameserver over UDP,
// retries on silence, and repeats the question over TCP when the answer comes back
// truncated. MailRoute turns the answers into where mail for a domain goes.
package resolver

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/coreyhaines31/go-email-verifier/internal/dns"
	"github.com/coreyhaines31/go-email-verifier/internal/netio"
)

// Options says which nameserver to ask and how patiently.
type Options struct {
	// Server is "IP:PORT".
	Server string
	// Timeout is per attempt.
	Timeout  time.Duration
	Attempts int
}

// FailureKind says what kind of lookup failure happened.
type FailureKind int

const (
	Timeout FailureKind = iota + 1
	Network
	BadReply
	ServerFailure
)

// Failure is why a lookup has no answer. None of these says the domain doesn't exist; that's
// RouteNoDomain.
type Failure struct {
	Kind   FailureKind
	Detail string
	// Rcode is set for ServerFailure.
	Rcode int
}

func (f *Failure) Error() string {
	switch f.Kind {
	case Timeout:
		return "the nameserver didn't answer in time"
	case Network:
		return "couldn't reach the nameserver: " + f.Detail
	case BadReply:
		return "the nameserver's answer was unreadable: " + f.Detail
	}
	name := fmt.Sprintf("rcode %d", f.Rcode)
	switch f.Rcode {
	case dns.RcodeServFail:
		name = "SERVFAIL"
	case dns.RcodeRefused:
		name = "REFUSED"
	}
	return "the nameserver couldn't answer (" + name + ")"
}

// RouteKind says where mail for a domain goes.
type RouteKind int

const (
	// RouteMX means MX records name the servers, lowest preference first.
	RouteMX RouteKind = iota + 1
	// RouteImplicit means no MX records, but the domain has an address, so it is its own mail
	// server (RFC 5321 section 5.1).
	RouteImplicit
	// RouteNullMX means the domain publishes a null MX: it accepts no mail (RFC 7505).
	RouteNullMX
	// RouteNoDomain means the domain doesn't exist (NXDOMAIN).
	RouteNoDomain
	// RouteNoMailHosts means the domain exists but has no MX records and no address.
	RouteNoMailHosts
)

// Route is where mail for a domain goes. Records is set for RouteMX.
type Route struct {
	Kind    RouteKind
	Records []dns.MX
}

// NameserverOf finds the first IPv4 nameserver in resolv.conf text, on port 53.
func NameserverOf(conf string) (string, bool) {
	for line := range strings.Lines(conf) {
		words := strings.Fields(line)
		if len(words) >= 2 && words[0] == "nameserver" {
			if ip, err := netip.ParseAddr(words[1]); err == nil && ip.Is4() {
				return netip.AddrPortFrom(ip, 53).String(), true
			}
		}
	}
	return "", false
}

// SystemNameserver is the system's nameserver from /etc/resolv.conf.
func SystemNameserver() (string, bool) {
	conf, _ := os.ReadFile("/etc/resolv.conf")
	return NameserverOf(string(conf))
}

// Lookup asks for name's qtype records. It succeeds with the message for NOERROR and NXDOMAIN;
// other response codes fail with ServerFailure. Its error is a *Failure.
func Lookup(opts Options, name string, qtype uint16) (*dns.Message, error) {
	var idb [2]byte
	rand.Read(idb[:])
	id := binary.BigEndian.Uint16(idb[:])
	query := dns.Query(id, name, qtype)
	reply, err := udpExchange(opts, query, id)
	if err != nil {
		return nil, err
	}
	m, err := parseReply(reply, id)
	if err != nil {
		return nil, err
	}
	if m.Truncated {
		full, err := tcpExchange(opts, query)
		if err != nil {
			return nil, err
		}
		if m, err = parseReply(full, id); err != nil {
			return nil, err
		}
	}
	if m.Rcode != dns.RcodeNoError && m.Rcode != dns.RcodeNXDomain {
		return nil, &Failure{Kind: ServerFailure, Rcode: m.Rcode}
	}
	return m, nil
}

// MailRoute finds where mail for domain goes. Its error is a *Failure.
func MailRoute(opts Options, domain string) (Route, error) {
	m, err := Lookup(opts, domain, dns.TypeMX)
	if err != nil {
		return Route{}, err
	}
	if m.Rcode == dns.RcodeNXDomain {
		return Route{Kind: RouteNoDomain}, nil
	}
	if len(m.MX) > 0 {
		if len(m.MX) == 1 && m.MX[0].Host == "" {
			return Route{Kind: RouteNullMX}, nil
		}
		var records []dns.MX
		for _, r := range m.MX {
			if r.Host != "" {
				records = append(records, r)
			}
		}
		// Stable, so servers with equal preference keep the nameserver's order.
		slices.SortStableFunc(records, func(a, b dns.MX) int { return int(a.Preference) - int(b.Preference) })
		return Route{Kind: RouteMX, Records: records}, nil
	}
	addrs, err := Addresses(opts, domain)
	if err != nil {
		return Route{}, err
	}
	if len(addrs) > 0 {
		return Route{Kind: RouteImplicit}, nil
	}
	return Route{Kind: RouteNoMailHosts}, nil
}

// Addresses lists host's IPv4 addresses, then its IPv6 addresses. Its error is a *Failure.
func Addresses(opts Options, host string) ([]netip.Addr, error) {
	a, err := Lookup(opts, host, dns.TypeA)
	if err != nil {
		return nil, err
	}
	out := slices.Clone(a.IPv4)
	if a.Rcode == dns.RcodeNXDomain {
		return out, nil
	}
	aaaa, err := Lookup(opts, host, dns.TypeAAAA)
	if err != nil {
		return nil, err
	}
	return append(out, aaaa.IPv6...), nil
}

func parseReply(b []byte, id uint16) (*dns.Message, error) {
	m, err := dns.Parse(b)
	if err != nil {
		return nil, &Failure{Kind: BadReply, Detail: err.Error()}
	}
	if !m.IsResponse || m.ID != id {
		return nil, &Failure{Kind: BadReply, Detail: "the reply doesn't match the question"}
	}
	return m, nil
}

// udpExchange sends query and waits for a datagram with the same ID. The socket is connected,
// so the kernel drops datagrams from other addresses; stray IDs are dropped here.
func udpExchange(opts Options, query []byte, id uint16) ([]byte, error) {
	c, err := net.Dial("udp", opts.Server)
	if err != nil {
		return nil, network(err)
	}
	defer c.Close()
	buf := make([]byte, 4096)
	for range max(opts.Attempts, 1) {
		if _, err := c.Write(query); err != nil {
			return nil, network(err)
		}
		c.SetReadDeadline(time.Now().Add(opts.Timeout))
		for range 16 {
			n, err := c.Read(buf)
			if netio.IsTimeout(err) {
				break
			}
			if err != nil {
				return nil, network(err)
			}
			if n >= 2 && binary.BigEndian.Uint16(buf) == id {
				return slices.Clone(buf[:n]), nil
			}
		}
	}
	return nil, &Failure{Kind: Timeout}
}

// tcpExchange sends query over TCP with its two-byte length prefix and reads one framed reply.
func tcpExchange(opts Options, query []byte) ([]byte, error) {
	c, err := net.DialTimeout("tcp", opts.Server, opts.Timeout)
	if err != nil {
		return nil, network(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(opts.Timeout))
	if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)); err != nil {
		return nil, network(err)
	}
	var size [2]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		return nil, tcpReadFailure(err)
	}
	reply := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(c, reply); err != nil {
		return nil, tcpReadFailure(err)
	}
	return reply, nil
}

func tcpReadFailure(err error) error {
	switch {
	case netio.IsTimeout(err):
		return &Failure{Kind: Timeout}
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return &Failure{Kind: BadReply, Detail: "the TCP answer ended early"}
	}
	return network(err)
}

func network(err error) error {
	if netio.IsTimeout(err) {
		return &Failure{Kind: Timeout}
	}
	return &Failure{Kind: Network, Detail: netio.Describe(err)}
}
