// Package testkit has fakes for tests: a nameserver, a scripted SMTP server and a throwaway
// TLS certificate. Everything listens on loopback and nothing reaches the internet.
package testkit

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coreyhaines31/go-email-verifier/internal/dns"
)

// RR is one record the fake nameserver gives. Name is lowercase.
type RR struct {
	Name  string
	Type  uint16
	RData []byte
}

// Zone is what the fake nameserver knows. A name in NXDomain, ServFail or Silent gets that
// treatment for every type; a name in Truncate gets an empty TC=1 answer over UDP and its
// records over TCP.
type Zone struct {
	Records  []RR
	NXDomain []string
	ServFail []string
	Silent   []string
	Truncate []string
}

// MX is an MX record. An empty host makes a null MX.
func MX(name string, preference uint16, host string) RR {
	b := binary.BigEndian.AppendUint16(nil, preference)
	return RR{Name: name, Type: dns.TypeMX, RData: dns.AppendName(b, host)}
}

// A is an A record.
func A(name, ip string) RR {
	a := netip.MustParseAddr(ip).As4()
	return RR{Name: name, Type: dns.TypeA, RData: a[:]}
}

// AAAA is an AAAA record.
func AAAA(name, ip string) RR {
	a := netip.MustParseAddr(ip).As16()
	return RR{Name: name, Type: dns.TypeAAAA, RData: a[:]}
}

// Answer is the reply to query from z, or nil when the name is silent or the query unreadable.
func (z *Zone) Answer(query []byte, overTCP bool) []byte {
	q, err := dns.Parse(query)
	if err != nil {
		return nil
	}
	name := q.QuestionName
	if slices.Contains(z.Silent, name) {
		return nil
	}
	var rcode uint16
	switch {
	case slices.Contains(z.NXDomain, name):
		rcode = dns.RcodeNXDomain
	case slices.Contains(z.ServFail, name):
		rcode = dns.RcodeServFail
	}
	tc := !overTCP && slices.Contains(z.Truncate, name)
	var answers []RR
	if rcode == 0 && !tc {
		for _, rr := range z.Records {
			if rr.Name == name && rr.Type == q.QuestionType {
				answers = append(answers, rr)
			}
		}
	}
	flags := 0x8180 | rcode
	if tc {
		flags |= 0x0200
	}
	b := binary.BigEndian.AppendUint16(nil, q.ID)
	b = binary.BigEndian.AppendUint16(b, flags)
	b = binary.BigEndian.AppendUint16(b, 1)
	b = binary.BigEndian.AppendUint16(b, uint16(len(answers)))
	b = append(b, 0, 0, 0, 0)
	b = dns.AppendName(b, name)
	b = binary.BigEndian.AppendUint16(b, q.QuestionType)
	b = binary.BigEndian.AppendUint16(b, dns.ClassIN)
	for _, rr := range answers {
		b = dns.AppendName(b, rr.Name)
		b = binary.BigEndian.AppendUint16(b, rr.Type)
		b = binary.BigEndian.AppendUint16(b, dns.ClassIN)
		b = binary.BigEndian.AppendUint32(b, 60)
		b = binary.BigEndian.AppendUint16(b, uint16(len(rr.RData)))
		b = append(b, rr.RData...)
	}
	return b
}

// DNSServer is a fake nameserver on a loopback port, over UDP and TCP on the same port.
type DNSServer struct {
	// Addr is "127.0.0.1:PORT".
	Addr string

	zone       Zone
	udp        net.PacketConn
	tcp        net.Listener
	tcpQueries atomic.Int32
	wg         sync.WaitGroup
}

// StartDNS serves zone until the test ends.
func StartDNS(t testing.TB, zone Zone) *DNSServer {
	t.Helper()
	s := &DNSServer{zone: zone}
	// The TCP port must match the UDP one, which another process could hold; try a few.
	for range 20 {
		udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		tcp, err := net.Listen("tcp4", udp.LocalAddr().String())
		if err != nil {
			udp.Close()
			continue
		}
		s.udp, s.tcp, s.Addr = udp, tcp, udp.LocalAddr().String()
		break
	}
	if s.udp == nil {
		t.Fatal("no loopback port free for both UDP and TCP")
	}
	s.wg.Add(2)
	go s.serveUDP()
	go s.serveTCP()
	t.Cleanup(s.Close)
	return s
}

// Port is the port the server listens on.
func (s *DNSServer) Port() int {
	_, p, _ := net.SplitHostPort(s.Addr)
	n, _ := strconv.Atoi(p)
	return n
}

// TCPQueries is how many queries the server answered over TCP.
func (s *DNSServer) TCPQueries() int { return int(s.tcpQueries.Load()) }

// Close stops the server and waits for it.
func (s *DNSServer) Close() {
	s.udp.Close()
	s.tcp.Close()
	s.wg.Wait()
}

func (s *DNSServer) serveUDP() {
	defer s.wg.Done()
	buf := make([]byte, 1500)
	for {
		n, from, err := s.udp.ReadFrom(buf)
		if err != nil {
			return
		}
		if reply := s.zone.Answer(buf[:n], false); reply != nil {
			s.udp.WriteTo(reply, from)
		}
	}
}

func (s *DNSServer) serveTCP() {
	defer s.wg.Done()
	for {
		c, err := s.tcp.Accept()
		if err != nil {
			return
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		var size [2]byte
		if _, err := io.ReadFull(c, size[:]); err == nil {
			query := make([]byte, binary.BigEndian.Uint16(size[:]))
			if _, err := io.ReadFull(c, query); err == nil {
				if reply := s.zone.Answer(query, true); reply != nil {
					c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...))
					s.tcpQueries.Add(1)
				}
			}
		}
		c.Close()
	}
}
