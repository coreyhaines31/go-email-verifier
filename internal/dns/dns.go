// Package dns reads and writes the DNS wire format (RFC 1035), as much as an MX lookup
// needs: build a query and read the MX, A and AAAA records out of the answer section. Names
// in answers may use compression pointers; a pointer loop or a read past the end fails with
// *Malformed.
package dns

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
)

const (
	TypeA     uint16 = 1
	TypeCNAME uint16 = 5
	TypeMX    uint16 = 15
	TypeAAAA  uint16 = 28
	ClassIN   uint16 = 1

	RcodeNoError  = 0
	RcodeServFail = 2
	RcodeNXDomain = 3
	RcodeRefused  = 5

	// MaxName is the longest name on the wire (RFC 1035 section 2.3.4).
	MaxName = 255
	// MaxJumps is how many compression jumps one name may take before it counts as a loop.
	MaxJumps = 32
)

// MX is one MX record: lower Preference is tried first.
type MX struct {
	Preference uint16
	Host       string
}

// Message holds the parts of a DNS message the verifier reads. Names are lowercase without a
// trailing dot; the root name is "".
type Message struct {
	ID           uint16
	IsResponse   bool
	Truncated    bool
	Rcode        int
	QuestionName string
	QuestionType uint16
	MX           []MX
	IPv4         []netip.Addr
	IPv6         []netip.Addr
}

// Malformed means the message is cut short or doesn't follow the format. At is the byte offset
// where reading stopped.
type Malformed struct {
	At int
}

func (m *Malformed) Error() string { return fmt.Sprintf("malformed at byte %d", m.At) }

// Query builds a recursive query (RD set) for name and qtype in class IN.
func Query(id uint16, name string, qtype uint16) []byte {
	b := make([]byte, 0, 64)
	b = binary.BigEndian.AppendUint16(b, id)
	b = binary.BigEndian.AppendUint16(b, 0x0100)
	b = binary.BigEndian.AppendUint16(b, 1)
	b = append(b, 0, 0, 0, 0, 0, 0)
	b = AppendName(b, name)
	b = binary.BigEndian.AppendUint16(b, qtype)
	return binary.BigEndian.AppendUint16(b, ClassIN)
}

// AppendName writes name as length-prefixed labels and the closing zero. Empty labels, such
// as a trailing dot, are skipped. Labels must be 63 bytes or shorter.
func AppendName(b []byte, name string) []byte {
	for label := range strings.SplitSeq(name, ".") {
		if label == "" {
			continue
		}
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	return append(b, 0)
}

// Parse reads the header, the first question and every MX, A and AAAA record in the answer
// section. Other record types, such as the CNAME a resolver puts before the records it
// followed, are skipped.
func Parse(msg []byte) (*Message, error) {
	if len(msg) < 12 {
		return nil, &Malformed{At: len(msg)}
	}
	flags := binary.BigEndian.Uint16(msg[2:])
	questions := int(binary.BigEndian.Uint16(msg[4:]))
	answers := int(binary.BigEndian.Uint16(msg[6:]))
	m := &Message{
		ID:         binary.BigEndian.Uint16(msg),
		IsResponse: flags&0x8000 != 0,
		Truncated:  flags&0x0200 != 0,
		Rcode:      int(flags & 0x000f),
	}
	pos := 12
	for q := range questions {
		name, next, err := ReadName(msg, pos)
		if err != nil {
			return nil, err
		}
		if q == 0 {
			m.QuestionName = name
			if m.QuestionType, err = be16(msg, next); err != nil {
				return nil, err
			}
		}
		pos = next + 4
	}
	for range answers {
		_, next, err := ReadName(msg, pos)
		if err != nil {
			return nil, err
		}
		rtype, err := be16(msg, next)
		if err != nil {
			return nil, err
		}
		n, err := be16(msg, next+8)
		if err != nil {
			return nil, err
		}
		rdlen, rdata := int(n), next+10
		if rdata+rdlen > len(msg) {
			return nil, &Malformed{At: rdata}
		}
		switch {
		case rtype == TypeMX:
			if rdlen < 3 {
				return nil, &Malformed{At: rdata}
			}
			host, _, err := ReadName(msg, rdata+2)
			if err != nil {
				return nil, err
			}
			m.MX = append(m.MX, MX{Preference: binary.BigEndian.Uint16(msg[rdata:]), Host: host})
		case rtype == TypeA && rdlen == 4:
			m.IPv4 = append(m.IPv4, netip.AddrFrom4([4]byte(msg[rdata:rdata+4])))
		case rtype == TypeAAAA && rdlen == 16:
			m.IPv6 = append(m.IPv6, netip.AddrFrom16([16]byte(msg[rdata:rdata+16])))
		}
		pos = rdata + rdlen
	}
	return m, nil
}

// ReadName reads the name that starts at start, and returns it with the offset just past where
// it was written (after the first compression pointer, if any). The name is lowercase.
func ReadName(msg []byte, start int) (string, int, error) {
	var name []byte
	pos, end, jumps := start, -1, 0
	for {
		if pos >= len(msg) {
			return "", 0, &Malformed{At: pos}
		}
		length := int(msg[pos])
		if length == 0 {
			if end < 0 {
				end = pos + 1
			}
			break
		}
		if length&0xc0 == 0xc0 {
			if pos+1 >= len(msg) {
				return "", 0, &Malformed{At: pos}
			}
			if end < 0 {
				end = pos + 2
			}
			jumps++
			if jumps > MaxJumps {
				return "", 0, &Malformed{At: pos}
			}
			pos = (length&0x3f)<<8 | int(msg[pos+1])
			continue
		}
		// 0x40 and 0x80 are reserved label types.
		if length&0xc0 != 0 || pos+1+length > len(msg) {
			return "", 0, &Malformed{At: pos}
		}
		if len(name) > 0 {
			name = append(name, '.')
		}
		for i := pos + 1; i < pos+1+length; i++ {
			c := msg[i]
			if c < 0x21 || c > 0x7e {
				return "", 0, &Malformed{At: i}
			}
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			name = append(name, c)
		}
		if len(name)+1 > MaxName {
			return "", 0, &Malformed{At: pos}
		}
		pos += 1 + length
	}
	return string(name), end, nil
}

func be16(msg []byte, at int) (uint16, error) {
	if at+2 > len(msg) {
		return 0, &Malformed{At: at}
	}
	return binary.BigEndian.Uint16(msg[at:]), nil
}
