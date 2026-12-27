package dns

import (
	"bytes"
	"errors"
	"testing"
)

func malformedAt(t *testing.T, msg []byte) int {
	t.Helper()
	_, err := Parse(msg)
	var m *Malformed
	if !errors.As(err, &m) {
		t.Fatalf("Parse succeeded or failed oddly: %v", err)
	}
	return m.At
}

func TestQueryBytesForAnMXLookup(t *testing.T) {
	want := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		1, 'a', 2, 'b', 'c', 0,
		0x00, 0x0f, 0x00, 0x01,
	}
	if got := Query(0x1234, "a.bc", TypeMX); !bytes.Equal(got, want) {
		t.Fatalf("got % x", got)
	}
}

func TestTrailingDotDoesNotAddAnEmptyLabel(t *testing.T) {
	if !bytes.Equal(Query(1, "a.bc.", TypeA), Query(1, "a.bc", TypeA)) {
		t.Fatal("trailing dot changed the query")
	}
}

// mxResponse answers "MX example.com" with two answers. The first answer's owner is a pointer
// to the question name (offset 12); its exchange is "mx1" plus a pointer to "example.com". The
// second exchange is written in full, in capitals.
func mxResponse() []byte {
	return []byte{
		0xbe, 0xef, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
		// question at 12: example.com MX IN
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0x00, 0x0f, 0x00, 0x01,
		// answer 1: owner -> 12, MX IN, ttl 300, rdlength 8, preference 20, "mx1" -> 12
		0xc0, 0x0c, 0x00, 0x0f, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x08,
		0x00, 0x14, 3, 'm', 'x', '1', 0xc0, 0x0c,
		// answer 2: owner -> 12, MX IN, ttl 300, rdlength 19, preference 10, "MX0.EXAMPLE.NET"
		0xc0, 0x0c, 0x00, 0x0f, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x13,
		0x00, 0x0a, 3, 'M', 'X', '0', 7, 'E', 'X', 'A', 'M', 'P', 'L', 'E', 3, 'N', 'E', 'T', 0,
	}
}

func TestReadsMXAnswersThroughCompressionPointers(t *testing.T) {
	m, err := Parse(mxResponse())
	if err != nil {
		t.Fatal(err)
	}
	if m.ID != 0xbeef || !m.IsResponse || m.Truncated || m.Rcode != RcodeNoError {
		t.Fatalf("header: %+v", m)
	}
	if m.QuestionName != "example.com" || m.QuestionType != TypeMX {
		t.Fatalf("question: %q %d", m.QuestionName, m.QuestionType)
	}
	want := []MX{{20, "mx1.example.com"}, {10, "mx0.example.net"}}
	if len(m.MX) != 2 || m.MX[0] != want[0] || m.MX[1] != want[1] {
		t.Fatalf("MX = %+v", m.MX)
	}
}

func TestReadsAAndAAAAAnswersAndSkipsOthers(t *testing.T) {
	msg := []byte{
		0x00, 0x07, 0x81, 0x80, 0x00, 0x01, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00,
		2, 'm', 'x', 1, 'x', 0, 0x00, 0x01, 0x00, 0x01,
		// CNAME (skipped): owner -> 12, rdlength 2, pointer -> 12
		0xc0, 0x0c, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x02, 0xc0, 0x0c,
		// A 192.0.2.7
		0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 192, 0, 2, 7,
		// AAAA 2001:db8::1
		0xc0, 0x0c, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x10,
		0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
	}
	m, err := Parse(msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.MX) != 0 || len(m.IPv4) != 1 || len(m.IPv6) != 1 {
		t.Fatalf("got %+v", m)
	}
	if m.IPv4[0].String() != "192.0.2.7" || m.IPv6[0].String() != "2001:db8::1" {
		t.Fatalf("addresses %v %v", m.IPv4, m.IPv6)
	}
}

func TestReadsTheTCBitAndTheResponseCode(t *testing.T) {
	m, err := Parse([]byte{0x00, 0x01, 0x83, 0x83, 0, 0, 0, 0, 0, 0, 0, 0})
	if err != nil {
		t.Fatal(err)
	}
	if !m.Truncated || m.Rcode != RcodeNXDomain {
		t.Fatalf("got %+v", m)
	}
}

func TestNullMXRootExchangeReadsAsAnEmptyName(t *testing.T) {
	msg := []byte{
		0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
		1, 'n', 2, 'i', 'l', 0, 0x00, 0x0f, 0x00, 0x01,
		0xc0, 0x0c, 0x00, 0x0f, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x03, 0x00, 0x00, 0x00,
	}
	m, err := Parse(msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.MX) != 1 || m.MX[0] != (MX{0, ""}) {
		t.Fatalf("MX = %+v", m.MX)
	}
}

func TestPointerLoopFailsInsteadOfSpinning(t *testing.T) {
	// The question name at 12 points at itself.
	msg := []byte{0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0x00, 0x0f, 0x00, 0x01}
	if at := malformedAt(t, msg); at != 12 {
		t.Fatalf("at %d", at)
	}
}

func TestCutShortMessagesFailWithWhereTheyStopped(t *testing.T) {
	full := mxResponse()
	cases := []struct {
		cut  int
		want int
	}{
		{11, 11},
		{len(full) - 3, 61}, // inside the second answer's rdata
		{16, 12},            // inside the question name
	}
	for _, c := range cases {
		if at := malformedAt(t, full[:c.cut]); at != c.want {
			t.Errorf("cut at %d: malformed at %d, want %d", c.cut, at, c.want)
		}
	}
}

func TestReservedLabelTypesAndControlBytesAreRefused(t *testing.T) {
	reserved := []byte{0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0x41, 'a', 0}
	if at := malformedAt(t, reserved); at != 12 {
		t.Errorf("reserved: at %d", at)
	}
	control := []byte{0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 2, 'a', '\n', 0}
	if at := malformedAt(t, control); at != 14 {
		t.Errorf("control: at %d", at)
	}
}
