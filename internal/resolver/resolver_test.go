package resolver

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/coreyhaines31/go-email-verifier/internal/testkit"
)

func optsFor(s *testkit.DNSServer, timeout time.Duration) Options {
	return Options{Server: s.Addr, Timeout: timeout, Attempts: 2}
}

func routeWith(t *testing.T, zone testkit.Zone, domain string, timeout time.Duration) (Route, error) {
	t.Helper()
	return MailRoute(optsFor(testkit.StartDNS(t, zone), timeout), domain)
}

func hosts(r Route) []string {
	var out []string
	for _, m := range r.Records {
		out = append(out, fmt.Sprintf("%d %s", m.Preference, m.Host))
	}
	return out
}

func mustRoute(t *testing.T, zone testkit.Zone, domain string) Route {
	t.Helper()
	r, err := routeWith(t, zone, domain, 2*time.Second)
	if err != nil {
		t.Fatalf("MailRoute(%q): %v", domain, err)
	}
	return r
}

func TestReadsTheFirstIPv4NameserverFromResolvConf(t *testing.T) {
	conf := "# generated\nsearch corp.example\nnameserver fe80::1\nnameserver   10.0.0.53\nnameserver 10.0.0.54\n"
	if got, ok := NameserverOf(conf); !ok || got != "10.0.0.53:53" {
		t.Fatalf("got %q, %v", got, ok)
	}
	if _, ok := NameserverOf("search x\n"); ok {
		t.Fatal("found a nameserver in a file without one")
	}
}

func TestMXRecordsComeBackLowestPreferenceFirstTiesInServerOrder(t *testing.T) {
	zone := testkit.Zone{Records: []testkit.RR{
		testkit.MX("example.test", 20, "b.example.test"),
		testkit.MX("example.test", 10, "a.example.test"),
		testkit.MX("example.test", 20, "c.example.test"),
	}}
	r := mustRoute(t, zone, "example.test")
	want := []string{"10 a.example.test", "20 b.example.test", "20 c.example.test"}
	if r.Kind != RouteMX || !slices.Equal(hosts(r), want) {
		t.Fatalf("got %v %v", r.Kind, hosts(r))
	}
}

func TestNXDOMAINMeansTheDomainDoesNotExist(t *testing.T) {
	if r := mustRoute(t, testkit.Zone{NXDomain: []string{"nope.test"}}, "nope.test"); r.Kind != RouteNoDomain {
		t.Fatalf("kind %v", r.Kind)
	}
}

func TestANullMXMeansTheDomainTakesNoMail(t *testing.T) {
	zone := testkit.Zone{Records: []testkit.RR{testkit.MX("nomail.test", 0, "")}}
	if r := mustRoute(t, zone, "nomail.test"); r.Kind != RouteNullMX {
		t.Fatalf("kind %v", r.Kind)
	}
}

func TestNoMXButAnAddressMakesTheDomainItsOwnMailServer(t *testing.T) {
	zone := testkit.Zone{Records: []testkit.RR{testkit.AAAA("bare.test", "2001:db8::25")}}
	if r := mustRoute(t, zone, "bare.test"); r.Kind != RouteImplicit {
		t.Fatalf("kind %v", r.Kind)
	}
}

func TestNoMXAndNoAddressMeansNoMailHosts(t *testing.T) {
	if r := mustRoute(t, testkit.Zone{}, "empty.test"); r.Kind != RouteNoMailHosts {
		t.Fatalf("kind %v", r.Kind)
	}
}

func TestSERVFAILIsALookupFailureNotAMissingDomain(t *testing.T) {
	_, err := routeWith(t, testkit.Zone{ServFail: []string{"broken.test"}}, "broken.test", 2*time.Second)
	var f *Failure
	if !errors.As(err, &f) || f.Kind != ServerFailure || f.Rcode != 2 {
		t.Fatalf("err = %v", err)
	}
	if err.Error() != "the nameserver couldn't answer (SERVFAIL)" {
		t.Fatalf("text %q", err.Error())
	}
}

func TestASilentNameserverTimesOutAfterEveryAttempt(t *testing.T) {
	started := time.Now()
	_, err := routeWith(t, testkit.Zone{Silent: []string{"slow.test"}}, "slow.test", 150*time.Millisecond)
	var f *Failure
	if !errors.As(err, &f) || f.Kind != Timeout {
		t.Fatalf("err = %v", err)
	}
	// Two attempts of 150 ms each.
	if elapsed := time.Since(started); elapsed < 300*time.Millisecond {
		t.Fatalf("gave up after %v", elapsed)
	}
}

func TestATruncatedUDPAnswerIsAskedAgainOverTCP(t *testing.T) {
	s := testkit.StartDNS(t, testkit.Zone{
		Records:  []testkit.RR{testkit.MX("big.test", 5, "mx.big.test")},
		Truncate: []string{"big.test"},
	})
	r, err := MailRoute(optsFor(s, 2*time.Second), "big.test")
	if err != nil {
		t.Fatal(err)
	}
	if s.TCPQueries() != 1 {
		t.Fatalf("TCP queries %d", s.TCPQueries())
	}
	if !slices.Equal(hosts(r), []string{"5 mx.big.test"}) {
		t.Fatalf("hosts %v", hosts(r))
	}
}

func TestAddressesListsIPv4BeforeIPv6(t *testing.T) {
	s := testkit.StartDNS(t, testkit.Zone{Records: []testkit.RR{
		testkit.AAAA("mx.example.test", "2001:db8::1"),
		testkit.A("mx.example.test", "127.0.0.1"),
	}})
	got, err := Addresses(optsFor(s, 2*time.Second), "mx.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].String() != "127.0.0.1" || got[1].String() != "2001:db8::1" {
		t.Fatalf("got %v", got)
	}
}

func TestANameserverNobodyRunsIsANetworkFailureOrTimeout(t *testing.T) {
	s := testkit.StartDNS(t, testkit.Zone{})
	addr := s.Addr
	s.Close()
	_, err := MailRoute(Options{Server: addr, Timeout: 200 * time.Millisecond, Attempts: 1}, "x.test")
	var f *Failure
	if !errors.As(err, &f) || (f.Kind != Network && f.Kind != Timeout) {
		t.Fatalf("err = %v", err)
	}
}
