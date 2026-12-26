package datasets

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/zzusec/ip-lookup/internal/cidr"
)

func TestParseGeofeed(t *testing.T) {
	for line, want := range map[string]Geofeed{
		"DE,DE-HE,Frankfurt,60341": {"DE", "DE-HE", "Frankfurt"},
		"US,US-TX,Richardson,":     {"US", "US-TX", "Richardson"},
		"nl,,Amsterdam,1098 XH":    {"NL", "", "Amsterdam"},
		"UK,GB-LND,,EC1A 1BB":      {"GB", "GB-LND", ""},
		"JP":                       {"JP", "", ""},
	} {
		if g, ok := ParseGeofeed(geofeedDetail(line)); !ok || g != want {
			t.Errorf("%q = %+v %v, want %+v", line, g, ok, want)
		}
	}
	if _, ok := ParseGeofeed(""); ok {
		t.Error("an entry without a country is not a location")
	}
}

func TestOnionooExits(t *testing.T) {
	const doc = `{"relays":[
		{"or_addresses":["198.51.100.1:443","[2001:db8::1]:443"],"exit_addresses":["198.51.100.2"],"flags":["Exit","Running"]},
		{"or_addresses":["198.51.100.3:9001"],"flags":["Guard","Running"]}]}`
	b := cidr.NewBuilder()
	n, err := parseList(OnionooExits, "", strings.NewReader(doc), b)
	set := b.Build()
	if err != nil || n != 3 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	for ip, want := range map[string]bool{"198.51.100.1": true, "2001:db8::1": true, "198.51.100.2": true, "198.51.100.3": false} {
		if _, _, ok := set.Lookup(netip.MustParseAddr(ip)); ok != want {
			t.Errorf("%s listed=%v, want %v", ip, ok, want)
		}
	}
}

func testManager() *Manager {
	return NewManager("", "test", slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func TestExpiredListsAreIgnored(t *testing.T) {
	m, a := testManager(), netip.MustParseAddr("198.51.100.1")
	b := cidr.NewBuilder()
	b.AddAddr(a, "")
	set := b.Build()
	for _, c := range []struct {
		id   string
		age  time.Duration
		hits int
	}{{"monosans", day, 1}, {"monosans", 4 * day, 0}, {"aws", 400 * day, 1}} {
		e := m.byID[c.id]
		e.data.Store(&Loaded{List: set, Count: 1, At: time.Now().Add(-c.age)})
		if got := len(m.Lists(a)); got != c.hits {
			t.Errorf("%s aged %v: %d hits, want %d", c.id, c.age, got, c.hits)
		}
		if nd := m.NeighborDensity(a); (nd != nil && nd.Flagged == 1) != (c.id == "monosans" && c.hits == 1) {
			t.Errorf("%s aged %v: neighbours %+v", c.id, c.age, nd)
		}
		e.data.Store(nil)
	}
}

func TestTruncatedDownloadKeepsData(t *testing.T) {
	lines := 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for i := range lines {
			io.WriteString(w, netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)}).String()+"\n")
		}
	}))
	defer srv.Close()
	m := testManager()
	m.dir = t.TempDir()
	e := m.byID["ipsum"]
	e.Spec.Format, e.Spec.URLs = CIDRLines, []string{srv.URL}
	refresh := func(wantEntries int, wantErr bool) {
		t.Helper()
		m.Refresh(t.Context(), e)
		if l := e.Get(); l == nil || l.Count != wantEntries || (e.err != "") != wantErr {
			t.Fatalf("got %+v err %q, want %d entries, error %v", l, e.err, wantEntries, wantErr)
		}
	}
	refresh(200, false)
	lines = 20
	refresh(200, true)
	e.Get().At = time.Now().Add(-4 * day)
	refresh(20, false) // small for days: that is the real size now
}
