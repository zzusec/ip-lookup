package server

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestConnectionProvenance(t *testing.T) {
	s := &Server{TrustProxy: true, TrustEdgeMetadata: true}
	r := httptest.NewRequest("GET", "/api/probe?tls=0", nil)
	for k, v := range map[string]string{
		"X-Forwarded-Proto": "https", "X-Edge-HTTP": "HTTP/2.0", "X-Edge-TLS": "TLSv1.3",
		"X-Edge-ALPN": "h2", "X-Edge-RTT": "35000",
		"Accept-Language": "de;q=0, zh-CN;q=0.7, en;q=0.9", "Accept-Encoding": "deflate;q=0, gzip, br",
		"Sec-Fetch-Dest": "empty", "Sec-CH-UA-Mobile": "?0",
		"Sec-CH-UA": `"secret-marker";v="1", "Chromium";v="136", "Google Chrome"; v="136", "Opera";v="1.2", junk"Brave";v="10"`,
		"Cookie":    "secret-marker", "Authorization": "Bearer secret-marker", "Sec-Fetch-Site": "secret-marker",
	} {
		r.Header.Set(k, v)
	}
	if s.forwardedProto(r) != "" || s.requestInfo(r).TLS != "" {
		t.Fatal("untrusted forwarding headers applied")
	}
	r.RemoteAddr = "[::1]:443"
	s.TrustEdgeMetadata = false
	if got := s.requestInfo(r); got.HTTP != "" || got.TLS != "" {
		t.Fatal("legacy proxy must not reflect client-supplied headers")
	}
	s.TrustEdgeMetadata = true
	p := s.inspectRequestProbe(r)
	if p.Info.BrowserHints != "Chromium 136 / Google Chrome 136" {
		t.Fatalf("unexpected browser hints: %q", p.Info.BrowserHints)
	}
	if p.Proto != "HTTP/1.1" || p.Info.HTTP != "HTTP/2.0" || p.Info.RTTMicros != 35000 || p.Info.TLS != "TLSv1.3" || p.Info.Dest != "empty" || p.Info.Language != "en" || p.Info.Encoding != "gzip, br" || p.Info.Mobile == nil || *p.Info.Mobile {
		t.Fatalf("bad receipt: %+v", p)
	}
	data, _ := json.Marshal(p)
	if strings.Contains(string(data), "secret-marker") {
		t.Fatal("unauthorized fields reflected")
	}
}

func TestLookupPairingAndSharedExit(t *testing.T) {
	f := newAdminFixture(t, true)
	id := strings.Repeat("e", 32)
	for _, c := range []struct{ mode, id, target, ua string }{
		{"full", id, "192.0.2.4", "Mozilla/5.0 (Windows NT 10.0) Chrome/130"},
		{"fast", id, "192.0.2.4", "Mozilla/5.0 (Windows NT 10.0) Chrome/130"},
		{"fast", id, "192.0.2.5", "Mozilla/5.0 (Windows NT 10.0) Chrome/130"},
		{"full", id, "192.0.2.6", "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0) Version/18.0 Safari/604.1"},
		{"fast", "", "192.0.2.6", "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0) Version/18.0 Safari/604.1"},
	} {
		out := f.request("GET", adminTestOrigin+"/api/lookup?mode="+c.mode+"&ip="+c.target, "", "", nil, map[string]string{"X-Lookup-ID": c.id, "User-Agent": c.ua})
		if out.Code != 200 {
			t.Fatal(out.Code)
		}
	}
	snap := f.panel.usage.snapshot()
	for _, d := range []usageDay{snap.Days[0], snap.ByHost["ip.example.test"][0]} {
		if d.Lookups != 4 || d.PairedRequests != 1 || d.FullRequests != 2 || d.FastRequests != 3 || d.TargetLookups != 4 {
			t.Fatalf("wrong counts: %+v", d)
		}
	}
	for _, host := range []string{"", "ip.example.test"} {
		o := f.panel.live.overview(snap, host, nil, time.Now())
		if len(o.TopIPs) != 1 || o.TopIPs[0].Lookups != 4 || o.RecentCount != 5 || len(o.TopIPs[0].Clients) != 2 || o.TopIPs[0].Clients[0].Requests != 3 || !strings.Contains(o.TopIPs[0].Browser, "Safari") {
			t.Fatalf("lost shared exit: %+v", o)
		}
	}
	out := f.request("GET", adminTestOrigin+"/admin/api/overview", "", "", f.signIn(t), nil)
	if out.Code != 200 || strings.Contains(out.Body.String(), "\"unique\":") || strings.Contains(out.Body.String(), "hashKeyId") || strings.Contains(out.Body.String(), id) {
		t.Fatal("unexpected internal data in overview")
	}
	if !strings.Contains(out.Body.String(), `"uvEstimated":true`) {
		t.Fatal("daily UV estimate was not labelled")
	}
}

func TestWindowUVUnionSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	// Keep the test population's register assignments deterministic.
	if err := os.WriteFile(filepath.Join(dir, "site-usage.key"), make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	u, err := openSiteUsage(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().In(usageZone)
	for _, v := range []struct {
		age      int
		host, ip string
	}{
		{29, "a.test", "192.0.2.1"}, {6, "a.test", "192.0.2.2"}, {0, "a.test", "192.0.2.2"}, {0, "b.test", "192.0.2.2"}, {0, "b.test", "192.0.2.3"},
	} {
		u.recordDetailed(now.AddDate(0, 0, -v.age), visitRecord{IP: v.ip, Host: v.host}, "view", false, false)
	}
	if err := u.Flush(); err != nil {
		t.Fatal(err)
	}
	u, err = openSiteUsage(dir)
	if err != nil {
		t.Fatal(err)
	}
	u.recordDetailed(now, visitRecord{IP: "192.0.2.3", Host: "b.test"}, "view", false, false)
	live := newLiveTelemetry()
	snap := u.snapshot()
	o := live.overview(snap, "", nil, now)
	a := live.overview(snap, "a.test", nil, now)
	if o.TodayUV != 2 || o.UV7d != 2 || o.UV30d != 3 || a.TodayUV != 1 || a.UV7d != 1 || a.UV30d != 2 {
		t.Fatalf("bad union: %+v %+v", o, a)
	}
	snap.Days[0].Unique = nil
	o = live.overview(snap, "", nil, now)
	if !o.UV30Partial || o.UV7Partial || o.UV30d != 2 {
		t.Fatalf("misreported old coverage %+v", o)
	}
}

func TestVisitorSketchLargePopulation(t *testing.T) {
	var sk uvSketch
	var secret [32]byte
	for i := 0; i < 100000; i++ {
		address := fmt.Sprintf("2001:db8::%x:%x", i>>16, i&65535)
		sk.add(address, &secret)
		sk.add(address, &secret)
	}
	if n := sk.count(); n < 95000 || n > 105000 {
		t.Fatalf("got %d for 100k distinct addresses", n)
	}
}

func TestUsageHashKeyAndLegacyMigration(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	legacy := usageReport{Schema: 1, Site: "ip", StartedAt: now, UpdatedAt: now, Days: []usageDay{{Date: now.In(usageZone).Format(time.DateOnly), UV: 12}}}
	data, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "site-usage.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	usage, err := openSiteUsage(dir)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, "site-usage.key"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key mode: %v %v", info, err)
	}
	key, err := os.ReadFile(filepath.Join(dir, "site-usage.key"))
	if err != nil || len(key) != 32 {
		t.Fatalf("key length: %d %v", len(key), err)
	}
	migrated := usage.snapshot()
	if migrated.HashKeyID == "" || !migrated.Days[0].UVPartial || migrated.Days[0].Unique != nil {
		t.Fatalf("legacy state not marked: %+v", migrated.Days[0])
	}
	usage.recordDetailed(now, visitRecord{IP: "192.0.2.1"}, "view", false, false)
	if err := usage.Flush(); err != nil {
		t.Fatal(err)
	}
	if reopened, err := openSiteUsage(dir); err != nil || reopened.snapshot().Days[0].Unique == nil {
		t.Fatalf("restart did not retain sketch: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, "site-usage.key")); err != nil {
		t.Fatal(err)
	}
	if _, err := openSiteUsage(dir); err == nil || !strings.Contains(err.Error(), "restore both files") {
		t.Fatalf("expected missing key to prevent startup: %v", err)
	}
	keyPath := filepath.Join(dir, "site-usage.key")
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Fatalf("lost key must not be silently replaced: %v", err)
	}
	key[0] ^= 1
	if err := os.WriteFile(keyPath, key, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openSiteUsage(dir); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("wrong key should reject mismatched sketch: %v", err)
	}
}
