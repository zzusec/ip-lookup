package sources

import (
	"context"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zzusec/ip-lookup/internal/classify"
	"github.com/zzusec/ip-lookup/internal/model"
)

const (
	proxyURL = "https://proxy.example/api/v1/ipdata"
	proxyKey = "fixture-proxy-key"
	proxyIP  = `{"ip":"8.8.8.8","scope":"ip","cached":false,"asn":"AS15169","asName":"Google LLC","org":"Google LLC","route":"8.8.8.0/24",
		"asnType":"hosting","companyType":null,"countryCode":"US","carrier":null,"trustScore":null,
		"threat":{"vpn":false,"proxy":false,"tor":false,"relay":false,"datacenter":true,"abuser":false}}`
	proxyNetwork = `{"ip":"8.8.8.9","scope":"network","asn":"AS15169","asName":"Google LLC","org":"Google LLC","route":"8.8.8.0/24",
		"asnType":"isp","companyType":"hosting","countryCode":null,"carrier":null,"trustScore":null,"threat":null}`
)

func proxyRun(t *testing.T, status int, body string) (*Out, model.Source, *Provider) {
	t.Helper()
	p := ipdataProxy(proxyURL, proxyKey)
	o := &Out{Res: &model.Result{}}
	c := ipdataClient(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != proxyURL+"/8.8.8.8" || r.Header.Get("Authorization") != "Bearer "+proxyKey {
			t.Errorf("request %s, headers %v", r.URL, r.Header)
		}
		return ipdataReply(status, body), nil
	})
	return o, NewSet(c, nil).one(context.Background(), p, Query{Addr: netip.MustParseAddr("8.8.8.8")}, o), p
}

func TestIPDataProxyConfiguration(t *testing.T) {
	find := func(k Keys) (out []*Provider) {
		for _, p := range All(k) {
			if p.Name == "ipdata.co" {
				out = append(out, p)
			}
		}
		return out
	}
	for _, k := range []Keys{{IPDataURL: proxyURL}, {IPDataKey: proxyKey}, {IPDataURL: "http://proxy.example", IPDataKey: proxyKey}} {
		if len(find(k)) != 0 {
			t.Errorf("%+v must not enable the proxy", k)
		}
	}
	if p := find(Keys{IPDataURL: proxyURL, IPDataKey: proxyKey, IPData: "direct"}); len(p) != 1 || !p[0].Merge {
		t.Error("the proxy must replace the direct source, not add a second vote")
	}
}

func TestIPDataProxyExactAnswer(t *testing.T) {
	o, st, _ := proxyRun(t, 200, proxyIP)
	v, _ := classify.Decide(o.Sig)
	if st.Status != "ok" || !st.Reputation || !st.ReputationSource || st.Note != "" || v.Type != "hosting" ||
		o.Res.Network.ASN != 15169 || o.Res.GeoSources[0].CountryCode != "US" || len(o.Res.Risk) != 0 {
		t.Fatalf("source %+v, verdict %+v, result %+v", st, v, o.Res)
	}
}

func TestIPDataProxyNetworkAnswerIsUnmeasured(t *testing.T) {
	leaky := strings.NewReplacer(`"threat":null`, `"threat":{"vpn":true,"proxy":false,"tor":false}`,
		`"trustScore":null`, `"trustScore":3`, `"countryCode":null`, `"countryCode":"FR"`).Replace(proxyNetwork)
	for _, body := range []string{proxyNetwork, leaky} {
		o, st, _ := proxyRun(t, 200, body)
		if st.Status != "ok" || st.Reputation || st.ReputationSource || st.Note != "VPN / 代理 / Tor：未测" {
			t.Errorf("source %+v", st)
		}
		if len(o.Sig) != 1 || o.Sig[0].Kind != "hosting" || len(o.Res.Risk) != 0 || o.Res.GeoSources[0].CountryCode != "" {
			t.Errorf("signals %+v, result %+v", o.Sig, o.Res)
		}
	}
}

func TestIPDataProxyDatacenterFalseIsNotResidential(t *testing.T) {
	o, st, _ := proxyRun(t, 200, `{"ip":"8.8.8.8","scope":"ip","asn":"AS15169","threat":{"vpn":null,"datacenter":false}}`)
	if len(o.Sig) != 0 || st.Note != "VPN / 代理 / Tor：未测" {
		t.Fatalf("signals %+v, source %+v", o.Sig, st)
	}
}

func TestIPDataProxyFailuresStayOutOfCoverage(t *testing.T) {
	for _, c := range []struct {
		status     int
		body, want string
	}{{400, "", "empty"}, {401, "", "error"}, {429, "", "quota"}, {502, "", "error"}, {503, "", "error"},
		{200, `{`, "error"}, {200, strings.Replace(proxyIP, `"8.8.8.8"`, `"8.8.4.4"`, 1), "error"},
		{200, strings.Replace(proxyIP, `"scope":"ip"`, `"scope":"other"`, 1), "error"}} {
		o, st, p := proxyRun(t, c.status, c.body)
		if st.Status != c.want || st.ReputationSource || strings.Contains(st.Error, proxyKey) || len(o.Sig)+len(o.Res.GeoSources) != 0 {
			t.Errorf("HTTP %d: %+v", c.status, st)
		}
		if _, until := p.Limit.State(); (c.status == 429) != !until.IsZero() {
			t.Errorf("HTTP %d: blocked until %v", c.status, until)
		} else if c.status == 429 {
			if u := until.UTC().Add(time.Second); u.Hour() != 0 && time.Until(until) > time.Minute+time.Second {
				t.Errorf("quota pause ends %v, want 00:00 UTC", until.UTC())
			}
		}
	}
}

func TestIPDataProxyDoesNotRepeatRejectedKey(t *testing.T) {
	calls := 0
	c := ipdataClient(func(*http.Request) (*http.Response, error) { calls++; return ipdataReply(401, ""), nil })
	p := ipdataProxy(proxyURL, proxyKey)
	s := NewSet(c, nil)
	for _, ip := range []string{"8.8.8.8", "8.8.4.4"} {
		if st := s.one(context.Background(), p, Query{Addr: netip.MustParseAddr(ip)}, &Out{Res: &model.Result{}}); st.Status != "error" {
			t.Errorf("%s: %+v", ip, st)
		}
	}
	if calls != 1 {
		t.Errorf("%d requests with a rejected key, want 1", calls)
	}
}

func TestIPDataProxyMergesConcurrentLookups(t *testing.T) {
	var mu sync.Mutex
	calls, release := 0, make(chan struct{})
	c := ipdataClient(func(*http.Request) (*http.Response, error) {
		mu.Lock()
		calls++
		mu.Unlock()
		<-release
		return ipdataReply(200, proxyIP), nil
	})
	p, q := ipdataProxy(proxyURL, proxyKey), Query{Addr: netip.MustParseAddr("8.8.8.8")}
	s := NewSet(c, nil)
	run := func(ctx context.Context) model.Source { return s.one(ctx, p, q, &Out{Res: &model.Result{}}) }
	// The visitor who started the request leaves; the others still get it.
	ctx, leave := context.WithCancel(context.Background())
	first := make(chan model.Source, 1)
	go func() { first <- run(ctx) }()
	for n := 0; n == 0; time.Sleep(time.Millisecond) {
		mu.Lock()
		n = calls
		mu.Unlock()
	}
	leave()
	if st := <-first; st.Status != "timeout" {
		t.Errorf("abandoned lookup: %+v", st)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if st := run(context.Background()); st.Status != "ok" {
				t.Errorf("merged lookup: %+v", st)
			}
		})
	}
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()
	if st := run(context.Background()); !st.Cached || calls != 1 {
		t.Errorf("cached=%v after %d upstream calls, want one", st.Cached, calls)
	}
}
