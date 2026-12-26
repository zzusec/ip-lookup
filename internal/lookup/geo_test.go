package lookup

import (
	"slices"
	"testing"

	"github.com/zzusec/ip-lookup/internal/datasets"
	"github.com/zzusec/ip-lookup/internal/model"
	"github.com/zzusec/ip-lookup/internal/sources"
)

func at(source, cc, city string, lat, lon float64) model.GeoSource {
	return model.GeoSource{Source: source, CountryCode: cc, Region: city + " Region", City: city, Lat: lat, Lon: lon}
}

func german(list ...model.GeoSource) *model.Result {
	return &model.Result{Geo: model.Geo{Country: "德国", CountryCode: "DE", City: "Berlin", CityEN: "Berlin", Region: "Berlin",
		Lat: 52.5, Lon: 13.4, TimeZone: "Europe/Berlin", Flag: "🇩🇪", IsEU: true}, GeoSources: list}
}

func TestCountryConsensus(t *testing.T) {
	nl := func(s string) model.GeoSource { return at(s, "NL", "Amsterdam", 52.37, 4.89) }
	de := func(s string) model.GeoSource { return at(s, "DE", "Berlin", 52.5, 13.4) }
	r := german(de("Merged-IP"), nl("ip-api.com"), nl("ipinfo.io"), nl("ipapi.is"), nl("IP2Location.io"), de("ipwho.is"))
	settleGeo(r, "")
	if g := r.Geo; g.CountryCode != "NL" || g.City != "Amsterdam" || g.Lat != 52.37 || g.TimeZone != "" || g.Flag != "🇳🇱" || g.Basis != "consensus" {
		t.Errorf("4 of 6 should move the whole location: %+v", g)
	}
	for name, list := range map[string][]model.GeoSource{
		"too few voters":  {de("Merged-IP"), nl("ip-api.com"), nl("ipinfo.io"), nl("ipapi.is")},
		"no two thirds":   {de("Merged-IP"), de("ipwho.is"), de("ipapi.co"), nl("ip-api.com"), nl("ipinfo.io"), nl("ipapi.is")},
		"not independent": {de("Merged-IP"), nl("ip.sb"), nl("ip2region"), nl("纯真 (zxinc)"), nl("百度 IP"), nl("ip-api.com")},
	} {
		r := german(list...)
		settleGeo(r, "")
		if r.Geo.CountryCode != "DE" || r.Geo.City != "Berlin" || r.Geo.Basis != "" {
			t.Errorf("%s: location changed to %+v", name, r.Geo)
		}
	}
}

func TestMajorityPoint(t *testing.T) {
	// Two suburbs and a name in another language are one place.
	r := german(at("Merged-IP", "DE", "Berlin", 52.5, 13.4), at("ip-api.com", "DE", "慕尼黑", 48.14, 11.58),
		at("ipinfo.io", "DE", "Garching", 48.25, 11.65), at("ipwho.is", "DE", "Munich", 48.13, 11.57), at("ipapi.is", "DE", "Hamburg", 53.55, 10))
	settleGeo(r, "")
	if r.Geo.City != "慕尼黑" || r.Geo.Lat != 48.14 || r.Geo.CountryCode != "DE" || r.Geo.Country != "德国" {
		t.Errorf("majority ignored: %+v", r.Geo)
	}
	r = german(at("Merged-IP", "DE", "Berlin", 52.5, 13.4), at("ip-api.com", "DE", "Munich", 48.14, 11.58),
		at("ipinfo.io", "DE", "Munich", 48.14, 11.58), at("ipwho.is", "DE", "Hamburg", 53.55, 10), at("ipapi.is", "DE", "Berlin", 52.5, 13.4))
	settleGeo(r, "")
	if r.Geo.City != "Berlin" || r.Geo.Basis != "" {
		t.Errorf("no majority, location must stay: %+v", r.Geo)
	}
}

func TestGeofeedWins(t *testing.T) {
	feed := model.GeoSource{Source: "feed", CountryCode: "DE", Region: "DE-HE", City: "Frankfurt"}
	r := german(feed, at("Merged-IP", "DE", "Berlin", 52.5, 13.4), at("ipinfo.io", "DE", "Frankfurt am Main", 50.11, 8.68))
	settleGeo(r, "feed")
	if g := r.Geo; g.City != "Frankfurt" || g.Lat != 50.11 || g.Country != "德国" || g.Basis != "geofeed" {
		t.Errorf("geofeed city: %+v", g)
	}
	feed.City = "Berlin"
	r = german(feed)
	settleGeo(r, "feed")
	if r.Geo.Lat != 52.5 || r.Geo.TimeZone == "" {
		t.Errorf("a feed that agrees must not drop fields: %+v", r.Geo)
	}
}

// Providers answer in random order; a tie must not depend on it.
func TestFinishIsDeterministic(t *testing.T) {
	list := []model.GeoSource{at("ipinfo.io", "TH", "A", 1, 1), at("ipwho.is", "TH", "B", 9, 9), at("IP2Location.io", "TH", "C", 5, 5)}
	want := ""
	for i := range 60 {
		l := slices.Clone(list)
		slices.Reverse(l[i%3:])
		r := &model.Result{Geo: model.Geo{CountryCode: "TH"}, GeoSources: l}
		(&Service{}).finish(&sources.Out{Res: r})
		if want == "" {
			want = r.Geo.City
		}
		if r.Geo.City != want || r.Geo.City == "" {
			t.Fatalf("run %d: city %q, earlier %q", i, r.Geo.City, want)
		}
	}
}

// Merged-IP sets is_tor for guards and middle relays, which never reach websites.
func TestMiddleRelayIsNotAnExit(t *testing.T) {
	run := func(lists ...model.ListHit) *model.Result {
		r := &model.Result{Lists: lists}
		o := &sources.Out{Res: r}
		var m datasets.MergedRecord
		m.Proxy.Tor = true
		mergedSignals(o, &m)
		if len(lists) > 0 {
			o.Signal("tor", "Tor 出口节点", "", 100)
		}
		o.Signal("tor", "ipapi.is", "is_tor", 80)
		(&Service{}).finish(o)
		return r
	}
	if r := run(); r.Flags.Tor || !r.Audit.Activity.TorRelay || r.Audit.Activity.TorExit {
		t.Errorf("middle relay: flags %+v, activity %+v", r.Flags, r.Audit.Activity)
	}
	if r := run(model.ListHit{List: "tor", Category: "tor"}); !r.Flags.Tor || !r.Audit.Activity.TorExit {
		t.Errorf("exit: flags %+v, activity %+v", r.Flags, r.Audit.Activity)
	}
}

func TestMergedFlagsDoNotRepeatLists(t *testing.T) {
	var m datasets.MergedRecord
	m.Proxy.VPN, m.Proxy.Hosting, m.Proxy.CDN = true, true, true
	kinds := func(tags []string, lists ...string) (out []string) {
		r := &model.Result{Network: model.Network{ASTags: tags}}
		for _, l := range lists {
			r.Lists = append(r.Lists, model.ListHit{List: l})
		}
		o := &sources.Out{Res: r}
		mergedSignals(o, &m)
		for _, s := range o.Sig {
			out = append(out, s.Kind)
		}
		return out
	}
	if got := kinds(nil); !slices.Equal(got, []string{"vpn", "hosting", "cdn"}) {
		t.Errorf("no list: %v", got)
	}
	if got := kinds(nil, "x4b-vpn", "x4b-dc", "anycast"); len(got) != 0 {
		t.Errorf("already counted: %v", got)
	}
	if got := kinds([]string{"cdn"}, "icloud-relay", "anycast"); !slices.Equal(got, []string{"hosting", "cdn"}) {
		t.Errorf("anycast CDN network: %v", got)
	}
}
