package lookup

import (
	"context"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zzusec/ip-lookup/internal/classify"
	"github.com/zzusec/ip-lookup/internal/datasets"
	"github.com/zzusec/ip-lookup/internal/dnsq"
	"github.com/zzusec/ip-lookup/internal/model"
	"github.com/zzusec/ip-lookup/internal/sources"
)

// Service answers lookups.
type Service struct {
	Data    *datasets.Manager
	Online  *sources.Set
	DNS     *dnsq.Resolver
	Timeout time.Duration // overall budget of a full lookup
}

func itoa(n int) string { return strconv.Itoa(n) }

// Lookup builds the report for a. Fast mode uses only offline data; full
// mode also queries the online providers and DNS, bounded by s.Timeout.
func (s *Service) Lookup(ctx context.Context, a netip.Addr, full bool) *model.Result {
	start := time.Now()
	a = a.Unmap().WithZone("")
	r := &model.Result{IP: a.String(), Version: 4, Mode: "fast", QueriedAt: start.UTC().Format(time.RFC3339),
		GeoSources: []model.GeoSource{}, Lists: []model.ListHit{}, DNSBL: []model.DNSBL{}, Risk: []model.Risk{},
		Sources: []model.Source{}}
	if a.Is6() {
		r.Version = 6
	}
	if full {
		r.Mode = "full"
	}
	if r.Bogon = Bogon(a); r.Bogon != "" {
		r.Verdict = model.Verdict{Type: "unknown", TypeLabel: classify.TypeLabels["unknown"], Usage: []string{},
			UsageLabels: []string{}, Label: "非公网地址", Confidence: "high", Evidence: []model.Signal{}}
		r.Native = model.Native{Status: "unknown", Label: "不适用"}
		r.Score = model.Score{Factors: []model.Factor{}, Level: "不适用"}
		r.ElapsedMs = time.Since(start).Milliseconds()
		return r
	}
	o := &sources.Out{Res: r}
	asn, prefix := s.offline(o, a)
	if full {
		s.online(ctx, o, a, asn, prefix)
	}
	s.finish(o)
	r.ElapsedMs = time.Since(start).Milliseconds()
	return r
}

func (s *Service) online(ctx context.Context, o *sources.Out, a netip.Addr, asn int, prefix netip.Prefix) {
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	var wg sync.WaitGroup
	var dnsSources, after []model.Source
	var cy model.Source
	q := sources.Query{Addr: a, ASN: asn, Prefix: prefix}
	first := make(chan struct{}) // closed when the first phase is done
	wg.Add(2)
	go func() {
		defer wg.Done()
		dnsSources = s.dnsChecks(ctx, o, a)
	}()
	go func() {
		defer wg.Done()
		// RPKI validates the announced route and its origin, which Team Cymru
		// reports; the network of the offline databases is not a route.
		// Without Team Cymru the route comes from RIPEstat in the first phase.
		cy = s.cymru(ctx, o, a)
		h := o.Hints()
		if h["bgp_prefix:cymru"] == "" {
			select {
			case <-first:
			case <-ctx.Done():
			}
			h = o.Hints()
		}
		after = s.Online.Run(ctx, observedRouteQuery(q, h), o, true)
	}()
	st := s.Online.Run(ctx, q, o, false)
	close(first)
	wg.Wait()
	st = append(st, after...)
	o.Do(func(r *model.Result) {
		r.Sources = append(r.Sources, st...)
		r.Sources = append(r.Sources, cy)
		r.Sources = append(r.Sources, dnsSources...)
	})
}

func observedRouteQuery(query sources.Query, hints map[string]string) sources.Query {
	query.Prefix = netip.Prefix{}
	for _, source := range []string{"cymru", "ripe"} {
		prefix, err := netip.ParsePrefix(hints["bgp_prefix:"+source])
		asn, asnErr := strconv.Atoi(hints["origin_asn:"+source])
		if err == nil && prefix.Contains(query.Addr.Unmap()) && asnErr == nil && asn > 0 {
			query.Prefix, query.ASN = prefix.Masked(), asn
			break
		}
	}
	return query
}

// finish runs the classification once every source has reported.
func (s *Service) finish(o *sources.Out) {
	r := o.Res
	h := o.Hints()
	n := &r.Network
	if n.BGPPrefix == "" {
		n.BGPPrefix = firstOf(h, "bgp_prefix:ripe", "bgp_prefix:cymru")
	}
	if n.Registry == "" {
		n.Registry = firstOf(h, "registry:cymru", "registry:rdap")
	}
	if n.ASCountry == "" {
		n.ASCountry = h["as_cc:cymru"]
	}
	var names []string
	for _, g := range r.GeoSources {
		// 纯真 and 百度 note what an address is used for (IDC机房, DNS服务器,
		// 阿里云) next to the operator, which would read as hosting or
		// residential keywords; their names are shown but not voted on.
		if g.Source != "纯真 (zxinc)" && g.Source != "百度 IP" {
			names = append(names, g.ISP, g.Org)
		}
		if k := classify.ProviderType(g.Type); k != "" && g.Source != "ipapi.is" && g.Source != "proxycheck.io" &&
			g.Source != "ipyou.net" && g.Source != "ipinfo.io" {
			o.Signal(k, g.Source, "type="+g.Type, 40)
		}
	}
	if len(n.RDNS) == 0 {
		if v := firstOf(h, "rdns:ipinfo", "rdns:ip-api", "rdns:blackbox"); v != "" {
			n.RDNS = []string{v} // reported by a provider, FCrDNS stays unknown
		}
	}
	names = append(names, n.ASName, n.Org, n.ISP)
	lease := classify.DetectLease(append([]string{n.NetName}, names...)...)
	if lease.Leased {
		o.Signal("leased", "地址租赁审计", lease.Broker, 70)
	}
	fillCountries(r)
	fillConsensusGeo(r)
	sig := append([]model.Signal{}, o.Sig...)
	sig = append(sig, classify.OrgText(names)...)
	sig = append(sig, classify.RDNS(n.RDNS)...)
	r.Verdict, r.Flags = classify.Decide(sig)
	classify.ApplyAccess(r)
	flow := classify.AuditFlow(r.Verdict, r.Flags, n.PeeringDB, lease)
	if r.Audit != nil || lease.Leased || flow != nil {
		if r.Audit == nil {
			r.Audit = &model.NetworkAudit{}
		}
		r.Audit.Lease = lease
		r.Audit.Flow = flow
	} else if r.Mode == "full" {
		r.Audit = &model.NetworkAudit{Lease: lease}
	}
	// RIR delegation statistics are the authoritative registration country;
	// the others are fallbacks when it is unavailable.
	reg := []string{h["reg_cc:rir"], h["reg_cc:rdap"], h["reg_cc:cymru"], h["reg_cc:ipyou"], h["reg_cc:merged"]}
	r.Native = classify.Native(reg, r.Geo.CountryCode, n.Registry)
	if n.ASTypeLabel == "" {
		n.ASTypeLabel = classify.FormatASTypeLabel(*n, r.Verdict)
	}
	r.Score = classify.Score(r)
	r.Traffic = classify.BuildTraffic(r, r.Traffic, nil)
	if r.Audit == nil && r.Mode != "" {
		r.Audit = &model.NetworkAudit{Lease: lease}
	}
	classify.PopulateThreatAndScenarios(r)
}

func firstOf(h map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := h[k]; v != "" {
			return v
		}
	}
	return ""
}

// fillCountries completes country names and codes that some sources omit,
// using what the other sources reported for the same country.
func fillCountries(r *model.Result) {
	code := map[string]string{} // lower-case country name -> ISO code
	name := map[string]string{} // ISO code -> a country name
	add := func(n, c string) {
		if n == "" || len(c) != 2 {
			return
		}
		c = strings.ToUpper(c)
		code[strings.ToLower(n)] = c
		if name[c] == "" {
			name[c] = n
		}
	}
	add(r.Geo.Country, r.Geo.CountryCode)
	add(r.Geo.CountryEN, r.Geo.CountryCode)
	for _, g := range r.GeoSources {
		add(g.Country, g.CountryCode)
	}
	for i := range r.GeoSources {
		g := &r.GeoSources[i]
		if g.CountryCode == "" && g.Country != "" {
			g.CountryCode = code[strings.ToLower(g.Country)]
		}
	}
	if r.Geo.Country == "" && r.Geo.CountryCode != "" {
		r.Geo.Country = name[strings.ToUpper(r.Geo.CountryCode)]
	}
}

var trustedGeoWeight = map[string]int{
	"ip2region":       6,
	"Merged-IP":       5,
	"ip-api.com":      4,
	"ipwho.is":        3,
	"DB-IP City Lite": 3,
	"ipinfo.io":       3,
	"IP2Location.io":  3,
	"ipdata.co":       2,
	"ip.sb":           2,
	"ipapi.is":        2,
}

func hasCJK(s string) bool {
	for _, r := range s {
		if r >= 0x4E00 && r <= 0x9FFF {
			return true
		}
	}
	return false
}

func normPlaceKey(s string) string {
	s = strings.TrimSpace(s)
	if idx := strings.Index(s, "("); idx > 0 {
		s = strings.TrimSpace(s[:idx])
	}
	if idx := strings.Index(s, "（"); idx > 0 {
		s = strings.TrimSpace(s[:idx])
	}
	return strings.ToLower(s)
}

// fillConsensusGeo backfills missing Region / City on r.Geo by majority vote
// across trusted geolocation sources when Merged-IP only knows the country.
func fillConsensusGeo(r *model.Result) {
	if r == nil || (r.Geo.City != "" && r.Geo.Region != "") {
		return
	}
	cc := strings.ToUpper(strings.TrimSpace(r.Geo.CountryCode))
	type cand struct {
		region string
		city   string
		weight int
		cjk    bool
	}
	clusters := map[string][]cand{}
	votes := map[string]int{}
	for _, gs := range r.GeoSources {
		w := trustedGeoWeight[gs.Source]
		if w == 0 {
			continue
		}
		if gs.Source == "ip2region" && cc != "CN" {
			continue
		}
		if cc != "" && gs.CountryCode != "" && !strings.EqualFold(gs.CountryCode, cc) {
			continue
		}
		reg, city := strings.TrimSpace(gs.Region), strings.TrimSpace(gs.City)
		if reg == "" && city == "" {
			continue
		}
		key := normPlaceKey(city)
		if key == "" {
			key = "reg:" + normPlaceKey(reg)
		}
		votes[key]++
		clusters[key] = append(clusters[key], cand{
			region: reg,
			city:   city,
			weight: w,
			cjk:    hasCJK(reg) || hasCJK(city),
		})
	}
	bestKey := ""
	bestVotes, bestScore := 0, -1
	for k, list := range clusters {
		v := votes[k]
		topScore := 0
		for _, c := range list {
			sc := c.weight
			if c.cjk {
				sc += 4
			}
			if c.region != "" && c.city != "" {
				sc += 2
			}
			if sc > topScore {
				topScore = sc
			}
		}
		if v > bestVotes || (v == bestVotes && topScore > bestScore) {
			bestKey, bestVotes, bestScore = k, v, topScore
		}
	}
	if bestKey == "" {
		return
	}
	var win cand
	winScore := -1
	for _, c := range clusters[bestKey] {
		sc := c.weight
		if c.cjk {
			sc += 4
		}
		if c.region != "" && c.city != "" {
			sc += 2
		}
		if sc > winScore {
			win, winScore = c, sc
		}
	}
	if r.Geo.Region == "" && win.region != "" {
		r.Geo.Region = win.region
	}
	if r.Geo.City == "" && win.city != "" {
		r.Geo.City = win.city
	}
}
