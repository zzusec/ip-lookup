package lookup

import (
	"cmp"
	"context"
	"net/netip"
	"slices"
	"strconv"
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
	// Online providers append in the order they answer; sort so that equal
	// evidence always gives the same result.
	slices.SortStableFunc(r.GeoSources, func(a, b model.GeoSource) int {
		return cmp.Or(cmp.Compare(geoRank(a.Source), geoRank(b.Source)), cmp.Compare(a.Source, b.Source))
	})
	slices.SortStableFunc(r.Risk, func(a, b model.Risk) int { return cmp.Compare(a.Source, b.Source) })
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
	settleGeo(r, h["geofeed"])
	sig := dropRelayTor(r, o.Sig)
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

// dropRelayTor copies sig without the Tor votes when the Tor directory knows
// the address as a relay but not as an exit. Other providers, Shodan for one,
// do not tell the two apart.
func dropRelayTor(r *model.Result, sig []model.Signal) []model.Signal {
	sig = slices.Clone(sig)
	// The signals arrive in the order the providers answered.
	slices.SortStableFunc(sig, func(a, b model.Signal) int { return cmp.Compare(a.Source, b.Source) })
	exitListed := slices.ContainsFunc(r.Lists, func(l model.ListHit) bool { return l.Category == "tor" })
	if r.Audit == nil || r.Audit.Activity == nil || !r.Audit.Activity.TorRelay || r.Audit.Activity.TorExit || exitListed {
		return sig
	}
	return slices.DeleteFunc(sig, func(s model.Signal) bool { return s.Kind == "tor" })
}

func firstOf(h map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := h[k]; v != "" {
			return v
		}
	}
	return ""
}
