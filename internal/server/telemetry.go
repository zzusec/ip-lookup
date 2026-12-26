package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxVisitRing      = 1000
	maxLoginLogs      = 200
	maxPendingLookups = 4096
)

type visitRecord struct {
	Mode        string `json:"mode,omitempty"`
	Paired      bool   `json:"paired,omitempty"`
	Device      string `json:"device,omitempty"`
	Proto       string `json:"proto,omitempty"`
	TLS         string `json:"tls,omitempty"`
	Source      string `json:"source,omitempty"`
	Language    string `json:"language,omitempty"`
	ID          uint64 `json:"id"`
	Time        string `json:"time"`
	Day         string `json:"day"`
	Host        string `json:"host,omitempty"`
	IP          string `json:"ip"`
	CC          string `json:"cc,omitempty"`
	Location    string `json:"location"`
	Country     string `json:"country"`
	ASN         string `json:"asn"`
	ISP         string `json:"isp"`
	Kind        string `json:"kind"` // view | self_lookup | target_lookup | cli | probe | error
	TargetIP    string `json:"targetIp,omitempty"`
	TargetLabel string `json:"targetLabel,omitempty"`
	OS          string `json:"os"`
	Browser     string `json:"browser"`
	Status      int    `json:"status"`
	Ms          int64  `json:"ms"`
}

type distItem struct {
	Name     string `json:"name"`
	CC       string `json:"cc,omitempty"`
	Visitors int    `json:"visitors"`
	Requests int    `json:"requests"`
}

type ipAggItem struct {
	Requests  int           `json:"requests"`
	Clients   []clientCount `json:"clients,omitempty"`
	IP        string        `json:"ip"`
	CC        string        `json:"cc,omitempty"`
	Location  string        `json:"location"`
	ASN       string        `json:"asn"`
	ISP       string        `json:"isp"`
	Label     string        `json:"label,omitempty"`
	OS        string        `json:"os"`
	Browser   string        `json:"browser"`
	Views     int           `json:"views"`
	Lookups   int           `json:"lookups"`
	Probes    int           `json:"probes"`
	Errors    int           `json:"errors"`
	FirstSeen string        `json:"firstSeen"`
	LastSeen  string        `json:"lastSeen"`
	Targets   []string      `json:"targets,omitempty"`
	Hosts     []string      `json:"hosts,omitempty"`
}

type clientCount struct {
	Name     string `json:"name"`
	Requests int    `json:"requests"`
}

type hostStatItem struct {
	UV30Partial bool   `json:"uv30Partial,omitempty"`
	Host        string `json:"host"`
	TodayUV     uint64 `json:"todayUv"`
	UV30d       uint64 `json:"uv30d"`
	Requests30d uint64 `json:"requests30d"`
	RecentCount int    `json:"recentCount"`
}

type liveOverview struct {
	UV7Partial  bool           `json:"uv7Partial,omitempty"`
	UV30Partial bool           `json:"uv30Partial,omitempty"`
	Quality     *recentQuality `json:"quality,omitempty"`
	ActiveHost  string         `json:"activeHost,omitempty"`
	TodayUV     uint64         `json:"todayUv"`
	YestUV      uint64         `json:"yestUv"`
	UV7d        uint64         `json:"uv7d"`
	UV30d       uint64         `json:"uv30d"`
	RecentCount int            `json:"recentCount"`
	Hosts       []hostStatItem `json:"hosts"`
	Regions     []distItem     `json:"regions"`
	ASNs        []distItem     `json:"asns"`
	Clients     []distItem     `json:"clients"`
	TopIPs      []ipAggItem    `json:"topIps"`
}

// matches the same per-host window as the live tables
type recentQuality struct {
	latencyStats
	Stages     map[string]latencyStats   `json:"stages"`
	Dimensions map[string]map[string]int `json:"dimensions"`
}

type latencyStats struct {
	Count  int   `json:"count"`
	Errors int   `json:"errors"`
	Mean   int64 `json:"mean"`
	P50    int64 `json:"p50"`
	P95    int64 `json:"p95"`
}

func latency(times []int64, failures int) latencyStats {
	slices.Sort(times)
	var total int64
	for _, ms := range times {
		total += ms
	}
	n := len(times)
	return latencyStats{Count: n, Errors: failures, Mean: total / int64(n), P50: times[(n-1)/2], P95: times[(n*95-1)/100]}
}

func summarizeQuality(records []visitRecord) *recentQuality {
	if len(records) == 0 {
		return nil
	}
	q := &recentQuality{Dimensions: make(map[string]map[string]int), Stages: make(map[string]latencyStats)}
	add := func(dim, key string) {
		if key == "" {
			key = "未知"
		}
		if q.Dimensions[dim] == nil {
			q.Dimensions[dim] = make(map[string]int)
		}
		q.Dimensions[dim][key]++
	}
	times := make([]int64, 0, len(records))
	stages := make(map[string][]int64)
	errors := make(map[string]int)
	for _, r := range records {
		times = append(times, r.Ms)
		stage := r.Mode
		if stage == "" {
			stage = r.Kind
		}
		stages[stage] = append(stages[stage], r.Ms)
		if r.Status >= 400 {
			q.Errors++
			errors[stage]++
		}
		family := ""
		if r.IP != "" {
			family = "IPv4"
		}
		if strings.Contains(r.IP, ":") {
			family = "IPv6"
		}
		add("family", family)
		add("device", r.Device)
		add("http", r.Proto)
		add("tls", r.TLS)
		add("source", r.Source)
		add("language", r.Language)
		add("os", r.OS)
		add("browser", r.Browser)
	}
	q.latencyStats = latency(times, q.Errors)
	for stage, samples := range stages {
		q.Stages[stage] = latency(samples, errors[stage])
	}
	return q
}

type ipBlockEntry struct {
	IP           string `json:"ip"`
	Location     string `json:"location"`
	FailCount    int    `json:"failCount"`
	Strike       int    `json:"strike"`
	BlockedUntil string `json:"blockedUntil,omitempty"`
	Permanent    bool   `json:"permanent"`
	UpdatedAt    string `json:"updatedAt"`
}

type loginLogEntry struct {
	Time     string `json:"time"`
	IP       string `json:"ip"`
	Location string `json:"location"`
	Username string `json:"username"`
	OK       bool   `json:"ok"`
	Reason   string `json:"reason"`
}

type distCounter struct {
	cc       string
	requests int
	visitors map[string]struct{}
}

type liveTelemetry struct {
	nextSweep time.Time
	mu        sync.Mutex
	salt      [32]byte
	seq       uint64
	ring      []visitRecord
	head      int // oldest record when ring is full
	pending   map[lookupPair]pendingLookup
	blocks    map[string]*ipBlockState
	loginLogs []loginLogEntry
}

type ipBlockState struct {
	ip           string
	location     string
	failCount    int
	strike       int
	blockedUntil time.Time
	permanent    bool
	updatedAt    time.Time
}

func newLiveTelemetry() *liveTelemetry {
	t := &liveTelemetry{
		pending: make(map[lookupPair]pendingLookup),
		blocks:  make(map[string]*ipBlockState),
	}
	rand.Read(t.salt[:])
	return t
}

func (t *liveTelemetry) ipHash(scope, ip string) uint64 {
	mac := hmac.New(sha256.New, t.salt[:])
	mac.Write([]byte(scope))
	mac.Write([]byte{0})
	mac.Write([]byte(ip))
	sum := mac.Sum(nil)
	return binary.LittleEndian.Uint64(sum[:8])
}

func bumpDist(m map[string]*distCounter, key, cc string, ip string) {
	if key == "" {
		return
	}
	c, ok := m[key]
	if !ok {
		c = &distCounter{cc: cc, visitors: make(map[string]struct{})}
		m[key] = c
	} else if c.cc == "" && cc != "" {
		c.cc = cc
	}
	c.requests++
	if ip != "" {
		c.visitors[ip] = struct{}{}
	}
}

func topDist(m map[string]*distCounter, limit int) []distItem {
	out := make([]distItem, 0, len(m))
	for name, c := range m {
		out = append(out, distItem{Name: name, CC: c.cc, Visitors: len(c.visitors), Requests: c.requests})
	}
	slices.SortFunc(out, func(a, b distItem) int {
		if a.Visitors != b.Visitors {
			return b.Visitors - a.Visitors
		}
		if a.Requests != b.Requests {
			return b.Requests - a.Requests
		}
		return strings.Compare(a.Name, b.Name)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// Aggregates are scoped to a snapshot of at most maxVisitRing requests.
// Evicting individual keys earlier would lose frequent but older clients.
func bumpIPAggMap(m map[string]*ipAggItem, rec visitRecord) {
	if rec.IP == "" {
		return
	}
	st := m[rec.IP]
	if st == nil {
		st = &ipAggItem{IP: rec.IP, FirstSeen: rec.Time}
		m[rec.IP] = st
	}
	st.Requests++
	st.LastSeen = rec.Time
	name := strings.TrimSpace(rec.OS + " · " + rec.Browser)
	if index := slices.IndexFunc(st.Clients, func(c clientCount) bool { return c.Name == name }); index >= 0 {
		st.Clients[index].Requests++
	} else {
		st.Clients = append(st.Clients, clientCount{Name: name, Requests: 1})
	}
	if rec.CC != "" {
		st.CC = rec.CC
	}
	if rec.Location != "" {
		st.Location = rec.Location
	}
	if rec.ASN != "" {
		st.ASN = rec.ASN
	}
	if rec.ISP != "" {
		st.ISP = rec.ISP
	}
	if (rec.TargetIP == "" || rec.TargetIP == rec.IP) && rec.TargetLabel != "" {
		st.Label = rec.TargetLabel
	}
	if rec.OS != "" {
		st.OS = rec.OS
	}
	if rec.Browser != "" {
		st.Browser = rec.Browser
	}
	switch rec.Kind {
	case "view":
		st.Views++
	case "probe":
		st.Probes++
	case "error":
		st.Errors++
	default:
		if !rec.Paired {
			st.Lookups++
		}
	}
	if rec.Status >= 400 && rec.Kind != "error" {
		st.Errors++
	}
	if rec.TargetIP != "" && rec.TargetIP != rec.IP && len(st.Targets) < 6 && !slices.Contains(st.Targets, rec.TargetIP) {
		st.Targets = append(st.Targets, rec.TargetIP)
	}
	if rec.Host != "" && len(st.Hosts) < 6 && !slices.Contains(st.Hosts, rec.Host) {
		st.Hosts = append(st.Hosts, rec.Host)
	}
}

func topIPAgg(m map[string]*ipAggItem, limit int) []ipAggItem {
	// Sort pointers rather than repeatedly copying the large aggregate values.
	ranked := make([]*ipAggItem, 0, len(m))
	for _, item := range m {
		ranked = append(ranked, item)
	}
	slices.SortFunc(ranked, func(a, b *ipAggItem) int {
		if a.Requests != b.Requests {
			return b.Requests - a.Requests
		}
		if a.LastSeen != b.LastSeen {
			return strings.Compare(b.LastSeen, a.LastSeen)
		}
		return strings.Compare(a.IP, b.IP)
	})
	out := make([]ipAggItem, min(limit, len(ranked)))
	for i, item := range ranked[:len(out)] {
		slices.SortFunc(item.Clients, func(a, b clientCount) int {
			if a.Requests != b.Requests {
				return b.Requests - a.Requests
			}
			return strings.Compare(a.Name, b.Name)
		})
		out[i] = *item
	}
	return out
}

// Pair exactly one fast/full success within a short window. Never group by IP
// alone: simultaneous tabs and NAT clients must count as independent actions.
type lookupPair uint64
type pendingLookup struct {
	mode    string
	expires time.Time
}

func (t *liveTelemetry) pairLookup(now time.Time, rec visitRecord, id string) bool {
	if rec.Mode == "" || rec.IP == "" || len(id) != 32 || strings.Trim(id, "0123456789abcdef") != "" {
		return false
	}
	key := lookupPair(t.ipHash("query|"+rec.Host+"|"+rec.IP+"|"+rec.TargetIP, id))
	t.mu.Lock()
	defer t.mu.Unlock()
	if prev, ok := t.pending[key]; ok && prev.expires.After(now) && prev.mode != rec.Mode {
		delete(t.pending, key)
		return true
	}
	if len(t.pending) >= maxPendingLookups && !now.Before(t.nextSweep) {
		t.nextSweep = now.Add(time.Second)
		for k, p := range t.pending {
			if !p.expires.After(now) {
				delete(t.pending, k)
			}
		}
	}
	if len(t.pending) < maxPendingLookups {
		t.pending[key] = pendingLookup{rec.Mode, now.Add(time.Minute)}
	}
	return false
}

func (t *liveTelemetry) pushVisit(rec visitRecord) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.seq++
	rec.ID = t.seq
	if len(t.ring) >= maxVisitRing {
		t.ring[t.head] = rec
		t.head = (t.head + 1) % maxVisitRing
	} else {
		t.ring = append(t.ring, rec)
	}
}

// visitSnapshot copies the ring in chronological order for all readers.
func (t *liveTelemetry) visitSnapshot() []visitRecord {
	t.mu.Lock()
	defer t.mu.Unlock()
	snap := make([]visitRecord, len(t.ring))
	n := copy(snap, t.ring[t.head:])
	copy(snap[n:], t.ring[:t.head])
	return snap
}

func (t *liveTelemetry) overview(usage usageReport, hostFilter string, seedHosts []string, now time.Time) liveOverview {
	ring := t.visitSnapshot()

	today := now.In(usageZone).Format(time.DateOnly)
	cut30 := now.In(usageZone).AddDate(0, 0, -29).Format(time.DateOnly)
	yest := now.In(usageZone).AddDate(0, 0, -1).Format(time.DateOnly)
	cut7 := now.In(usageZone).AddDate(0, 0, -6).Format(time.DateOnly)

	hostOrder := make([]string, 0, 8)
	hostSeen := make(map[string]int)
	addHost := func(raw string, rank int) {
		h := validUsageHost(raw)
		if h == "" {
			return
		}
		if _, exists := hostSeen[h]; !exists {
			hostSeen[h] = rank
			hostOrder = append(hostOrder, h)
		}
	}
	for i, h := range seedHosts {
		addHost(h, i)
	}
	for h := range usage.ByHost {
		addHost(h, 100)
	}
	recentByHost := make(map[string]int)
	for _, r := range ring {
		if r.Host != "" {
			addHost(r.Host, 200)
			recentByHost[r.Host]++
		}
	}

	hosts := make([]hostStatItem, 0, len(hostOrder))
	for _, h := range hostOrder {
		var tUV, req30 uint64
		uv30, partial := windowUV(usage.ByHost[h], cut30, today)
		for _, d := range usage.ByHost[h] {
			if d.Date == today {
				tUV = d.UV
			}
			req30 += d.PageViews + d.Lookups + d.PairedRequests + d.Probes + d.Errors
		}
		hosts = append(hosts, hostStatItem{
			Host:    h,
			TodayUV: tUV,
			UV30d:   uv30, UV30Partial: partial,
			Requests30d: req30,
			RecentCount: recentByHost[h],
		})
	}
	slices.SortStableFunc(hosts, func(a, b hostStatItem) int {
		ra, rb := hostSeen[a.Host], hostSeen[b.Host]
		if (ra < 100 || rb < 100) && ra != rb {
			return ra - rb
		}
		if a.Requests30d != b.Requests30d {
			if a.Requests30d > b.Requests30d {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Host, b.Host)
	})

	hf := validUsageHost(hostFilter)
	days := usage.Days
	if hf != "" {
		days = usage.ByHost[hf]
	}
	var todayUV, yestUV uint64
	for _, d := range days {
		if d.Date == today {
			todayUV = d.UV
		}
		if d.Date == yest {
			yestUV = d.UV
		}
	}
	uv7, partial7 := windowUV(days, cut7, today)
	uv30, partial30 := windowUV(days, cut30, today)
	hRegions := make(map[string]*distCounter)
	hASNs := make(map[string]*distCounter)
	hClients := make(map[string]*distCounter)
	hIPAgg := make(map[string]*ipAggItem)
	records := ring[:0]
	for _, r := range ring {
		if hf != "" && r.Host != hf {
			continue
		}
		records = append(records, r)
		regionKey := r.Country
		if regionKey == "" {
			regionKey = r.Location
		}
		bumpDist(hRegions, regionKey, r.CC, r.IP)
		bumpDist(hASNs, strings.TrimSpace(r.ASN+" "+r.ISP), "", r.IP)
		bumpDist(hClients, strings.TrimSpace(r.OS+" · "+r.Browser), "", r.IP)
		bumpIPAggMap(hIPAgg, r)
	}
	return liveOverview{
		ActiveHost: hf, UV7Partial: partial7, UV30Partial: partial30, Quality: summarizeQuality(records),
		TodayUV:     todayUV,
		YestUV:      yestUV,
		UV7d:        uv7,
		UV30d:       uv30,
		RecentCount: len(records),
		Hosts:       hosts,
		Regions:     topDist(hRegions, 12),
		ASNs:        topDist(hASNs, 12),
		Clients:     topDist(hClients, 12),
		TopIPs:      topIPAgg(hIPAgg, 100),
	}
}

type visitQuery struct {
	Page  int
	Size  int
	Host  string
	Q     string
	Kind  string
	From  string
	To    string
	Today bool
	Err   bool
	Sort  string
	Order string
}

func (t *liveTelemetry) queryVisits(q visitQuery, now time.Time) ([]visitRecord, int) {
	snap := t.visitSnapshot()

	today := now.In(usageZone).Format(time.DateOnly)
	hf := validUsageHost(q.Host)
	kw := strings.ToLower(strings.TrimSpace(q.Q))
	filtered := make([]visitRecord, 0, len(snap))
	for i := len(snap) - 1; i >= 0; i-- {
		r := snap[i]
		if hf != "" && r.Host != hf {
			continue
		}
		if q.Today && r.Day != today {
			continue
		}
		if q.Err && r.Status < 400 && r.Kind != "error" {
			continue
		}
		if q.Kind != "" {
			switch q.Kind {
			case "cli_json":
				if r.Kind != "cli" {
					continue
				}
			default:
				if r.Kind != q.Kind {
					continue
				}
			}
		}
		if q.From != "" && r.Day < q.From {
			continue
		}
		if q.To != "" && r.Day > q.To {
			continue
		}
		if kw != "" {
			hay := strings.ToLower(r.Host + " " + r.IP + " " + r.TargetIP + " " + r.Location + " " + r.ASN + " " + r.ISP + " " + r.OS + " " + r.Browser + " " + r.Device + " " + r.Proto + " " + r.TLS + " " + r.Source + " " + r.Language + " " + r.TargetLabel)
			if !strings.Contains(hay, kw) {
				continue
			}
		}
		filtered = append(filtered, r)
	}

	asc := q.Order == "asc"
	switch q.Sort {
	case "ms":
		slices.SortStableFunc(filtered, func(a, b visitRecord) int {
			if asc {
				return int(a.Ms - b.Ms)
			}
			return int(b.Ms - a.Ms)
		})
	default:
		if asc {
			slices.Reverse(filtered)
		}
	}

	total := len(filtered)
	size := max(1, min(100, q.Size))
	page := max(1, q.Page)
	if page > (total+size-1)/size {
		return []visitRecord{}, total
	}
	start := (page - 1) * size
	end := min(total, start+size)
	return filtered[start:end], total
}

func (t *liveTelemetry) visitorHistory(ip string) []visitRecord {
	snap := t.visitSnapshot()

	var out []visitRecord
	for i := len(snap) - 1; i >= 0; i-- {
		if snap[i].IP == ip || snap[i].TargetIP == ip {
			out = append(out, snap[i])
			if len(out) >= 100 {
				break
			}
		}
	}
	return out
}

// Brute-force login protection: 3 failures -> 1h lock -> +3 failures -> 3h lock -> +3 failures -> permanent block.
func (t *liveTelemetry) checkIPBlock(ip string, now time.Time) (blocked bool, retrySec int, msg string) {
	if ip == "" {
		return false, 0, ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	b, ok := t.blocks[ip]
	if !ok {
		return false, 0, ""
	}
	if b.permanent {
		return true, 3600, "该 IP 因多次登录失败已被永久封锁"
	}
	if now.Before(b.blockedUntil) {
		rem := int(b.blockedUntil.Sub(now).Seconds()) + 1
		return true, rem, fmt.Sprintf("登录失败过多，已锁定至 %s", b.blockedUntil.In(usageZone).Format("15:04:05"))
	}
	return false, 0, ""
}

func (t *liveTelemetry) recordLoginAttempt(now time.Time, ip, loc, username string, ok bool, reason string, threshold int) {
	t.mu.Lock()
	defer t.mu.Unlock()

	entry := loginLogEntry{
		Time:     now.In(usageZone).Format("2006-01-02 15:04:05"),
		IP:       ip,
		Location: loc,
		Username: username,
		OK:       ok,
		Reason:   reason,
	}
	if len(t.loginLogs) >= maxLoginLogs {
		copy(t.loginLogs, t.loginLogs[1:])
		t.loginLogs[len(t.loginLogs)-1] = entry
	} else {
		t.loginLogs = append(t.loginLogs, entry)
	}

	if ip == "" {
		return
	}
	if ok {
		delete(t.blocks, ip)
		return
	}
	b, exists := t.blocks[ip]
	if !exists {
		if len(t.blocks) >= 2000 {
			return
		}
		b = &ipBlockState{ip: ip}
		t.blocks[ip] = b
	}
	b.location = loc
	b.updatedAt = now
	b.failCount++
	if threshold <= 0 {
		threshold = 3
	}
	if b.failCount >= threshold {
		b.failCount = 0
		b.strike++
		switch {
		case b.strike == 1:
			b.blockedUntil = now.Add(time.Hour)
		case b.strike == 2:
			b.blockedUntil = now.Add(3 * time.Hour)
		default:
			b.permanent = true
		}
	}
}

func (t *liveTelemetry) listIPBlocks() []ipBlockEntry {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]ipBlockEntry, 0, len(t.blocks))
	for _, b := range t.blocks {
		until := ""
		if !b.blockedUntil.IsZero() {
			until = b.blockedUntil.In(usageZone).Format("2006-01-02 15:04:05")
		}
		out = append(out, ipBlockEntry{
			IP:           b.ip,
			Location:     b.location,
			FailCount:    b.failCount,
			Strike:       b.strike,
			BlockedUntil: until,
			Permanent:    b.permanent,
			UpdatedAt:    b.updatedAt.In(usageZone).Format("2006-01-02 15:04:05"),
		})
	}
	slices.SortFunc(out, func(a, b ipBlockEntry) int { return strings.Compare(b.UpdatedAt, a.UpdatedAt) })
	return out
}

func (t *liveTelemetry) unblockIP(ip string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.blocks[ip]; !ok {
		return false
	}
	delete(t.blocks, ip)
	return true
}

func (t *liveTelemetry) listLoginLogs() []loginLogEntry {
	t.mu.Lock()
	snap := slices.Clone(t.loginLogs)
	t.mu.Unlock()
	slices.Reverse(snap)
	return snap
}

var (
	reIOSOS        = regexp.MustCompile(`(?:iPhone|iPad|iPod)[^)]*?OS (\d+(?:[._]\d+){1,2})`)
	reSafVer       = regexp.MustCompile(`\bVersion/(\d+\.\d+(?:\.\d+)?)`)
	reAndroid      = regexp.MustCompile(`Android (\d+(?:\.\d+)?)`)
	reMacOSX       = regexp.MustCompile(`Mac OS X (\d+[._]\d+)`)
	reMajorBrowser = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"Samsung Internet", regexp.MustCompile(`SamsungBrowser/(\d{1,3})\b`)},
		{"华为浏览器", regexp.MustCompile(`HuaweiBrowser/(\d{1,3})\b`)},
		{"UC 浏览器", regexp.MustCompile(`UCBrowser/(\d{1,3})\b`)},
		{"QQ 浏览器", regexp.MustCompile(`MQQBrowser/(\d{1,3})\b`)},
		{"微信", regexp.MustCompile(`MicroMessenger/(\d+\.\d+)`)},
		{"Edge", regexp.MustCompile(`Edg(?:iOS|A)?/(\d+)`)},
		{"Opera", regexp.MustCompile(`(?:OPR|OPiOS)/(\d+)`)},
		{"Chrome iOS", regexp.MustCompile(`CriOS/(\d+)`)},
		{"Firefox iOS", regexp.MustCompile(`FxiOS/(\d+)`)},
		{"Firefox", regexp.MustCompile(`Firefox/(\d+)`)},
		{"Chrome", regexp.MustCompile(`Chrome/(\d+)`)},
	}
)

func parseVerTuple3(raw string) ([3]int, string) {
	parts := strings.FieldsFunc(raw, func(r rune) bool { return r == '.' || r == '_' })
	var v [3]int
	for i := 0; i < len(parts) && i < 3; i++ {
		n, _ := strconv.Atoi(parts[i])
		v[i] = n
	}
	if v[2] > 0 {
		return v, fmt.Sprintf("%d.%d.%d", v[0], v[1], v[2])
	}
	return v, fmt.Sprintf("%d.%d", v[0], v[1])
}

func cmpTuple3(a, b [3]int) int {
	for i := range 3 {
		if a[i] != b[i] {
			return a[i] - b[i]
		}
	}
	return 0
}

// parseUABrief maps a raw User-Agent to clean canonical (OS, Client) labels without
// echoing arbitrary user-controlled substrings into telemetry.
func parseUABrief(uaRaw string) (string, string) {
	ua := strings.TrimSpace(uaRaw)
	if ua == "" {
		return "未知系统", "空 UA"
	}
	low := strings.ToLower(ua)
	for _, group := range [][]clientToken{headlessTokens, cliTokens} {
		for _, token := range group {
			if strings.Contains(low, token.sub) {
				return "CLI / 自动化", token.label
			}
		}
	}

	osLbl := "未知系统"
	mIOS := reIOSOS.FindStringSubmatch(ua)
	var mSaf []string
	if strings.Contains(ua, "Safari/") && !strings.Contains(ua, "CriOS/") && !strings.Contains(ua, "FxiOS/") &&
		!strings.Contains(ua, "EdgiOS/") && !strings.Contains(ua, "OPiOS/") && !strings.Contains(ua, "Android") {
		mSaf = reSafVer.FindStringSubmatch(ua)
	}
	if len(mIOS) > 1 || (strings.Contains(ua, "iPad") && len(mSaf) > 1) {
		dev := "iOS"
		if strings.Contains(ua, "iPad") {
			dev = "iPadOS"
		}
		var verStr string
		if len(mIOS) > 1 && len(mSaf) > 1 {
			vOS, sOS := parseVerTuple3(mIOS[1])
			vSF, sSF := parseVerTuple3(mSaf[1])
			if cmpTuple3(vSF, vOS) > 0 {
				verStr = sSF + "（由 Safari 估计）"
			} else {
				verStr = sOS
			}
		} else if len(mSaf) > 1 {
			_, verStr = parseVerTuple3(mSaf[1])
		} else if len(mIOS) > 1 {
			_, verStr = parseVerTuple3(mIOS[1])
		}
		osLbl = strings.TrimSpace(dev + " " + verStr)
	} else if strings.Contains(ua, "HarmonyOS") || strings.Contains(ua, "OpenHarmony") {
		osLbl = "HarmonyOS"
	} else if m := reAndroid.FindStringSubmatch(ua); len(m) > 1 {
		osLbl = "Android " + m[1]
	} else if strings.Contains(ua, "Android") {
		osLbl = "Android"
	} else if strings.Contains(ua, "Windows NT 10.0") {
		osLbl = "Windows 10/11"
	} else if strings.Contains(ua, "Windows NT") {
		osLbl = "Windows"
	} else if m := reMacOSX.FindStringSubmatch(ua); len(m) > 1 {
		mv := strings.ReplaceAll(m[1], "_", ".")
		if mv == "10.15" {
			osLbl = "macOS 10.15+"
		} else {
			osLbl = "macOS " + mv
		}
	} else if strings.Contains(ua, "CrOS") {
		osLbl = "ChromeOS"
	} else if strings.Contains(ua, "Linux") {
		osLbl = "Linux"
	}

	brLbl := "Web 浏览器"
	matched := false
	for _, b := range reMajorBrowser {
		if m := b.re.FindStringSubmatch(ua); len(m) > 1 {
			brLbl = b.name + " " + m[1]
			matched = true
			break
		}
	}
	if !matched {
		if len(mSaf) > 1 {
			parts := strings.Split(mSaf[1], ".")
			if len(parts) >= 2 {
				brLbl = "Safari " + parts[0] + "." + parts[1]
			} else {
				brLbl = "Safari " + mSaf[1]
			}
		} else if strings.Contains(ua, "Safari/") {
			brLbl = "Safari / WebKit"
		}
	}
	return osLbl, brLbl
}

type ipSummary struct {
	CC       string `json:"cc,omitempty"`
	Country  string `json:"country"`
	Location string `json:"location"`
	ASN      string `json:"asn"`
	ISP      string `json:"isp"`
	Label    string `json:"label"`
	Prefix   string `json:"prefix,omitempty"`
}

func (s *Server) offlineIPSummary(addr netip.Addr) ipSummary {
	if !addr.IsValid() || s == nil || s.Lookup == nil || s.Lookup.Data == nil {
		return ipSummary{}
	}
	res := s.Lookup.Lookup(context.Background(), addr, false)
	if res == nil {
		return ipSummary{}
	}
	var locParts []string
	for _, p := range []string{res.Geo.Country, res.Geo.Region, res.Geo.City} {
		p = strings.TrimSpace(p)
		if p != "" && (len(locParts) == 0 || locParts[len(locParts)-1] != p) {
			locParts = append(locParts, p)
		}
	}
	asn := ""
	if res.Network.ASN > 0 {
		asn = "AS" + strconv.Itoa(res.Network.ASN)
	}
	isp := firstNonEmptyStr(res.Network.ISP, res.Network.ASName, res.Network.Org)
	lbl := firstNonEmptyStr(res.Verdict.TypeLabel, res.Verdict.Label)
	return ipSummary{
		CC:       strings.ToUpper(strings.TrimSpace(res.Geo.CountryCode)),
		Country:  res.Geo.Country,
		Location: strings.Join(locParts, " · "),
		ASN:      asn,
		ISP:      isp,
		Label:    lbl,
		Prefix:   firstNonEmptyStr(res.Network.BGPPrefix, res.Network.Prefix),
	}
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func (panel *AdminPanel) observeRequest(srv *Server, r *http.Request, status int, contentType string, elapsed time.Duration) {
	if panel == nil {
		return
	}
	now := time.Now()
	pattern := r.Pattern
	var usageKind, eventKind string
	var isCLI, isTarget bool

	switch pattern {
	case "GET /{$}", "GET /{ip}":
		if status == http.StatusNotFound {
			return
		}
		if status == http.StatusOK && strings.HasPrefix(contentType, "text/html;") {
			usageKind = "view"
			eventKind = "view"
		} else if status >= 400 {
			usageKind = "error"
			eventKind = "error"
		} else if status >= 200 && status < 300 {
			usageKind = "lookup"
			eventKind = "cli"
			isCLI = true
		} else {
			return
		}
	case "GET /json", "GET /json/{ip}":
		if status >= 400 {
			usageKind = "error"
			eventKind = "error"
		} else if status >= 200 && status < 300 {
			usageKind = "lookup"
			eventKind = "cli"
			isCLI = true
		} else {
			return
		}
	case "GET /api/lookup":
		if status >= 400 {
			usageKind = "error"
			eventKind = "error"
		} else if status >= 200 && status < 300 {
			usageKind = "lookup"
			eventKind = "self_lookup"
		} else {
			return
		}
	case "GET /api/probe":
		if status >= 400 {
			usageKind = "error"
			eventKind = "error"
		} else if status >= 200 && status < 300 {
			usageKind = "probe"
			eventKind = "probe"
		} else {
			return
		}
	default:
		return
	}

	clientAddr := srv.clientIP(r).Unmap().WithZone("")
	clientIP := ""
	if clientAddr.IsValid() {
		clientIP = clientAddr.String()
	}
	rawTarget := strings.TrimSpace(r.PathValue("ip"))
	if rawTarget == "" && pattern != "GET /api/probe" && usageKind != "view" {
		rawTarget = strings.TrimSpace(r.URL.Query().Get("ip"))
	}
	var targetAddr netip.Addr
	targetIP := ""
	if rawTarget != "" {
		if parsed, err := netip.ParseAddr(strings.Trim(rawTarget, "[]")); err == nil {
			targetAddr = parsed.Unmap().WithZone("")
			targetIP = targetAddr.String()
			if targetAddr != clientAddr {
				isTarget = true
				if eventKind == "self_lookup" {
					eventKind = "target_lookup"
				}
			}
		}
	}

	reqHost := validUsageHost(r.Host)
	cSum := srv.offlineIPSummary(clientAddr)
	targetLabel := cSum.Label
	if isTarget && targetAddr.IsValid() {
		tSum := srv.offlineIPSummary(targetAddr)
		targetLabel = tSum.Label
	} else if targetIP == "" {
		targetIP = clientIP
	}
	info := srv.requestInfo(r)
	rec := visitRecord{
		Device:      info.Device,
		Proto:       info.HTTP,
		TLS:         info.TLS,
		Source:      info.Site,
		Language:    strings.SplitN(info.Language, "-", 2)[0],
		Time:        now.In(usageZone).Format("2006-01-02 15:04:05"),
		Day:         now.In(usageZone).Format(time.DateOnly),
		Host:        reqHost,
		IP:          clientIP,
		CC:          cSum.CC,
		Location:    cSum.Location,
		Country:     cSum.Country,
		ASN:         cSum.ASN,
		ISP:         cSum.ISP,
		Kind:        eventKind,
		TargetIP:    targetIP,
		TargetLabel: targetLabel,
		OS:          info.OS,
		Browser:     info.Browser,
		Status:      status,
		Ms:          elapsed.Milliseconds(),
	}
	if pattern == "GET /api/lookup" {
		rec.Mode = "full"
		if r.URL.Query().Get("mode") == "fast" {
			rec.Mode = "fast"
		}
		if usageKind == "lookup" {
			rec.Paired = panel.live.pairLookup(now, rec, r.Header.Get("X-Lookup-ID"))
		}
	}
	if pattern == "GET /api/probe" {
		rec.Mode = "tls"
		if r.URL.Query().Get("tls") == "0" {
			rec.Mode = "http"
		}
	}
	panel.usage.recordDetailed(now, rec, usageKind, isCLI, isTarget)
	panel.live.pushVisit(rec)
}
