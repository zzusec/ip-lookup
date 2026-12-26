package lookup

import (
	"cmp"
	"math"
	"slices"
	"strings"

	"github.com/zzusec/ip-lookup/internal/model"
)

// geoRank keeps the offline databases, which are always present, first.
func geoRank(source string) int {
	if i := slices.Index([]string{"Merged-IP", "DB-IP City Lite", "ip2region"}, source); i >= 0 {
		return i
	}
	return 3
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
		if name[c] == "" || (!hasCJK(name[c]) && hasCJK(n)) {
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
		if g.Country == "" {
			g.Country = name[strings.ToUpper(g.CountryCode)]
		}
	}
	if r.Geo.Country == "" && r.Geo.CountryCode != "" {
		r.Geo.Country = name[strings.ToUpper(r.Geo.CountryCode)]
	}
}

// countryVoters are the sources that may overrule the country of Merged-IP.
// Left out are ip.sb, which serves the same GeoLite2 data as Merged-IP, and
// ip2region, 纯真 and 百度, which are weak outside China.
var countryVoters = []string{"Merged-IP", "DB-IP City Lite", "ip-api.com", "ipinfo.io", "ipwho.is",
	"IP2Location.io", "ipapi.is", "ipyou.net", "proxycheck.io", "ipapi.co"}

// voteCountry returns the country that at least two thirds of five or more
// voters agree on, or "".
func voteCountry(list []model.GeoSource) string {
	votes, total := map[string]int{}, 0
	for _, g := range list {
		if len(g.CountryCode) == 2 && slices.Contains(countryVoters, g.Source) {
			votes[strings.ToUpper(g.CountryCode)]++
			total++
		}
	}
	for cc, n := range votes {
		if total >= 5 && n*3 >= total*2 {
			return cc
		}
	}
	return ""
}

// settleGeo decides the final location. The operator's own geofeed (RFC 8805),
// named by feed, wins; next a clear majority for another country; otherwise
// Merged-IP stands and only its gaps are filled.
func settleGeo(r *model.Result, feed string) {
	fillCountries(r)
	if i := slices.IndexFunc(r.GeoSources, func(g model.GeoSource) bool { return g.Source == feed }); feed != "" && i >= 0 {
		f := r.GeoSources[i]
		sameCity := f.City == "" || samePlace(f.City, r.Geo.CityEN) || samePlace(f.City, r.Geo.City)
		if !strings.EqualFold(f.CountryCode, r.Geo.CountryCode) || !sameCity {
			relocate(r, f.CountryCode, f.City)
		}
		r.Geo.Basis = "geofeed"
	} else if cc := voteCountry(r.GeoSources); cc != "" && !strings.EqualFold(cc, r.Geo.CountryCode) {
		relocate(r, cc, "")
		r.Geo.Basis = "consensus"
	}
	if r.Geo.Basis != "geofeed" {
		if s := majorityPoint(r); s != nil {
			g := &r.Geo
			if distanceKm(g.Lat, g.Lon, s.Lat, s.Lon) > 200 {
				g.TimeZone, g.UTCOffset = "", "" // may differ inside large countries
			}
			g.Region, g.City, g.Lat, g.Lon = s.Region, s.City, s.Lat, s.Lon
			g.RegionEN, g.RegionCode, g.CityEN, g.District, g.Postal, g.AccuracyKm = "", "", "", "", "", 0
			g.Basis = "consensus"
		}
	}
	if r.Geo.Basis != "geofeed" {
		fillConsensusGeo(r)
	}
}

// majorityPoint returns a source from the group of places within 50 km of each
// other that more than half of five or more sources agree on, when the current
// point lies outside it. Comparing points instead of names works across
// languages and suburbs. China is left to ip2region, whose records carry no
// coordinates.
func majorityPoint(r *model.Result) *model.GeoSource {
	const near = 50
	cc := r.Geo.CountryCode
	if cc == "" || cc == "CN" {
		return nil
	}
	var pts []*model.GeoSource
	for i := range r.GeoSources {
		s := &r.GeoSources[i]
		if slices.Contains(countryVoters, s.Source) && (s.Lat != 0 || s.Lon != 0) {
			pts = append(pts, s)
		}
	}
	if len(pts) < 5 {
		return nil
	}
	var best *model.GeoSource
	bestVotes := 0
	for _, p := range pts {
		if p.City == "" || !strings.EqualFold(p.CountryCode, cc) {
			continue
		}
		votes := 0
		for _, q := range pts {
			if distanceKm(p.Lat, p.Lon, q.Lat, q.Lon) <= near {
				votes++
			}
		}
		if votes > bestVotes || (votes == bestVotes && trustedGeoWeight[p.Source] > trustedGeoWeight[best.Source]) {
			best, bestVotes = p, votes
		}
	}
	if bestVotes*2 <= len(pts) {
		return nil
	}
	if (r.Geo.Lat != 0 || r.Geo.Lon != 0) && distanceKm(r.Geo.Lat, r.Geo.Lon, best.Lat, best.Lon) <= near {
		return nil
	}
	return best
}

// relocate replaces the whole location by country cc and, when given, city.
// Every field comes from a source that agrees, so names, coordinates and time
// zone never describe different places; what nobody knows stays empty.
func relocate(r *model.Result, cc, city string) {
	old := r.Geo
	g := model.Geo{CountryCode: strings.ToUpper(cc), City: city}
	if strings.EqualFold(old.CountryCode, cc) {
		g.Continent, g.ContinentCode, g.Country, g.CountryEN = old.Continent, old.ContinentCode, old.Country, old.CountryEN
		g.Currency, g.CallingCode = old.Currency, old.CallingCode
	}
	g.Flag, g.IsEU = flag(g.CountryCode), euCountries[g.CountryCode]
	best := -1
	for i, s := range r.GeoSources {
		if !strings.EqualFold(s.CountryCode, cc) || trustedGeoWeight[s.Source] == 0 || (s.Lat == 0 && s.Lon == 0) {
			continue
		}
		if city != "" && !samePlace(s.City, city) {
			continue
		}
		if best < 0 || trustedGeoWeight[s.Source] > trustedGeoWeight[r.GeoSources[best].Source] {
			best = i
		}
	}
	if best >= 0 {
		s := r.GeoSources[best]
		g.Region, g.Lat, g.Lon = s.Region, s.Lat, s.Lon
		if city == "" {
			g.City = s.City
		}
	}
	r.Geo = g
	fillCountries(r)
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
	for _, open := range []string{"(", "（"} {
		if i := strings.Index(s, open); i > 0 {
			s = strings.TrimSpace(s[:i])
		}
	}
	return strings.ToLower(s)
}

// samePlace also accepts a longer official name, Frankfurt am Main for Frankfurt.
func samePlace(a, b string) bool {
	a, b = normPlaceKey(a), normPlaceKey(b)
	return a != "" && b != "" && (a == b || strings.HasPrefix(a, b+" ") || strings.HasPrefix(b, a+" "))
}

// distanceKm is the great-circle distance between two points.
func distanceKm(lat1, lon1, lat2, lon2 float64) float64 {
	const rad = math.Pi / 180
	a := math.Pow(math.Sin((lat2-lat1)*rad/2), 2) +
		math.Cos(lat1*rad)*math.Cos(lat2*rad)*math.Pow(math.Sin((lon2-lon1)*rad/2), 2)
	return 12742 * math.Asin(math.Sqrt(min(a, 1)))
}

// fillConsensusGeo backfills missing Region / City on r.Geo by majority vote
// across trusted geolocation sources when Merged-IP only knows the country.
func fillConsensusGeo(r *model.Result) {
	if r == nil || (r.Geo.City != "" && r.Geo.Region != "") {
		return
	}
	cc := strings.ToUpper(strings.TrimSpace(r.Geo.CountryCode))
	type cluster struct {
		key   string
		votes int
		best  model.GeoSource
		score int
	}
	var clusters []*cluster
	for _, gs := range r.GeoSources {
		w := trustedGeoWeight[gs.Source]
		if w == 0 || (gs.Source == "ip2region" && cc != "CN") {
			continue
		}
		if cc != "" && gs.CountryCode != "" && !strings.EqualFold(gs.CountryCode, cc) {
			continue
		}
		gs.Region, gs.City = strings.TrimSpace(gs.Region), strings.TrimSpace(gs.City)
		if gs.Region == "" && gs.City == "" {
			continue
		}
		// A city far away in another region must not be put next to the region
		// we already have. Names alone cannot tell: they differ by language.
		if r.Geo.Region != "" && normPlaceKey(gs.Region) != normPlaceKey(r.Geo.Region) && r.Geo.Lat != 0 && gs.Lat != 0 &&
			distanceKm(r.Geo.Lat, r.Geo.Lon, gs.Lat, gs.Lon) > 200 {
			continue
		}
		key := normPlaceKey(gs.City)
		if key == "" {
			key = "reg:" + normPlaceKey(gs.Region)
		}
		if hasCJK(gs.Region) || hasCJK(gs.City) {
			w += 4
		}
		if gs.Region != "" && gs.City != "" {
			w += 2
		}
		i := slices.IndexFunc(clusters, func(c *cluster) bool { return c.key == key })
		if i < 0 {
			i, clusters = len(clusters), append(clusters, &cluster{key: key, score: -1})
		}
		c := clusters[i]
		c.votes++
		if w > c.score {
			c.best, c.score = gs, w
		}
	}
	if len(clusters) == 0 {
		return
	}
	// Ties fall to the first cluster in source order, never to map order.
	win := slices.MaxFunc(clusters, func(a, b *cluster) int {
		return cmp.Or(cmp.Compare(a.votes, b.votes), cmp.Compare(a.score, b.score))
	}).best
	if r.Geo.Region == "" {
		r.Geo.Region = win.Region
	}
	if r.Geo.City == "" && win.City != "" {
		r.Geo.City = win.City
		if win.Lat != 0 || win.Lon != 0 { // the old point was only the centre of the country or region
			r.Geo.Lat, r.Geo.Lon, r.Geo.AccuracyKm = win.Lat, win.Lon, 0
		}
	}
}
