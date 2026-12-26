package sources

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

// ipdataProxy queries ipdata.co through a proxy that shares one quota between
// sites. It returns nil unless a key and an https URL are configured.
//
// The proxy may answer from another address of the same network (scope
// "network"). Such an answer describes only the network; everything about the
// address itself is unmeasured, which must never read as "no risk".
func ipdataProxy(base, key string) *Provider {
	if base == "" || key == "" {
		return nil
	}
	u, err := url.Parse(strings.TrimRight(base, "/"))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		slog.Warn("IPDATA_URL must be a plain https URL; ipdata.co proxy disabled")
		return nil
	}
	hdr := map[string]string{"Authorization": "Bearer " + key}
	var authFailed atomic.Int64 // unix time until which the key is not tried again
	return &Provider{Name: "ipdata.co", Homepage: "https://ipdata.co", Kind: "online", Keyed: true,
		// The window ends at 00:00 UTC, when the shared quota resets as well.
		Limit: NewLimiter(300, 24*time.Hour, "300/天（多站共用）"), TTL: 24 * time.Hour, Timeout: 2500 * time.Millisecond,
		Merge: true, Optional: true,
		Fetch: func(ctx context.Context, c *Client, q Query) ([]byte, error) {
			errAuth := errors.New("ipdata.co 密钥无效（HTTP 401）")
			if time.Now().Unix() < authFailed.Load() {
				return nil, errAuth
			}
			raw, err := c.Get(ctx, u.String()+"/"+q.Addr.Unmap().WithZone("").String(), hdr, false)
			if err != nil {
				switch err.Error() {
				case "HTTP 400":
					return nil, ErrNotFound
				case "HTTP 401":
					authFailed.Store(time.Now().Add(time.Hour).Unix())
					slog.Warn("ipdata.co proxy rejected IPDATA_KEY; paused for an hour")
					return nil, errAuth
				}
				if errors.Is(err, ErrQuota) || errors.Is(err, ErrNotFound) || ctx.Err() != nil {
					return nil, err
				}
				return nil, errors.New(strings.ReplaceAll(err.Error(), key, "[redacted]"))
			}
			return ipdataFromProxy(q.Addr.Unmap(), raw)
		},
		Apply: func(o *Out, q Query, raw []byte) error {
			if err := ipdataApply(o, q, raw, true); err != nil {
				return err
			}
			o.Hint("source_note:ipdata.co", ipdataUnmeasured(raw))
			return nil
		}}
}

type ipdataThreat struct {
	VPN        *bool `json:"is_vpn"`
	Proxy      *bool `json:"is_proxy"`
	Tor        *bool `json:"is_tor"`
	Relay      *bool `json:"is_icloud_relay"`
	Datacenter *bool `json:"is_datacenter"`
	Abuser     *bool `json:"is_known_abuser"`
	Scores     struct {
		Trust *int `json:"trust_score"`
	} `json:"scores"`
}

// ipdataFromProxy rewrites a proxy answer into the ipdata.co document that
// applyIPData and reputationData already validate. Unknown stays null.
func ipdataFromProxy(addr netip.Addr, raw []byte) ([]byte, error) {
	var d struct {
		IP, Scope, ASN, ASName, Org, Route, ASNType, CompanyType, CountryCode, Carrier string
		TrustScore                                                                     *int
		Threat                                                                         *struct{ VPN, Proxy, Tor, Relay, Datacenter, Abuser *bool }
	}
	if json.Unmarshal(raw, &d) != nil {
		return nil, errors.New("invalid ipdata.co response")
	}
	ip, _ := netip.ParseAddr(d.IP)
	route, _ := netip.ParsePrefix(d.Route)
	same := ip.IsValid() && ip.Unmap() == addr
	switch d.Scope {
	case "ip":
		if !same {
			return nil, errors.New("ipdata.co answered for another address")
		}
	case "network":
		if !same && !(route.IsValid() && route.Contains(addr)) {
			return nil, errors.New("ipdata.co answered for another network")
		}
		// Null by contract; dropped here so a server mistake cannot leak in.
		d.CountryCode, d.Carrier, d.TrustScore, d.Threat = "", "", nil, nil
	default:
		return nil, errors.New("ipdata.co answer has an unknown scope")
	}
	out := map[string]any{
		"ip": addr.String(), "country_code": d.CountryCode,
		"asn":     map[string]string{"asn": d.ASN, "name": d.ASName, "route": d.Route, "type": d.ASNType},
		"company": map[string]string{"name": d.Org, "type": d.CompanyType},
		"carrier": map[string]string{"name": d.Carrier},
	}
	t := ipdataThreat{}
	if x := d.Threat; x != nil {
		t.VPN, t.Proxy, t.Tor, t.Relay, t.Datacenter, t.Abuser = x.VPN, x.Proxy, x.Tor, x.Relay, x.Datacenter, x.Abuser
	}
	t.Scores.Trust = d.TrustScore
	out["threat"] = t
	return json.Marshal(out)
}

// ipdataUnmeasured names the anonymity checks the answer leaves open.
func ipdataUnmeasured(raw []byte) string {
	var d struct{ Threat ipdataThreat }
	json.Unmarshal(raw, &d)
	var open []string
	for _, f := range []struct {
		value *bool
		name  string
	}{{d.Threat.VPN, "VPN"}, {d.Threat.Proxy, "代理"}, {d.Threat.Tor, "Tor"}} {
		if f.value == nil {
			open = append(open, f.name)
		}
	}
	if len(open) == 0 {
		return ""
	}
	return strings.Join(open, " / ") + "：未测"
}
