package server

import (
	"crypto/tls"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/zzusec/ip-lookup/internal/model"
)

func option(s string, options ...string) string {
	if slices.Contains(options, s) {
		return s
	}
	return ""
}

var languagePattern = regexp.MustCompile("^[a-z]{2,3}(-[a-z0-9]{1,8})*$")
var clientHintPattern = regexp.MustCompile(`^"(Chromium|Google Chrome|Microsoft Edge|Opera|Brave)";[ \t]*v="([0-9]{1,3})"$`)
var cipherPattern = regexp.MustCompile("^[A-Za-z0-9_-]{1,80}$")

// Parse only supported negotiation tokens, with q=0 meaning disabled.
func preferences(header string, languages bool) string {
	var values []string
	best := 0.0
	for _, item := range strings.Split(strings.ToLower(cleanHeaderToken(header, 512)), ",") {
		name, params, has := strings.Cut(item, ";")
		name = strings.TrimSpace(name)
		q := 1.0
		if has {
			v, ok := strings.CutPrefix(strings.TrimSpace(params), "q=")
			n, err := strconv.ParseFloat(v, 64)
			if !ok || err != nil || !(n > 0 && n <= 1) {
				continue
			}
			q = n
		}
		if languages {
			if q > best && len(name) <= 35 && languagePattern.MatchString(name) {
				values = []string{name}
				best = q
			}
		} else if option(name, "br", "zstd", "gzip", "deflate", "identity", "*") != "" && !slices.Contains(values, name) {
			values = append(values, name)
		}
	}
	return strings.Join(values, ", ")
}

func (s *Server) requestInfo(r *http.Request) model.RequestInfo {
	h := r.Header.Get
	ua := cleanHeaderToken(h("User-Agent"), 512)
	low := strings.ToLower(ua)
	osName, br := parseUABrief(ua)
	d := model.RequestInfo{
		Source: "direct", HTTP: r.Proto, OS: osName, Browser: br,
		Platform:  option(strings.Trim(h("Sec-CH-UA-Platform"), "\""), "Android", "Chrome OS", "Chromium OS", "iOS", "Linux", "macOS", "Windows"),
		Site:      option(h("Sec-Fetch-Site"), "same-origin", "same-site", "cross-site", "none"),
		Mode:      option(h("Sec-Fetch-Mode"), "navigate", "cors", "same-origin", "no-cors", "websocket"),
		Dest:      option(h("Sec-Fetch-Dest"), "document", "empty", "iframe", "image", "script", "style", "worker", "object", "embed"),
		Activated: h("Sec-Fetch-User") == "?1",
		SaveData:  h("Save-Data") == "on", GPC: h("Sec-GPC") == "1",
		Purpose:  option(firstNonEmptyStr(h("Sec-Purpose"), h("Purpose")), "prefetch", "prefetch;prerender", "prerender"),
		Language: preferences(h("Accept-Language"), true),
		Encoding: preferences(h("Accept-Encoding"), false),
	}
	d.BrowserHints = parseBrowserHints(h("Sec-CH-UA"))
	if v := h("Sec-CH-UA-Mobile"); v == "?0" || v == "?1" {
		d.Mobile = new(v == "?1")
	}
	for _, app := range []struct{ token, name string }{
		{"wxwork/", "企业微信"}, {"micromessenger/", "微信"}, {"dingtalk/", "钉钉"}, {" qq/", "QQ"}, {"; wv)", "Android WebView"},
	} {
		if strings.Contains(low, app.token) {
			d.App = app.name
			break
		}
	}
	switch {
	case osName == "CLI / 自动化" || slices.ContainsFunc(cliTokens, func(c struct{ sub, label string }) bool { return strings.Contains(low, c.sub) }):
		d.Device = "CLI / SDK / 自动化"
	case strings.Contains(low, "ipad") || strings.Contains(low, "tablet"):
		d.Device = "平板"
	case strings.Contains(low, "mobile") || strings.Contains(low, "iphone") || d.Mobile != nil && *d.Mobile:
		d.Device = "移动端"
	case strings.Contains(low, "android"):
		d.Device = "安卓大屏 / 未知"
	case strings.Contains(low, "windows") || strings.Contains(low, "macintosh") || strings.Contains(low, "x11"):
		d.Device = "桌面端"
	default:
		d.Device = "未知"
	}

	if r.TLS != nil {
		d.TLS = tlsVersionName(r.TLS.Version)
		d.ALPN = option(r.TLS.NegotiatedProtocol, "http/1.1", "h2", "h3")
		d.Cipher = tls.CipherSuiteName(r.TLS.CipherSuite)
		d.Resumed = new(r.TLS.DidResume)
	} else if s.TrustProxy && remotePeer(r).IsLoopback() {
		d.Source = "proxy"
		d.HTTP = ""
		if s.TrustEdgeMetadata {
			d.HTTP = option(h("X-Edge-HTTP"), "HTTP/1.0", "HTTP/1.1", "HTTP/2.0", "HTTP/3.0")
			if s.forwardedProto(r) == "https" {
				d.TLS = option(h("X-Edge-TLS"), "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")
				d.ALPN = option(h("X-Edge-ALPN"), "http/1.1", "h2", "h3")
				if v := h("X-Edge-Cipher"); cipherPattern.MatchString(v) {
					d.Cipher = v
				}
				if v := h("X-Edge-Resumed"); v == "r" || v == "." {
					d.Resumed = new(v == "r")
				}
			}
			if n, err := strconv.ParseUint(h("X-Edge-Requests"), 10, 32); err == nil && n > 0 {
				d.Reused = new(n > 1)
			}
			if d.HTTP != "" && d.HTTP != "HTTP/3.0" {
				d.RTTMicros = edgeRTT(h("X-Edge-RTT"))
				d.RTTVarMicros = edgeRTT(h("X-Edge-RTTVar"))
			}
		}
	}
	return d
}

func parseBrowserHints(raw string) string {
	if len(raw) > 512 {
		return ""
	}
	var brands []string
	for item := range strings.SplitSeq(raw, ",") {
		if m := clientHintPattern.FindStringSubmatch(strings.TrimSpace(item)); m != nil {
			brand := m[1] + " " + m[2]
			if !slices.Contains(brands, brand) {
				brands = append(brands, brand)
			}
		}
	}
	return strings.Join(brands, " / ")
}

func edgeRTT(v string) int {
	if n, err := strconv.ParseUint(v, 10, 32); err == nil && n < 60_000_000 {
		return int(n)
	}
	return 0
}
