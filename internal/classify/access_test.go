package classify

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/zzusec/ip-lookup/internal/model"
)

// labelled.json holds evidence recorded on 2026-12-25 for addresses whose real
// type is known: RIPE Atlas home probes, Mullvad relays, Tor exits and two
// purchased "residential" proxies on backbone networks. Addresses are left out.
func TestLabelledAddresses(t *testing.T) {
	raw, err := os.ReadFile("testdata/labelled.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		Truth   string         `json:"truth"`
		ASClass string         `json:"as_class"`
		Native  string         `json:"native"`
		Signals []model.Signal `json:"signals"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for i, x := range rows {
		seen[x.Truth]++
		r := &model.Result{Mode: "full", Network: model.Network{ASClass: x.ASClass}, Native: model.Native{Status: x.Native}}
		r.Verdict, r.Flags = Decide(x.Signals)
		ApplyAccess(r)
		s, status := Score(r).Value, ""
		if r.Verdict.Access != nil {
			status = r.Verdict.Access.Status
		}
		switch x.Truth {
		case "home":
			if status != "confirmed" || s < 90 {
				t.Errorf("row %d: real home line got %q, score %d", i, status, s)
			}
		case "static_proxy":
			if status != "disputed" || s >= 78 || r.Verdict.Confidence != "low" {
				t.Errorf("row %d: hosted proxy got %q, score %d, confidence %s", i, status, s, r.Verdict.Confidence)
			}
		case "vpn", "tor":
			if s > 40 {
				t.Errorf("row %d: %s scored %d", i, x.Truth, s)
			}
		}
	}
	if seen["home"] < 20 || seen["static_proxy"] != 2 || seen["vpn"] < 9 || seen["tor"] < 9 {
		t.Fatalf("samples = %v", seen)
	}
}

func TestCheckAccess(t *testing.T) {
	home := []model.Signal{Sig("residential", "ipyou.net", "", 60), Sig("residential", "proxycheck.io", "", 60)}
	with := func(s ...model.Signal) []model.Signal { return append(append([]model.Signal{}, home...), s...) }
	for _, c := range []struct {
		name, typ, class, want string
		sig                    []model.Signal
	}{
		{"two sources agree", "residential", "", "confirmed", home},
		{"one source says hosting", "residential", "Eyeball", "disputed", with(Sig("hosting", "IPQuery", "", 55))},
		{"AS-wide hosting hint is ignored", "residential", "", "confirmed", with(Sig("hosting", "PeeringDB", "", 40))},
		{"backbone without consumer lines", "residential", "T1", "disputed", home},
		{"backbone with consumer lines", "residential", "T1", "confirmed", with(Sig("residential", "bgp.tools 标签", "dsl", 50))},
		{"nothing reported is not backing", "residential", "", "unverified", []model.Signal{home[0], Sig("residential", "ip-api.com", "", 45)}},
		{"mobile is checked too", "mobile", "", "disputed", with(Sig("hosting", "IPinfo Blackbox", "", 65))},
	} {
		if a := CheckAccess(model.Verdict{Type: c.typ, Evidence: c.sig}, model.Network{ASClass: c.class}); a == nil || a.Status != c.want {
			t.Errorf("%s: got %+v, want %s", c.name, a, c.want)
		}
	}
	if CheckAccess(model.Verdict{Type: "hosting"}, model.Network{ASClass: "T1"}) != nil {
		t.Error("hosting verdict must not be checked")
	}
}
