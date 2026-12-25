package classify

import (
	"slices"

	"github.com/zzusec/ip-lookup/internal/model"
)

// strongHosting is the weight at which one source states that this very address
// is hosted. AS-wide hints (PeeringDB, rDNS, names) stay at 40 or below, because
// consumer carriers collect those too.
const strongHosting = 55

// CheckAccess says whether a residential or mobile verdict is backed up. The
// verdict itself is a majority vote, so a source that calls the address a data
// center is outvoted there; this keeps that disagreement visible.
// It returns nil for every other network type.
func CheckAccess(v model.Verdict, n model.Network) *model.AccessCheck {
	name := map[string]string{"residential": "家宽", "mobile": "移动"}[v.Type]
	if name == "" {
		return nil
	}
	c := &model.AccessCheck{Status: "unverified", Label: name + "待核实", Reasons: []string{}}
	backing, consumerAS := map[string]bool{}, false
	for _, s := range v.Evidence {
		switch s.Kind {
		case "hosting":
			if s.Weight >= strongHosting {
				c.Hosting = true
				c.Reasons = append(c.Reasons, s.Source+" 判定为机房")
			}
		case "residential", "mobile":
			// ip-api.com votes residential when it has nothing to report,
			// which is not evidence of a consumer line.
			if s.Weight >= 40 && s.Source != "ip-api.com" {
				backing[s.Source] = true
			}
			if slices.Contains([]string{"IPinfo Blackbox", "PeeringDB", "bgp.tools 标签", "bgp.tools AS 分类"}, s.Source) {
				consumerAS = true
			}
		}
	}
	// AT&T, Verizon and Deutsche Telekom are backbones with consumer lines, so
	// the class only counts when nothing shows the AS serving consumers.
	if (n.ASClass == "T1" || n.ASClass == "Transit") && !consumerAS {
		c.Backbone = true
		c.Reasons = append(c.Reasons, "骨干网 AS，未见家庭接入业务")
	}
	switch {
	case c.Hosting || c.Backbone:
		c.Status, c.Label = "disputed", name+"存疑"
	case len(backing) >= 2:
		c.Status, c.Label = "confirmed", name+"可信"
	}
	return c
}

// ApplyAccess stores the check on r and stops a disputed verdict from being
// presented as a certain one. Call it after Decide and before Score.
func ApplyAccess(r *model.Result) {
	r.Verdict.Access = CheckAccess(r.Verdict, r.Network)
	if disputed(r) {
		r.Verdict.Confidence = "low"
		r.Verdict.Label += " · 存疑"
	}
}

func disputed(r *model.Result) bool {
	return r.Verdict.Access != nil && r.Verdict.Access.Status == "disputed"
}
