package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"math/bits"
)

// One mergeable HyperLogLog per UTC+8 day and host. Only the register
// maxima survive a restart, never addresses or per-visitor identifiers.
// 4096 registers give ~1.6% relative standard error at high cardinality.
const uvBits = 12

type uvSketch [1 << uvBits]byte

func visitorHash(ip string, secret *[32]byte) uint64 {
	mac := hmac.New(sha256.New, secret[:])
	_, _ = mac.Write([]byte(ip))
	sum := mac.Sum(nil)
	return binary.BigEndian.Uint64(sum[:])
}

func (sk *uvSketch) add(n uint64) {
	i := n >> (64 - uvBits)
	rank := byte(bits.LeadingZeros64(n<<uvBits|1<<(uvBits-1)) + 1)
	sk[i] = max(sk[i], rank)
}

func (sk *uvSketch) merge(other *uvSketch) {
	for i, rank := range other {
		sk[i] = max(sk[i], rank)
	}
}

func (sk *uvSketch) count() uint64 {
	const m = float64(1 << uvBits)
	var zeros, sum float64
	for _, rank := range sk {
		if rank == 0 {
			zeros++
		}
		sum += 1 / float64(uint64(1)<<rank)
	}
	estimate := (0.7213 / (1 + 1.079/m)) * m * m / sum
	if estimate <= 2.5*m && zeros > 0 {
		estimate = m * math.Log(m/zeros)
	}
	return uint64(math.Round(estimate))
}

// JSON's base64 encoding of []byte keeps a full 30-day, 16-host file below 4 MiB.
func (sk *uvSketch) MarshalJSON() ([]byte, error) { return json.Marshal(sk[:]) }

func (sk *uvSketch) UnmarshalJSON(data []byte) error {
	var b []byte
	if err := json.Unmarshal(data, &b); err != nil || len(b) != len(sk) {
		return errors.New("invalid UV register array")
	}
	for i, v := range b {
		if v > 65-uvBits {
			return errors.New("invalid UV register value")
		}
		sk[i] = v
	}
	return nil
}

func cloneDays(days []usageDay) []usageDay {
	if days == nil {
		return nil
	}
	out := make([]usageDay, len(days))
	copy(out, days)
	for i, d := range out {
		if d.Unique != nil {
			sk := *d.Unique
			out[i].Unique = &sk
		}
	}
	return out
}

// Counting scans every register. Do it on a private snapshot after releasing
// the writer lock so a dashboard refresh never blocks incoming visits on it.
func (report *usageReport) estimateUV() {
	estimate := func(days []usageDay) {
		for i, d := range days {
			if d.Unique != nil {
				days[i].UV = max(d.UV, d.Unique.count())
			}
		}
	}
	estimate(report.Days)
	for _, days := range report.ByHost {
		estimate(days)
	}
}

func windowUV(days []usageDay, from, to string) (uint64, bool) {
	var total uvSketch
	partial := false
	for _, d := range days {
		if d.Date < from || d.Date > to {
			continue
		}
		if d.Unique != nil {
			total.merge(d.Unique)
		}
		if d.UVPartial || (d.Unique == nil && d.UV > 0) {
			partial = true
		}
	}
	return total.count(), partial
}

// Never include the internal registers or storage key ID in the management API.
func (report *usageReport) stripSketches() {
	report.HashKeyID = ""
	strip := func(days []usageDay) {
		for i := range days {
			days[i].UVEstimated = days[i].Unique != nil
			if days[i].Unique == nil && days[i].UV > 0 {
				days[i].UVPartial = true
			}
			days[i].Unique = nil
		}
	}
	strip(report.Days)
	for _, days := range report.ByHost {
		strip(days)
	}
}
