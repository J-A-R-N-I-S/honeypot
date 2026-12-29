package cvematch

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"
)

// TestMaxPackMemory keeps a maximum-size pack (500 rules / ≤512 KiB) matching
// many 32 KiB bodies under a 64 MiB HeapInuse/Sys peak.
func TestMaxPackMemory(t *testing.T) {
	pack := maxPack(t)
	raw, err := jsonMarshalPack(pack)
	if err != nil {
		t.Fatal(err)
	}
	if len(pack.Rules) > MaxRules {
		t.Fatalf("rules %d > %d", len(pack.Rules), MaxRules)
	}
	if len(raw) > MaxPackBytes {
		t.Fatalf("pack bytes %d > %d", len(raw), MaxPackBytes)
	}
	t.Logf("max pack: rules=%d bytes=%d", len(pack.Rules), len(raw))

	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)

	m := New(pack)
	body := strings.Repeat("Z", MaxBody)
	const rounds = 200
	var peakHeap, peakSys uint64
	for i := 0; i < rounds; i++ {
		ev := Event{
			Method:  "POST",
			Path:    fmt.Sprintf("/p/%d", i),
			Query:   "q=1",
			Body:    body,
			UA:      "load-test",
			Headers: map[string]string{"Content-Type": "text/plain", "X-Load": fmt.Sprintf("%d", i)},
		}
		_ = m.Match(ev, SensorCaps)
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		if ms.HeapInuse > peakHeap {
			peakHeap = ms.HeapInuse
		}
		if ms.Sys > peakSys {
			peakSys = ms.Sys
		}
	}

	const limit = 64 << 20
	fmt.Fprintf(os.Stdout, "cvematch load peak HeapInuse=%d Sys=%d limit=%d\n", peakHeap, peakSys, limit)
	t.Logf("peak HeapInuse=%d Sys=%d (before HeapInuse=%d Sys=%d)", peakHeap, peakSys, before.HeapInuse, before.Sys)
	if peakHeap > limit {
		t.Fatalf("HeapInuse peak %d exceeds 64MiB", peakHeap)
	}
	if peakSys > limit {
		t.Fatalf("Sys peak %d exceeds 64MiB", peakSys)
	}
}

func maxPack(t *testing.T) *Pack {
	t.Helper()
	// Fill toward 500 rules while staying under 512 KiB.
	rules := make([]Rule, 0, MaxRules)
	for i := 0; i < MaxRules; i++ {
		id := fmt.Sprintf("load-%03d", i)
		needle := fmt.Sprintf("N%03d", i%97)
		rules = append(rules, Rule{
			ID: id, Rev: 1, CVE: []string{"CVE-2024-0001"}, Title: "load",
			Kind: "probe", Confidence: "low", Service: "http", Requires: []string{},
			Any: []Condition{
				{Field: "body", Op: "contains", Value: needle},
				{Field: "path", Op: "prefix", Value: "/p/"},
				{Field: "ua", Op: "eq", Value: "load-test"},
			},
		})
	}
	p := &Pack{PackVersion: 1, CreatedAt: "2026-12-29T00:00:00Z", Rules: rules}
	raw, err := jsonMarshalPack(p)
	if err != nil {
		t.Fatal(err)
	}
	// If somehow over size, trim rules.
	for len(raw) > MaxPackBytes && len(p.Rules) > 1 {
		p.Rules = p.Rules[:len(p.Rules)-1]
		raw, err = jsonMarshalPack(p)
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(p.Rules) < 100 {
		t.Fatalf("could not build a useful max pack: rules=%d bytes=%d", len(p.Rules), len(raw))
	}
	return p
}

func jsonMarshalPack(p *Pack) ([]byte, error) {
	return json.Marshal(p)
}
