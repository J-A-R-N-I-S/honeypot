package cvematch

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// TestMaxPackMemory keeps a near-max pack (MaxRules, ≥90% of MaxPackBytes)
// with regex-heavy rules matching 32 KiB bodies under 64 concurrent workers
// (httpserv maxConns). Peak HeapInuse and Sys must stay under 64 MiB.
// Subtests: plain body (no '%') and pct body (MaxBody of repeated %41 escapes).
func TestMaxPackMemory(t *testing.T) {
	pack, raw, regexCount := maxPack(t)
	if len(pack.Rules) != MaxRules {
		t.Fatalf("rules %d want %d", len(pack.Rules), MaxRules)
	}
	if len(raw) > MaxPackBytes {
		t.Fatalf("pack bytes %d > %d", len(raw), MaxPackBytes)
	}
	minBytes := MaxPackBytes * 90 / 100
	if len(raw) < minBytes {
		t.Fatalf("pack bytes %d < 90%% of MaxPackBytes (%d)", len(raw), minBytes)
	}
	if regexCount < MaxRules {
		t.Fatalf("regex conditions %d < MaxRules %d", regexCount, MaxRules)
	}
	fmt.Fprintf(os.Stdout, "cvematch load pack_bytes=%d rules=%d regex_conditions=%d min_bytes=%d max_bytes=%d\n",
		len(raw), len(pack.Rules), regexCount, minBytes, MaxPackBytes)
	t.Logf("max pack: rules=%d bytes=%d regex=%d", len(pack.Rules), len(raw), regexCount)

	t.Run("plain", func(t *testing.T) {
		runMaxPackMemory(t, pack, strings.Repeat("Z", MaxBody), "plain")
	})
	t.Run("pct", func(t *testing.T) {
		runMaxPackMemory(t, pack, pctMaxBody(), "pct")
	})
}

func pctMaxBody() string {
	const esc = "%41"
	n := MaxBody / len(esc)
	return strings.Repeat(esc, n) + strings.Repeat("Z", MaxBody-n*len(esc))
}

func runMaxPackMemory(t *testing.T, pack *Pack, body, label string) {
	t.Helper()
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)

	m := New(pack)
	const (
		rounds   = 256
		workers  = 64 // httpserv maxConns
		limitMem = 64 << 20
	)

	var peakHeap, peakSys atomic.Uint64
	var wg sync.WaitGroup
	sem := make(chan struct{}, workers)
	for i := 0; i < rounds; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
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
			for {
				old := peakHeap.Load()
				if ms.HeapInuse <= old || peakHeap.CompareAndSwap(old, ms.HeapInuse) {
					break
				}
			}
			for {
				old := peakSys.Load()
				if ms.Sys <= old || peakSys.CompareAndSwap(old, ms.Sys) {
					break
				}
			}
		}(i)
	}
	wg.Wait()

	h, s := peakHeap.Load(), peakSys.Load()
	fmt.Fprintf(os.Stdout, "cvematch load variant=%s peak HeapInuse=%d Sys=%d limit=%d workers=%d body_len=%d\n",
		label, h, s, limitMem, workers, len(body))
	t.Logf("variant=%s peak HeapInuse=%d Sys=%d (before HeapInuse=%d Sys=%d)", label, h, s, before.HeapInuse, before.Sys)
	if h > limitMem {
		t.Fatalf("HeapInuse peak %d exceeds 64MiB", h)
	}
	if s > limitMem {
		t.Fatalf("Sys peak %d exceeds 64MiB", s)
	}
}

func maxPack(t *testing.T) (*Pack, []byte, int) {
	t.Helper()
	// Log4Shell-style regex on body/headers/path (shared subset), plus padding
	// so 500 rules land at ≥90% of 512 KiB.
	const log4 = `(?i)\$\{(?:jndi|\$\{|lower:|upper:|::-j)`
	rules := make([]Rule, 0, MaxRules)
	for i := 0; i < MaxRules; i++ {
		id := fmt.Sprintf("load-%03d", i)
		pad := strings.Repeat("P", 600) + fmt.Sprintf("-%03d", i)
		rules = append(rules, Rule{
			ID: id, Rev: 1, CVE: []string{"CVE-2024-0001"},
			Title: "load " + pad, Kind: "probe", Confidence: "low", Service: "http",
			Requires: []string{},
			Any: []Condition{
				{Field: "body", Op: "regex", Value: log4},
				{Field: "headers", Op: "regex", Value: log4},
				{Field: "path", Op: "regex", Value: log4},
				{Field: "ua", Op: "eq", Value: "load-test"},
			},
		})
	}
	p := &Pack{PackVersion: 1, CreatedAt: "2026-12-29T00:00:00Z", Rules: rules}

	growPad := 600
	var raw []byte
	var err error
	for {
		raw, err = jsonMarshalPack(p)
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) >= MaxPackBytes*90/100 && len(raw) <= MaxPackBytes {
			break
		}
		if len(raw) > MaxPackBytes {
			// shrink title padding
			growPad -= 20
			if growPad < 40 {
				t.Fatalf("cannot fit MaxRules under MaxPackBytes")
			}
		} else {
			growPad += 40
		}
		for i := range p.Rules {
			p.Rules[i].Title = "load " + strings.Repeat("P", growPad) + fmt.Sprintf("-%03d", i)
		}
		if growPad > 4000 {
			t.Fatalf("padding runaway: bytes=%d", len(raw))
		}
	}

	regexCount := 0
	for _, r := range p.Rules {
		for _, c := range r.Any {
			if c.Op == "regex" {
				regexCount++
			}
		}
		for _, c := range r.All {
			if c.Op == "regex" {
				regexCount++
			}
		}
	}
	return p, raw, regexCount
}

func jsonMarshalPack(p *Pack) ([]byte, error) {
	return json.Marshal(p)
}

// maxPackMatcher builds the same near-max pack used by TestMaxPackMemory for benches.
func maxPackMatcher(b *testing.B) (*Matcher, string) {
	b.Helper()
	const log4 = `(?i)\$\{(?:jndi|\$\{|lower:|upper:|::-j)`
	rules := make([]Rule, 0, MaxRules)
	for i := 0; i < MaxRules; i++ {
		pad := strings.Repeat("P", 820) + fmt.Sprintf("-%03d", i)
		rules = append(rules, Rule{
			ID: fmt.Sprintf("load-%03d", i), Rev: 1, CVE: []string{"CVE-2024-0001"},
			Title: "load " + pad, Kind: "probe", Confidence: "low", Service: "http",
			Any: []Condition{
				{Field: "body", Op: "regex", Value: log4},
				{Field: "headers", Op: "regex", Value: log4},
				{Field: "path", Op: "regex", Value: log4},
				{Field: "ua", Op: "eq", Value: "load-test"},
			},
		})
	}
	m := New(&Pack{PackVersion: 1, CreatedAt: "2026-12-29T00:00:00Z", Rules: rules})
	return m, strings.Repeat("Z", MaxBody)
}

func BenchmarkMatchMaxPackSerial(b *testing.B) {
	m, body := maxPackMatcher(b)
	ev := Event{
		Method: "POST", Path: "/p/0", Query: "q=1", Body: body,
		UA: "load-test", Headers: map[string]string{"Content-Type": "text/plain"},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = m.Match(ev, SensorCaps)
	}
}

func BenchmarkMatchMaxPackParallel(b *testing.B) {
	m, body := maxPackMatcher(b)
	ev := Event{
		Method: "POST", Path: "/p/0", Query: "q=1", Body: body,
		UA: "load-test", Headers: map[string]string{"Content-Type": "text/plain"},
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_ = m.Match(ev, SensorCaps)
		}
	})
}

func BenchmarkMatchMaxPackSerialPct(b *testing.B) {
	m, _ := maxPackMatcher(b)
	ev := Event{
		Method: "POST", Path: "/p/0", Query: "q=1", Body: pctMaxBody(),
		UA: "load-test", Headers: map[string]string{"Content-Type": "text/plain"},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = m.Match(ev, SensorCaps)
	}
}

func BenchmarkMatchMaxPackParallelPct(b *testing.B) {
	m, _ := maxPackMatcher(b)
	ev := Event{
		Method: "POST", Path: "/p/0", Query: "q=1", Body: pctMaxBody(),
		UA: "load-test", Headers: map[string]string{"Content-Type": "text/plain"},
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_ = m.Match(ev, SensorCaps)
		}
	})
}
