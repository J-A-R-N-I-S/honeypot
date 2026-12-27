package jarnis

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Canary values only — never real host tokens or digests.
const (
	testImageRef    = "ghcr.io/j-a-r-n-i-s/honeypot:testdigest"
	testImageDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

func withGetenv(t *testing.T, env map[string]string) {
	t.Helper()
	prev := getenv
	getenv = func(k string) string {
		if v, ok := env[k]; ok {
			return v
		}
		return ""
	}
	t.Cleanup(func() { getenv = prev })
}

func withSilentPublicIP(t *testing.T) {
	t.Helper()
	prev := discoverPublicIPv4
	discoverPublicIPv4 = func() string { return "" }
	t.Cleanup(func() {
		discoverPublicIPv4 = prev
		publicIPMu.Lock()
		cachedPublicIP = ""
		publicIPMu.Unlock()
	})
}

// TestFetchConfigSendsImageRefAndDigest (T1): valid env → query has both fields.
func TestFetchConfigSendsImageRefAndDigest(t *testing.T) {
	withGetenv(t, map[string]string{
		"JARNIS_IMAGE_REF":    testImageRef,
		"JARNIS_IMAGE_DIGEST": testImageDigest,
	})
	withSilentPublicIP(t)

	var gotRef, gotDigest, uptime, version, boot string
	mux := http.NewServeMux()
	mux.HandleFunc("/api/honeypots/config.php", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		gotRef = q.Get("imageRef")
		gotDigest = q.Get("imageDigest")
		uptime = q.Get("uptimeSeconds")
		version = q.Get("version")
		boot = q.Get("bootTime")
		_ = json.NewEncoder(w).Encode(Config{OK: true, HoneypotID: "hp_1", Name: "t", UpdateIntervalSeconds: 60})
	})
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)

	c := New(ts.URL+"/api", "hp_1", "hpt_testtoken_1234567890")
	if _, err := c.FetchConfig(); err != nil {
		t.Fatal(err)
	}
	if gotRef != testImageRef {
		t.Fatalf("imageRef=%q want %q", gotRef, testImageRef)
	}
	if gotDigest != testImageDigest {
		t.Fatalf("imageDigest=%q want %q", gotDigest, testImageDigest)
	}
	if uptime == "" {
		t.Fatal("uptimeSeconds missing")
	}
	if _, err := strconv.Atoi(uptime); err != nil {
		t.Fatalf("uptimeSeconds=%q: %v", uptime, err)
	}
	if version == "" || boot == "" {
		t.Fatalf("version=%q bootTime=%q", version, boot)
	}
	if _, err := time.Parse(time.RFC3339, boot); err != nil {
		t.Fatalf("bootTime=%q: %v", boot, err)
	}
}

// TestFetchConfigOmitsImageFieldsWhenEnvMissing (T2): both unset → fields absent;
// uptimeSeconds, bootTime, version still present.
func TestFetchConfigOmitsImageFieldsWhenEnvMissing(t *testing.T) {
	withGetenv(t, map[string]string{})
	withSilentPublicIP(t)

	var q url.Values
	mux := http.NewServeMux()
	mux.HandleFunc("/api/honeypots/config.php", func(w http.ResponseWriter, r *http.Request) {
		q = r.URL.Query()
		_ = json.NewEncoder(w).Encode(Config{OK: true, HoneypotID: "hp_1", Name: "t", UpdateIntervalSeconds: 60})
	})
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)

	c := New(ts.URL+"/api", "hp_1", "hpt_testtoken_1234567890")
	if _, err := c.FetchConfig(); err != nil {
		t.Fatal(err)
	}
	if _, ok := q["imageRef"]; ok {
		t.Fatalf("imageRef present when env missing: %v", q["imageRef"])
	}
	if _, ok := q["imageDigest"]; ok {
		t.Fatalf("imageDigest present when env missing: %v", q["imageDigest"])
	}
	if q.Get("uptimeSeconds") == "" || q.Get("bootTime") == "" || q.Get("version") == "" {
		t.Fatalf("check-in fields missing: uptime=%q boot=%q version=%q", q.Get("uptimeSeconds"), q.Get("bootTime"), q.Get("version"))
	}
}

// TestFetchConfigOmitsInvalidImageFields (T3): invalid value → only that field omitted.
func TestFetchConfigOmitsInvalidImageFields(t *testing.T) {
	withSilentPublicIP(t)

	hex64 := strings.Repeat("a", 64)
	hex63 := strings.Repeat("a", 63)
	hex65 := strings.Repeat("a", 65)
	validDigest := "sha256:" + hex64
	validRef := testImageRef

	cases := []struct {
		name       string
		env        map[string]string
		wantRef    string
		wantDigest string
		omitRef    bool
		omitDigest bool
	}{
		{
			name:       "digest-uppercase",
			env:        map[string]string{"JARNIS_IMAGE_REF": validRef, "JARNIS_IMAGE_DIGEST": "sha256:" + strings.ToUpper(hex64)},
			wantRef:    validRef,
			omitDigest: true,
		},
		{
			name:       "digest-63-hex",
			env:        map[string]string{"JARNIS_IMAGE_REF": validRef, "JARNIS_IMAGE_DIGEST": "sha256:" + hex63},
			wantRef:    validRef,
			omitDigest: true,
		},
		{
			name:       "digest-65-hex",
			env:        map[string]string{"JARNIS_IMAGE_REF": validRef, "JARNIS_IMAGE_DIGEST": "sha256:" + hex65},
			wantRef:    validRef,
			omitDigest: true,
		},
		{
			name:       "digest-bad-prefix",
			env:        map[string]string{"JARNIS_IMAGE_REF": validRef, "JARNIS_IMAGE_DIGEST": "sha512:" + hex64},
			wantRef:    validRef,
			omitDigest: true,
		},
		{
			name:       "ref-empty",
			env:        map[string]string{"JARNIS_IMAGE_REF": "", "JARNIS_IMAGE_DIGEST": validDigest},
			wantDigest: validDigest,
			omitRef:    true,
		},
		{
			name:       "ref-256-bytes",
			env:        map[string]string{"JARNIS_IMAGE_REF": strings.Repeat("x", 256), "JARNIS_IMAGE_DIGEST": validDigest},
			wantDigest: validDigest,
			omitRef:    true,
		},
		{
			name:       "ref-space",
			env:        map[string]string{"JARNIS_IMAGE_REF": "ghcr.io/jarnis/honeypot:bad ref", "JARNIS_IMAGE_DIGEST": validDigest},
			wantDigest: validDigest,
			omitRef:    true,
		},
		{
			name:       "ref-control",
			env:        map[string]string{"JARNIS_IMAGE_REF": "ghcr.io/jarnis/honeypot:bad\x01ref", "JARNIS_IMAGE_DIGEST": validDigest},
			wantDigest: validDigest,
			omitRef:    true,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			withGetenv(t, tc.env)

			var gotRef, gotDigest, uptime, version string
			var hasRef, hasDigest bool
			mux := http.NewServeMux()
			mux.HandleFunc("/api/honeypots/config.php", func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				_, hasRef = q["imageRef"]
				_, hasDigest = q["imageDigest"]
				gotRef = q.Get("imageRef")
				gotDigest = q.Get("imageDigest")
				uptime = q.Get("uptimeSeconds")
				version = q.Get("version")
				_ = json.NewEncoder(w).Encode(Config{OK: true, HoneypotID: "hp_1", Name: "t", UpdateIntervalSeconds: 60})
			})
			ts := httptest.NewServer(mux)
			t.Cleanup(ts.Close)

			c := New(ts.URL+"/api", "hp_1", "hpt_testtoken_1234567890")
			if _, err := c.FetchConfig(); err != nil {
				t.Fatal(err)
			}
			if uptime == "" || version == "" {
				t.Fatalf("check-in must continue: uptime=%q version=%q", uptime, version)
			}
			if tc.omitRef {
				if hasRef {
					t.Fatalf("imageRef must be omitted, got %q", gotRef)
				}
			} else if gotRef != tc.wantRef {
				t.Fatalf("imageRef=%q want %q", gotRef, tc.wantRef)
			}
			if tc.omitDigest {
				if hasDigest {
					t.Fatalf("imageDigest must be omitted, got %q", gotDigest)
				}
			} else if gotDigest != tc.wantDigest {
				t.Fatalf("imageDigest=%q want %q", gotDigest, tc.wantDigest)
			}
		})
	}
}
