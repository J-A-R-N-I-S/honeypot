package jarnis

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestVersionDefaultDev(t *testing.T) {
	if Version != "dev" {
		t.Fatalf("Version=%q, want default \"dev\"", Version)
	}
}

func TestCheckinPayloadIncludesVersion(t *testing.T) {
	prev := discoverPublicIPv4
	discoverPublicIPv4 = func() string { return "" }
	t.Cleanup(func() {
		discoverPublicIPv4 = prev
		publicIPMu.Lock()
		cachedPublicIP = ""
		publicIPMu.Unlock()
	})

	want := ReportedVersion()
	var pollVersion string
	var body []byte
	mux := http.NewServeMux()
	mux.HandleFunc("/api/honeypots/config.php", func(w http.ResponseWriter, r *http.Request) {
		pollVersion = r.URL.Query().Get("version")
		_ = json.NewEncoder(w).Encode(Config{OK: true, HoneypotID: "hp_1", Name: "t", UpdateIntervalSeconds: 60})
	})
	mux.HandleFunc("/api/honeypots/credentials.php", func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)

	c := New(ts.URL+"/api", "hp_1", "hpt_testtoken_1234567890")
	if _, err := c.FetchConfig(); err != nil {
		t.Fatal(err)
	}
	if pollVersion != want {
		t.Errorf("poll query version=%q, want %q", pollVersion, want)
	}
	if err := c.PostCredential(CredEvent{Service: "ssh", Username: "u", Password: "p", SourceIP: "203.0.113.9"}); err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("check-in body: %v (%s)", err, body)
	}
	got, ok := payload["version"].(string)
	if !ok {
		t.Fatalf("check-in body has no version field: %s", body)
	}
	if got != want {
		t.Fatalf("check-in body version=%q, want %q (body %s)", got, want, body)
	}
	t.Logf("poll version=%q check-in body=%s", pollVersion, body)
}
