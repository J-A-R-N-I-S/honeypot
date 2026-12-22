package jarnis

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	testCode   = "hpi_0123456789abcdef0123456789abcdef"
	testCodeB  = "hpi_fedcba9876543210fedcba9876543210"
	testToken  = "hpt_0123456789abcdef0123456789abcdef0123456789abcdef"
	testTokenB = "hpt_fedcba9876543210fedcba9876543210fedcba9876543210"
)

// enrollServer answers each request with the next status; 200 returns token.
func enrollServer(t *testing.T, token string, statuses ...int) (*Client, *int) {
	t.Helper()
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/honeypots/install-code.php" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		if strings.Contains(r.URL.RawQuery, "hpi_") {
			t.Error("the code is in the URL")
		}
		var in struct {
			Code string `json:"code"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || !strings.HasPrefix(in.Code, "hpi_") {
			t.Errorf("bad body: %v", err)
		}
		status := statuses[min(hits, len(statuses)-1)]
		hits++
		w.WriteHeader(status)
		if status == http.StatusOK {
			_ = json.NewEncoder(w).Encode(map[string]string{"apiToken": token})
		}
	}))
	t.Cleanup(srv.Close)
	return &Client{API: srv.URL + "/api", HTTP: srv.Client()}, &hits
}

func TestEnrollRedeemsOnceAndReusesToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enroll.json")
	cli, hits := enrollServer(t, testToken, http.StatusOK)
	for i := 0; i < 2; i++ {
		got, err := cli.Enroll(testCode, path, func(time.Duration) { t.Fatal("unexpected retry") })
		if err != nil || got != testToken {
			t.Fatalf("run %d: err=%v tokenOK=%v", i, err, got == testToken)
		}
	}
	if *hits != 1 {
		t.Fatalf("code redeemed %d times, want 1", *hits)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %04o, want 0600", fi.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), testCode) {
		t.Fatal("the code itself is stored")
	}
}

func TestEnrollNewCodeReplacesToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enroll.json")
	first, _ := enrollServer(t, testToken, http.StatusOK)
	if _, err := first.Enroll(testCode, path, nil); err != nil {
		t.Fatal(err)
	}
	second, hits := enrollServer(t, testTokenB, http.StatusOK)
	got, err := second.Enroll(testCodeB, path, nil)
	if err != nil || got != testTokenB || *hits != 1 {
		t.Fatalf("err=%v hits=%d tokenOK=%v", err, *hits, got == testTokenB)
	}
}

func TestEnrollRetriesTemporaryErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enroll.json")
	cli, hits := enrollServer(t, testToken, http.StatusServiceUnavailable, http.StatusTooManyRequests, http.StatusOK)
	waits := 0
	got, err := cli.Enroll(testCode, path, func(time.Duration) { waits++ })
	if err != nil || got != testToken || waits != 2 || *hits != 3 {
		t.Fatalf("err=%v waits=%d hits=%d", err, waits, *hits)
	}
}

func TestEnrollRejectedCode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enroll.json")
	cli, hits := enrollServer(t, "", http.StatusNotFound)
	_, err := cli.Enroll(testCode, path, func(time.Duration) { t.Fatal("a rejected code must not be retried") })
	if !errors.Is(err, ErrCodeRejected) || *hits != 1 {
		t.Fatalf("err=%v hits=%d", err, *hits)
	}
	if strings.Contains(err.Error(), testCode) {
		t.Fatal("the error contains the code")
	}
	if _, err := cli.Enroll("hpi_short", path, nil); !errors.Is(err, ErrCodeRejected) || *hits != 1 {
		t.Fatalf("a malformed code was sent: err=%v hits=%d", err, *hits)
	}
}

func TestEnrollRejectedCodeKeepsSavedToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enroll.json")
	good, _ := enrollServer(t, testToken, http.StatusOK)
	if _, err := good.Enroll(testCode, path, nil); err != nil {
		t.Fatal(err)
	}
	bad, _ := enrollServer(t, "", http.StatusNotFound)
	got, err := bad.Enroll(testCodeB, path, nil)
	if err != nil || got != testToken {
		t.Fatalf("err=%v tokenOK=%v", err, got == testToken)
	}
}
