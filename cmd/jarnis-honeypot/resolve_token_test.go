package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Canary only — never a real sensor token.
const canaryToken = "hpt_canary69aabbccddee11223344556677889900"

func writeEnrollJSON(t *testing.T, dir, token string) string {
	t.Helper()
	path := filepath.Join(dir, "enroll.json")
	data, err := json.Marshal(map[string]string{
		"codeHash": "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
		"token":    token,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func discardLog(string, ...any) {}

func assertNoTokenLeak(t *testing.T, haystack, token string) {
	t.Helper()
	if strings.Contains(haystack, token) {
		t.Fatalf("log contains full canary token")
	}
	for i := 0; i+8 <= len(token); i++ {
		if strings.Contains(haystack, token[i:i+8]) {
			t.Fatalf("log contains canary substring %q", token[i:i+8])
		}
	}
}

// T1: no env token, no code, valid enroll.json → stored token used for check-in.
func TestResolveTokenUsesStoredEnroll(t *testing.T) {
	path := writeEnrollJSON(t, t.TempDir(), canaryToken)
	got, ok := resolveToken("", "", path, func(string, string) (string, error) {
		t.Fatal("enroll must not run without a code")
		return "", nil
	}, discardLog)
	if !ok || got != canaryToken {
		t.Fatalf("stored enroll token not used: ok=%v tokenMatch=%v", ok, got == canaryToken)
	}
}

// T2: env token wins over file and code.
func TestResolveTokenEnvWinsOverFileAndCode(t *testing.T) {
	envTok := "hpt_envwins_aabbccddee1122334455667788990011"
	path := writeEnrollJSON(t, t.TempDir(), canaryToken)
	enrollCalls := 0
	got, ok := resolveToken(envTok, "hpi_0123456789abcdef0123456789abcdef", path, func(string, string) (string, error) {
		enrollCalls++
		return "hpt_enroll_should_not_win_0123456789abcdef01", nil
	}, discardLog)
	if !ok || got != envTok {
		t.Fatalf("env token must win: ok=%v match=%v", ok, got == envTok)
	}
	if enrollCalls != 0 {
		t.Fatalf("enroll called %d times, want 0", enrollCalls)
	}
}

// T3: with code, use enroll path; do not prefer the file over enroll.
func TestResolveTokenCodeUsesEnrollNotFile(t *testing.T) {
	path := writeEnrollJSON(t, t.TempDir(), canaryToken)
	enrollTok := "hpt_from_enroll_path_aabbccddee1122334455"
	enrollCalls := 0
	got, ok := resolveToken("", "hpi_0123456789abcdef0123456789abcdef", path, func(code, p string) (string, error) {
		enrollCalls++
		if p != path {
			t.Fatalf("enroll path=%q want %q", p, path)
		}
		if code == "" {
			t.Fatal("empty code")
		}
		return enrollTok, nil
	}, discardLog)
	if !ok || got != enrollTok {
		t.Fatalf("code path must use enroll: ok=%v match=%v", ok, got == enrollTok)
	}
	if enrollCalls != 1 {
		t.Fatalf("enroll calls=%d want 1", enrollCalls)
	}
	if got == canaryToken {
		t.Fatal("file token preferred over enroll")
	}
}

// T4: invalid enroll.json → wait (ok=false), no panic.
func TestResolveTokenInvalidEnrollWaits(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name string
		body string
	}{
		{"broken JSON", `{not-json`},
		{"token without hpt_", `{"codeHash":"x","token":"not_a_hpt_token_but_long_enough"}`},
		{"empty file", ``},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "_")+".json")
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			var logs []string
			logf := func(format string, args ...any) {
				logs = append(logs, fmt.Sprintf(format, args...))
			}
			got, ok := resolveToken("", "", path, func(string, string) (string, error) {
				t.Fatal("enroll must not run")
				return "", nil
			}, logf)
			if ok || got != "" {
				t.Fatalf("want wait state, got ok=%v tokenLen=%d", ok, len(got))
			}
			assertNoTokenLeak(t, strings.Join(logs, "\n"), "not_a_hpt_token_but_long_enough")
		})
	}
}

// T5: missing enroll.json → wait.
func TestResolveTokenMissingEnrollWaits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enroll.json")
	got, ok := resolveToken("", "", path, func(string, string) (string, error) {
		t.Fatal("enroll must not run")
		return "", nil
	}, discardLog)
	if ok || got != "" {
		t.Fatalf("want wait state, got ok=%v tokenLen=%d", ok, len(got))
	}
}

// T6: success log names enroll.json and must not contain the canary (or ≥8-char pieces).
func TestResolveTokenStoredLogHasNoToken(t *testing.T) {
	path := writeEnrollJSON(t, t.TempDir(), canaryToken)
	var logs []string
	logf := func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	}
	got, ok := resolveToken("", "", path, func(string, string) (string, error) {
		t.Fatal("enroll must not run")
		return "", nil
	}, logf)
	if !ok || got != canaryToken {
		t.Fatalf("stored token not used: ok=%v match=%v", ok, got == canaryToken)
	}
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "using stored token from enroll.json") {
		t.Fatalf("missing stored-token log line, logs=%q", joined)
	}
	assertNoTokenLeak(t, joined, canaryToken)
}

// T7: invalid-file path must not log the token content sitting on disk.
func TestResolveTokenInvalidEnrollLogHasNoToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enroll.json")
	// Broken JSON that still contains the canary on disk.
	body := `{"codeHash":"abc","token":"` + canaryToken + `",`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	var logs []string
	logf := func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	}
	got, ok := resolveToken("", "", path, func(string, string) (string, error) {
		t.Fatal("enroll must not run")
		return "", nil
	}, logf)
	if ok || got != "" {
		t.Fatalf("want wait state, got ok=%v", ok)
	}
	assertNoTokenLeak(t, strings.Join(logs, "\n"), canaryToken)
}
