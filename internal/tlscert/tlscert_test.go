package tlscert

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestConfigCreatesAndReuses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tls.pem")
	c1, err := Config(path, "mail.example.test")
	if err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("not stored: %v", err)
	}
	c2, err := Config(path, "mail.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(c1.Certificates[0].Certificate[0], c2.Certificates[0].Certificate[0]) {
		t.Fatal("certificate must be reused across restarts")
	}
	second, _ := os.ReadFile(path)
	if !bytes.Equal(first, second) {
		t.Fatal("file rewritten")
	}
}

func TestExpiringCertificateIsRenewed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tls.pem")
	if _, err := Config(path, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := load(path, time.Now().Add(Validity-10*24*time.Hour)); err == nil {
		t.Fatal("a certificate 10 days before expiry must not be loaded")
	}
}

func TestConfigWithoutPath(t *testing.T) {
	c, err := Config("", "")
	if err != nil || len(c.Certificates) != 1 {
		t.Fatalf("in-memory certificate: %v", err)
	}
}
