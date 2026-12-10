// Package tlscert provides the self-signed certificate for the TLS decoys
// (HTTPS, SMTPS, IMAPS, POP3S, STARTTLS). It is kept in the state volume so
// the fingerprint stays stable across restarts, and renewed before expiry.
package tlscert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// Validity of a generated certificate; it is renewed 30 days before expiry.
const Validity = 397 * 24 * time.Hour

// Config loads the key pair at path (one PEM file: certificate + key) or
// creates a new self-signed one for host. A missing or unwritable state
// directory falls back to an in-memory certificate.
func Config(path, host string) (*tls.Config, error) {
	cert, err := load(path, time.Now())
	if err != nil {
		var pemBytes []byte
		cert, pemBytes, err = generate(host, time.Now())
		if err != nil {
			return nil, err
		}
		if path != "" {
			_ = os.MkdirAll(filepath.Dir(path), 0o700)
			_ = os.WriteFile(path, pemBytes, 0o600)
		}
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS10, // old scanners still count as visitors
	}, nil
}

func load(path string, now time.Time) (tls.Certificate, error) {
	if path == "" {
		return tls.Certificate{}, errors.New("no path")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return tls.Certificate{}, err
	}
	cert, err := tls.X509KeyPair(b, b)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return tls.Certificate{}, err
	}
	if now.Add(30 * 24 * time.Hour).After(leaf.NotAfter) {
		return tls.Certificate{}, errors.New("certificate expires soon")
	}
	cert.Leaf = leaf
	return cert, nil
}

func generate(host string, now time.Time) (tls.Certificate, []byte, error) {
	if host == "" {
		host = "localhost"
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host},
		DNSNames:              []string{host},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(Validity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	out = append(out, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})...)
	cert, err := tls.X509KeyPair(out, out)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return cert, out, nil
}
