package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixture(t *testing.T, status int, groups []tls.CurveID) options {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "unit fixture"},
		DNSNames: []string{"pqtls.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte("healthy"))
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion: tls.VersionTLS13, CurvePreferences: groups}
	server.StartTLS()
	t.Cleanup(server.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	fingerprint := sha256.Sum256(der)
	return options{connect: server.Listener.Addr().String(), name: "pqtls.test", ca: ca,
		fingerprint: hex.EncodeToString(fingerprint[:]), path: "/", status: 200, timeout: 2 * time.Second}
}

func TestVerifiedHybridFingerprintAndHTTPOnSameConnection(t *testing.T) {
	o := fixture(t, 200, []tls.CurveID{tls.X25519MLKEM768})
	for i := 0; i < 2; i++ {
		result, err := check(o)
		if err != nil || result["certificate_sha256"] != o.fingerprint || result["session_resumed"] != false {
			t.Fatalf("unexpected result %v: %v", result, err)
		}
	}
}

func TestRejectsWrongIssuerNameFingerprintAndHTTPFailure(t *testing.T) {
	o := fixture(t, 200, []tls.CurveID{tls.X25519MLKEM768})
	other := fixture(t, 200, []tls.CurveID{tls.X25519MLKEM768})
	for name, modify := range map[string]func(*options){
		"issuer":      func(v *options) { v.ca = other.ca },
		"name":        func(v *options) { v.name = "wrong.pqtls.test" },
		"fingerprint": func(v *options) { v.fingerprint = strings.Repeat("0", 64) },
		"HTTP":        func(v *options) { v.status = 204 },
	} {
		t.Run(name, func(t *testing.T) {
			copy := o
			modify(&copy)
			if _, err := check(copy); err == nil {
				t.Fatal("negative control unexpectedly passed")
			}
		})
	}
	bad := fixture(t, 502, []tls.CurveID{tls.X25519MLKEM768})
	if _, err := check(bad); err == nil {
		t.Fatal("HTTP 502 unexpectedly passed")
	}
}

func TestRejectsClassicalOnlyEndpoint(t *testing.T) {
	o := fixture(t, 200, []tls.CurveID{tls.X25519})
	if _, err := check(o); err == nil {
		t.Fatal("classical-only endpoint unexpectedly passed")
	}
}
