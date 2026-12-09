// Authenticated, single-connection TLS/HTTP health check for certificate rotation.
package main

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"
)

type options struct {
	connect, name, ca, fingerprint, path string
	status                               int
	timeout                              time.Duration
}

func check(o options) (map[string]any, error) {
	if _, _, err := net.SplitHostPort(o.connect); err != nil {
		return nil, fmt.Errorf("invalid connect address")
	}
	parsed, err := url.ParseRequestURI(o.path)
	if err != nil || !strings.HasPrefix(o.path, "/") || strings.HasPrefix(o.path, "//") || parsed.Host != "" || parsed.Fragment != "" || o.name == "" || o.status < 200 || o.status > 299 || o.timeout <= 0 || o.timeout > 30*time.Second {
		return nil, fmt.Errorf("invalid health check options")
	}
	expected, err := hex.DecodeString(o.fingerprint)
	if err != nil || len(expected) != sha256.Size {
		return nil, fmt.Errorf("expected leaf certificate SHA-256 is required")
	}
	var roots *x509.CertPool
	if o.ca != "" {
		pem, err := os.ReadFile(o.ca)
		if err != nil {
			return nil, fmt.Errorf("cannot read CA file")
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("invalid CA file")
		}
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: o.timeout}, "tcp", o.connect, &tls.Config{
		RootCAs: roots, ServerName: o.name, MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		NextProtos: []string{"http/1.1"},
	})
	if err != nil {
		return nil, fmt.Errorf("authenticated TLS connection failed: %w", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(o.timeout)); err != nil {
		return nil, err
	}
	state := conn.ConnectionState()
	if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 || state.Version != tls.VersionTLS13 || state.CurveID != tls.X25519MLKEM768 || state.DidResume {
		return nil, fmt.Errorf("TLS evidence mismatch")
	}
	fingerprint := sha256.Sum256(state.PeerCertificates[0].Raw)
	if hex.EncodeToString(fingerprint[:]) != strings.ToLower(o.fingerprint) {
		return nil, fmt.Errorf("served leaf certificate differs from expected certificate")
	}
	req, err := http.NewRequest("GET", "https://"+o.name+o.path, nil)
	if err != nil {
		return nil, fmt.Errorf("invalid health request")
	}
	req.Close = true
	if err := req.Write(conn); err != nil {
		return nil, fmt.Errorf("HTTP request failed: %w", err)
	}
	response, err := http.ReadResponse(bufio.NewReaderSize(io.LimitReader(conn, 131073), 4096), req)
	if err != nil {
		return nil, fmt.Errorf("HTTP response failed: %w", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 65537))
	if err != nil || len(body) > 65536 || response.StatusCode != o.status {
		return nil, fmt.Errorf("unexpected HTTP status/body: %d", response.StatusCode)
	}
	return map[string]any{"passed": true, "certificate_verified": true,
		"certificate_sha256": hex.EncodeToString(fingerprint[:]), "group": state.CurveID.String(),
		"protocol": "TLSv1.3", "session_resumed": state.DidResume,
		"http_status": response.StatusCode, "go_version": runtime.Version()}, nil
}

func main() {
	var o options
	flag.StringVar(&o.connect, "connect", "", "Address host:port")
	flag.StringVar(&o.name, "server-name", "", "Certificate DNS name and SNI")
	flag.StringVar(&o.ca, "ca", "", "Private CA PEM; empty uses system roots")
	flag.StringVar(&o.fingerprint, "certificate-sha256", "", "Expected leaf certificate DER SHA-256")
	flag.StringVar(&o.path, "path", "/", "HTTP health path")
	flag.IntVar(&o.status, "status", 200, "Expected HTTP status, 200..299")
	flag.DurationVar(&o.timeout, "timeout", 3*time.Second, "Per-phase timeout")
	flag.Parse()
	result, err := check(o)
	if err != nil {
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"passed": false, "error": err.Error()})
		os.Exit(2)
	}
	_ = json.NewEncoder(os.Stdout).Encode(result)
}
