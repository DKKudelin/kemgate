// Bounded benchmark client. Standard library only; never disables TLS verification.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

type byteConn struct {
	net.Conn
	read, written *atomic.Int64
}

func (c *byteConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.read.Add(int64(n))
	return n, err
}
func (c *byteConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.written.Add(int64(n))
	return n, err
}

type sample struct {
	MS                        float64 `json:"ms"`
	HandshakeMS               float64 `json:"handshake_ms"`
	Reused                    bool    `json:"connection_reused"`
	Resumed                   bool    `json:"session_resumed"`
	Group                     string  `json:"group"`
	Error                     string  `json:"error,omitempty"`
	BackendConnectionRequests int     `json:"backend_connection_requests"`
	BackendSessionReused      string  `json:"backend_session_reused"`
}

func stats(values []float64) map[string]float64 {
	if len(values) == 0 {
		return nil
	}
	copyValues := append([]float64(nil), values...)
	sort.Float64s(copyValues)
	var sum float64
	for _, value := range copyValues {
		sum += value
	}
	p := func(q float64) float64 { return copyValues[int(math.Ceil(q*float64(len(copyValues))))-1] }
	return map[string]float64{"min": copyValues[0], "mean": sum / float64(len(copyValues)), "p50": p(.5), "p95": p(.95), "p99": p(.99), "max": copyValues[len(copyValues)-1]}
}

func main() {
	target := flag.String("target", "", "Docker DNS host:port of the isolated gateway")
	caFile := flag.String("ca", "", "Explicit test CA")
	groupName := flag.String("group", "X25519MLKEM768", "X25519MLKEM768 or X25519")
	mode := flag.String("mode", "new", "new or keepalive")
	count := flag.Int("requests", 200, "Measured requests, 20..2000")
	workers := flag.Int("concurrency", 1, "Concurrent connections, 1..16")
	flag.Parse()
	if *count < 20 || *count > 2000 || *workers < 1 || *workers > 16 || (*mode != "new" && *mode != "keepalive") {
		panic("Invalid bounded benchmark options")
	}
	group := tls.X25519MLKEM768
	if *groupName == "X25519" {
		group = tls.X25519
	} else if *groupName != "X25519MLKEM768" {
		panic("Unsupported TLS group")
	}
	ca, err := os.ReadFile(*caFile)
	if err != nil {
		panic(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		panic("Invalid test CA")
	}
	var read, written atomic.Int64
	makeClient := func() *http.Client {
		transport := &http.Transport{
			TLSClientConfig:   &tls.Config{RootCAs: pool, ServerName: "pqtls.test", MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{group}, NextProtos: []string{"http/1.1"}, ClientSessionCache: tls.NewLRUClientSessionCache(2)},
			DisableKeepAlives: *mode == "new", MaxIdleConnsPerHost: 1, MaxConnsPerHost: 1,
			MaxResponseHeaderBytes: 65536, TLSHandshakeTimeout: 5 * time.Second,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				c, e := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, addr)
				if e != nil {
					return nil, e
				}
				return &byteConn{Conn: c, read: &read, written: &written}, nil
			},
		}
		return &http.Client{Transport: transport, Timeout: 5 * time.Second}
	}
	request := func(client *http.Client) sample {
		var started time.Time
		var observation sample
		req, e := http.NewRequest("GET", "https://"+*target+"/", nil)
		if e != nil {
			observation.Error = e.Error()
			return observation
		}
		req.Host = "pqtls.test"
		trace := &httptrace.ClientTrace{
			TLSHandshakeStart: func() { started = time.Now() },
			TLSHandshakeDone: func(_ tls.ConnectionState, _ error) {
				observation.HandshakeMS = float64(time.Since(started).Nanoseconds()) / 1e6
			},
			GotConn: func(info httptrace.GotConnInfo) { observation.Reused = info.Reused },
		}
		begin := time.Now()
		response, e := client.Do(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
		if e != nil {
			observation.Error = e.Error()
			return observation
		}
		defer response.Body.Close()
		body, e := io.ReadAll(io.LimitReader(response.Body, 65537))
		if e != nil {
			observation.Error = e.Error()
			return observation
		}
		observation.MS = float64(time.Since(begin).Nanoseconds()) / 1e6
		if len(body) > 65536 || response.StatusCode != 200 {
			observation.Error = fmt.Sprintf("Unexpected HTTP status/body: %d", response.StatusCode)
			return observation
		}
		state := response.TLS
		if state == nil || len(state.VerifiedChains) == 0 || state.Version != tls.VersionTLS13 || state.CurveID != group {
			observation.Error = "TLS evidence mismatch"
			return observation
		}
		observation.Group = state.CurveID.String()
		observation.Resumed = state.DidResume
		var backend struct {
			Group              string `json:"group"`
			Protocol           string `json:"protocol"`
			ConnectionRequests int    `json:"connection_requests"`
			SessionReused      string `json:"session_reused"`
		}
		if json.Unmarshal(body, &backend) == nil {
			observation.BackendConnectionRequests = backend.ConnectionRequests
			observation.BackendSessionReused = backend.SessionReused
		}
		if json.Unmarshal(body, &backend) != nil || backend.Group != "X25519MLKEM768" || backend.Protocol != "TLSv1.3" || backend.ConnectionRequests != 1 || backend.SessionReused != "." {
			observation.Error = "Backend TLS evidence mismatch"
		}
		return observation
	}
	var next atomic.Int64
	var stop atomic.Bool
	var ready, done sync.WaitGroup
	ready.Add(*workers)
	done.Add(*workers)
	start := make(chan struct{})
	samples := make(chan sample, *count)
	warmErrors := make(chan string, *workers)
	for i := 0; i < *workers; i++ {
		go func() {
			defer done.Done()
			client := makeClient()
			defer client.CloseIdleConnections()
			for j := 0; j < 3; j++ {
				if s := request(client); s.Error != "" {
					warmErrors <- s.Error
					stop.Store(true)
					break
				}
			}
			ready.Done()
			<-start
			for !stop.Load() {
				n := next.Add(1)
				if n > int64(*count) {
					return
				}
				s := request(client)
				samples <- s
				if s.Error != "" {
					stop.Store(true)
				}
			}
		}()
	}
	ready.Wait()
	read.Store(0)
	written.Store(0)
	begin := time.Now()
	close(start)
	done.Wait()
	elapsed := time.Since(begin).Seconds()
	close(samples)
	close(warmErrors)
	var all []sample
	var latency, handshakes []float64
	var errors []string
	reused, resumed, success := 0, 0, 0
	groups := map[string]int{}
	for e := range warmErrors {
		errors = append(errors, "warmup: "+e)
	}
	for s := range samples {
		all = append(all, s)
		if s.Error != "" {
			errors = append(errors, s.Error)
			continue
		}
		success++
		latency = append(latency, s.MS)
		groups[s.Group]++
		if s.HandshakeMS > 0 {
			handshakes = append(handshakes, s.HandshakeMS)
		}
		if s.Reused {
			reused++
		}
		if s.Resumed {
			resumed++
		}
	}
	passed := success == *count && len(errors) == 0 && resumed == 0
	if *mode == "new" {
		passed = passed && reused == 0 && len(handshakes) == success
	} else {
		passed = passed && reused == success
	}
	result := map[string]any{"passed": passed, "go_version": runtime.Version(), "requested_group": *groupName, "mode": *mode, "concurrency": *workers, "requested_requests": *count, "successful_requests": success, "errors": errors, "elapsed_seconds": elapsed, "requests_per_second": float64(success) / elapsed, "request_ms": stats(latency), "handshake_ms": stats(handshakes), "measured_handshakes": len(handshakes), "reused_connections": reused, "resumed_sessions": resumed, "observed_groups": groups, "tcp_read_bytes": read.Load(), "tcp_written_bytes": written.Load(), "samples": all}
	if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
		panic(err)
	}
	if !passed {
		os.Exit(2)
	}
}
