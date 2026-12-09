package main

import "testing"

func TestNearestRankQuantilesAndNonMutation(t *testing.T) {
	values := []float64{8, 2, 7, 1, 3, 5, 6, 4}
	got := stats(values)
	for key, want := range map[string]float64{"min": 1, "mean": 4.5, "p50": 4, "p95": 8, "p99": 8, "max": 8} {
		if got[key] != want {
			t.Errorf("%s: got %f, want %f", key, got[key], want)
		}
	}
	if values[0] != 8 {
		t.Fatal("Percentiles mutated raw evidence")
	}
	if stats(nil) != nil {
		t.Fatal("An empty handshake sample must not produce zero-valued latency")
	}
}
