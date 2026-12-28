package metrics

import (
	"strings"
	"testing"
)

func TestSecurity_HistogramNotDoubleCumulative(t *testing.T) {
	s := New()
	h := s.Histogram("latency_seconds", nil)
	h.Observe(0.001)
	body, _ := s.Expose()
	out := string(body)
	if strings.Contains(out, "} 2") || strings.Contains(out, "} 3") {
		t.Fatalf("histogram double-cumulative:\n%s", out)
	}
	if !strings.Contains(out, `le="+Inf"} 1`) {
		t.Fatalf("expected +Inf bucket = 1:\n%s", out)
	}
}
