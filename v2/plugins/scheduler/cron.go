package scheduler

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// CronExpr is a parsed 5-field cron expression:
// minute hour day-of-month month day-of-week (0/7=Sunday).
// Supports *, */n, a, a-b, a-b/n, and comma lists. Names (JAN/MON)
// are NOT supported and error loudly.
type CronExpr struct {
	minute, hour, dom, month, dow map[int]bool
	domRestricted, dowRestricted  bool
	Raw                           string
}

func parseField(s string, lo, hi int) (map[int]bool, error) {
	out := map[int]bool{}
	for _, part := range strings.Split(s, ",") {
		step := 1
		rng := part
		if i := strings.Index(part, "/"); i >= 0 {
			rng = part[:i]
			n, err := strconv.Atoi(part[i+1:])
			if err != nil || n < 1 {
				return nil, fmt.Errorf("bad step %q", part)
			}
			step = n
		}
		var a, b int
		switch {
		case rng == "*":
			a, b = lo, hi
		case strings.Contains(rng, "-"):
			p := strings.SplitN(rng, "-", 2)
			var err error
			if a, err = strconv.Atoi(p[0]); err != nil {
				return nil, fmt.Errorf("bad range %q", part)
			}
			if b, err = strconv.Atoi(p[1]); err != nil {
				return nil, fmt.Errorf("bad range %q", part)
			}
		default:
			n, err := strconv.Atoi(rng)
			if err != nil {
				return nil, fmt.Errorf("bad value %q (names unsupported)", part)
			}
			a, b = n, n
		}
		if a < lo || b > hi || a > b {
			return nil, fmt.Errorf("value %q out of range %d-%d", part, lo, hi)
		}
		for v := a; v <= b; v += step {
			out[v] = true
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty field %q", s)
	}
	return out, nil
}

func ParseCron(expr string) (*CronExpr, error) {
	f := strings.Fields(expr)
	if len(f) != 5 {
		return nil, fmt.Errorf("cron needs 5 fields, got %d in %q", len(f), expr)
	}
	var err error
	c := &CronExpr{Raw: expr, domRestricted: f[2] != "*", dowRestricted: f[4] != "*"}
	if c.minute, err = parseField(f[0], 0, 59); err != nil {
		return nil, err
	}
	if c.hour, err = parseField(f[1], 0, 23); err != nil {
		return nil, err
	}
	if c.dom, err = parseField(f[2], 1, 31); err != nil {
		return nil, err
	}
	if c.month, err = parseField(f[3], 1, 12); err != nil {
		return nil, err
	}
	if c.dow, err = parseField(f[4], 0, 7); err != nil {
		return nil, err
	}
	if c.dow[7] {
		c.dow[0] = true
		delete(c.dow, 7)
	}
	return c, nil
}

func (c *CronExpr) matches(t time.Time) bool {
	if !c.minute[t.Minute()] || !c.hour[t.Hour()] || !c.month[int(t.Month())] {
		return false
	}
	domOK, dowOK := c.dom[t.Day()], c.dow[int(t.Weekday())]
	// Standard cron: when both dom and dow are restricted, either matches.
	if c.domRestricted && c.dowRestricted {
		return domOK || dowOK
	}
	return domOK && dowOK
}

// Next returns the first matching minute strictly after t (search ≤ 4y).
func (c *CronExpr) Next(t time.Time) (time.Time, error) {
	n := t.Truncate(time.Minute).Add(time.Minute)
	limit := n.AddDate(4, 0, 0)
	for n.Before(limit) {
		if c.matches(n) {
			return n, nil
		}
		n = n.Add(time.Minute)
	}
	return time.Time{}, fmt.Errorf("cron %q has no occurrence within 4 years", c.Raw)
}
