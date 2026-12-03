// SPDX-License-Identifier: Apache-2.0

package schedule

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	for _, e := range []string{"0 3 * * *", "  17   2 * *  MON ", "*/15 * * * *", "0 0 29 2 *", "0 0 1 1 *", "5,20,35,50 * * * *"} {
		if s, err := Parse(e); err != nil || s.Expr != strings.Join(strings.Fields(e), " ") {
			t.Errorf("%q: %v", e, err)
		}
	}
	for name, e := range map[string]string{
		"time zone": "TZ=Asia/Tokyo 0 3 * * *", "time zone 2": "CRON_TZ=Asia/Tokyo 0 3 * * *", "descriptor": "@daily", "every": "@every 1h",
		"six fields": "0 0 3 * * *", "four fields": "0 3 * *", "empty": "", "range": "61 3 * * *", "words": "now",
		"never": "0 0 30 2 *", "each minute": "* * * * *", "14 minutes": "*/14 * * * *", "pair": "0,5 3 * * *",
		"across the hour": "0,50 * * * *", "across midnight": "0,55 0,23 * * *", "pair on a rare day": "0,5 0 29 2 *", "long": strings.Repeat("0,", 100) + "0 3 * * *",
	} {
		if _, err := Parse(e); err == nil {
			t.Errorf("%s was accepted: %q", name, e)
		}
	}
}

func TestAlwaysUTC(t *testing.T) {
	s, _ := Parse("0 3 * * *")
	tokyo := time.FixedZone("JST", 9*3600)
	got := s.Next(time.Date(2026, 11, 29, 11, 0, 0, 0, tokyo)) // 02:00 UTC
	if want := time.Date(2026, 11, 29, 3, 0, 0, 0, time.UTC); !got.Equal(want) || got.Location() != time.UTC {
		t.Errorf("got %v", got)
	}
	if n := s.NextN(got, 3); len(n) != 3 || !n[2].Equal(got.AddDate(0, 0, 3)) {
		t.Errorf("%v", n)
	}
}

func TestDescribe(t *testing.T) {
	for e, want := range map[string]string{
		"17 2 * * *": "Every day at 02:17 UTC", "5 4 * * 2": "Every Tuesday at 04:05 UTC",
		"9 3,9,15,21 * * *": "Every day at 03:09, 09:09, 15:09, 21:09 UTC",
		"0 0 1 * *":         "Custom schedule 0 0 1 * * (UTC)", "*/15 * * * *": "Custom schedule */15 * * * * (UTC)",
		"0 1-5 * * *": "Custom schedule 0 1-5 * * * (UTC)", "0 3 * * MON": "Custom schedule 0 3 * * MON (UTC)",
	} {
		s, err := Parse(e)
		if err != nil || s.Describe() != want {
			t.Errorf("%s: %q %v", e, s.Describe(), err)
		}
	}
}

func TestWindow(t *testing.T) {
	w := func(a, b string) Window {
		x, err := ParseWindow(a, b)
		if err != nil {
			t.Fatal(err)
		}
		if s, e := x.Bounds(); s != a || e != b {
			t.Errorf("%s-%s became %s-%s", a, b, s, e)
		}
		return x
	}
	if DefaultWindow != w("00:00", "05:59") || DefaultWindow.Len() != 360 {
		t.Error("the default window is wrong")
	}
	for _, c := range []struct {
		in, out Window
		want    bool
	}{
		{w("01:00", "02:00"), DefaultWindow, true}, {DefaultWindow, DefaultWindow, true}, {w("05:00", "06:00"), DefaultWindow, false},
		{w("23:00", "01:00"), DefaultWindow, false}, {w("23:00", "01:00"), w("22:00", "04:00"), true}, {w("03:00", "23:00"), w("22:00", "04:00"), false},
		{w("00:00", "23:59"), DefaultWindow, false}, {w("03:00", "03:00"), DefaultWindow, true},
	} {
		if got := c.in.Within(c.out); got != c.want {
			t.Errorf("%v within %v: %v", c.in, c.out, got)
		}
	}
	narrow := w("01:00", "02:00")
	if Effective(DefaultWindow, &narrow) != narrow || Effective(DefaultWindow, nil) != DefaultWindow || Effective(w("03:00", "04:00"), &narrow) != w("03:00", "04:00") {
		t.Error("effective window is wrong")
	}
	for _, bad := range [][2]string{{"24:00", "01:00"}, {"x", "01:00"}, {"", ""}, {"01:00", "01:60"}} {
		if _, err := ParseWindow(bad[0], bad[1]); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

func TestPropose(t *testing.T) {
	windows := []Window{DefaultWindow, {60, 90}, {22 * 60, 4 * 60}, {200, 200}, {0, day - 1}}
	for _, preset := range []string{Daily, Every6, Weekly} {
		for _, w := range windows {
			seen := map[string]bool{}
			for i := range 300 {
				image := fmt.Sprintf("library/app%d", i)
				s, err := Propose(preset, "docker.io", image, 0, w)
				if err != nil {
					t.Fatal(err)
				}
				if again, _ := Propose(preset, "docker.io", image, 0, w); again.Expr != s.Expr {
					t.Fatal("not stable")
				}
				seen[s.Expr] = true
				runs := s.NextN(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), 4)
				inside := 0
				for _, r := range runs {
					if w.Contains(r.Hour()*60 + r.Minute()) {
						inside++
					}
				}
				if preset != Every6 && inside != 4 || preset == Every6 && inside < 1 {
					t.Fatalf("%s is outside %v", s.Expr, w)
				}
				gap := runs[1].Sub(runs[0])
				if want := map[string]time.Duration{Daily: 24 * time.Hour, Every6: 6 * time.Hour, Weekly: 168 * time.Hour}[preset]; gap != want {
					t.Fatalf("%s runs every %v", s.Expr, gap)
				}
			}
			if w.Len() > 300 && len(seen) < 150 {
				t.Errorf("%s in %v: only %d distinct times", preset, w, len(seen))
			}
		}
	}
	a, _ := Propose(Daily, "docker.io", "x", 0, DefaultWindow)
	b, _ := Propose(Daily, "docker.io", "x", 1, DefaultWindow)
	c, _ := Propose(Daily, "quay.io", "x", 0, DefaultWindow)
	if a.Expr == b.Expr || a.Expr == c.Expr {
		t.Errorf("%s %s %s", a.Expr, b.Expr, c.Expr)
	}
	if _, err := Propose("hourly", "a", "b", 0, DefaultWindow); err == nil {
		t.Error("unknown preset accepted")
	}
}
