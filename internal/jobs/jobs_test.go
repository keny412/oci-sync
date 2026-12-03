// SPDX-License-Identifier: Apache-2.0

package jobs

import (
	"testing"
	"time"

	"ocisync/internal/db/gen"
)

func TestFeedsDue(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) *time.Time { t := now.Add(-d); return &t }
	for name, c := range map[string]struct {
		feeds []gen.VulnFeed
		want  bool
	}{
		"nothing":            {nil, false},
		"never checked":      {[]gen.VulnFeed{{Enabled: true, CheckedAt: at(time.Hour)}, {Enabled: true}}, true},
		"never, but off":     {[]gen.VulnFeed{{Enabled: true, CheckedAt: at(time.Hour)}, {}}, false},
		"its turn is now":    {[]gen.VulnFeed{{Enabled: true, CheckedAt: at(6 * time.Hour)}}, false},
		"missed its turn":    {[]gen.VulnFeed{{Enabled: true, CheckedAt: at(7 * time.Hour)}}, true},
		"missed it, but off": {[]gen.VulnFeed{{CheckedAt: at(7 * time.Hour)}}, false},
	} {
		if got := feedsDue(c.feeds, now); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
