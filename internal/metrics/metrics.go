// SPDX-License-Identifier: Apache-2.0

// Package metrics exposes the builder's state to Prometheus.
package metrics

import (
	"context"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"ocisync/internal/db"
)

type collector struct {
	store *db.Store
	desc  map[string]*prometheus.Desc
}

// help says what each metric means. The README lists them.
var help = map[string]string{
	"cache_used_bytes": "Bytes in the builder cache.", "cache_quota_bytes": "Configured cache quota.", "cache_images": "Images in the cache.", "cache_layers": "Layers in the cache.",
	"cache_oldest_seconds": "Age of the oldest cached image.", "cache_hits_total": "Layers found in the cache.", "cache_misses_total": "Layers that were downloaded.", "cache_saved_bytes_total": "Bytes not downloaded again.",
	"feed_age_seconds": "Age of a vulnerability database's data.", "feed_max_age_seconds": "Age at which it is too old.", "feed_enabled": "Whether a database is used.", "feed_failing": "Whether its last update failed.",
	"signing_key_expiry_seconds": "Seconds until a signing key's certificates expire.", "signing_key_active": "Whether a signing key is active.", "signing_enabled": "Whether images are signed before they are pushed.", "resign_pending": "Images that only this key has signed.",
	"runs_open": "Runs queued or in progress.", "run_oldest_open_seconds": "Age of the oldest of them.", "rules_overdue": "Rules whose run is more than 15 minutes late.", "runs_failed_day": "Runs that failed in the last day.",
	"tags": "Tags by their newest state.", "pushed_tags": "Tags in the internal registry.", "risks_pending": "Risk entries waiting for a decision.", "risks_expiring": "Acceptances that expire within 30 days.", "notifications_unsent": "Notifications that could not be sent for an hour.",
}

var names = map[string][]string{
	"cache_used_bytes": nil, "cache_quota_bytes": nil, "cache_images": nil, "cache_layers": nil, "cache_oldest_seconds": nil,
	"cache_hits_total": nil, "cache_misses_total": nil, "cache_saved_bytes_total": nil,
	"feed_age_seconds": {"feed"}, "feed_enabled": {"feed"}, "feed_failing": {"feed"}, "feed_max_age_seconds": {"feed"},
	"signing_key_expiry_seconds": {"key", "state"}, "signing_key_active": nil, "signing_enabled": nil, "resign_pending": {"key"},
	"runs_open": nil, "run_oldest_open_seconds": nil, "rules_overdue": nil, "runs_failed_day": nil, "tags": {"state"}, "pushed_tags": nil,
	"risks_pending": nil, "risks_expiring": nil, "notifications_unsent": nil,
}

// New returns a collector that reads the database on every scrape.
func New(s *db.Store) prometheus.Collector {
	c := &collector{s, map[string]*prometheus.Desc{}}
	for n, labels := range names {
		c.desc[n] = prometheus.NewDesc("ocisync_"+n, help[n], labels, nil)
	}
	return c
}

func (c *collector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range c.desc {
		ch <- d
	}
}

func (c *collector) Collect(ch chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	put := func(kind prometheus.ValueType, name string, v float64, labels ...string) {
		ch <- prometheus.MustNewConstMetric(c.desc[name], kind, v, labels...)
	}
	set, err1 := c.store.CacheSettings(ctx)
	st, err2 := c.store.CacheStats(ctx)
	feeds, err3 := c.store.ListFeeds(ctx)
	keys, err4 := c.store.ListSigningKeys(ctx)
	ops, err5 := c.store.Operations(ctx)
	tags, err6 := c.store.TagStatesAll(ctx)
	platform, err7 := c.store.PlatformSettings(ctx)
	for _, err := range []error{err1, err2, err3, err4, err5, err6, err7} {
		if err != nil {
			ch <- prometheus.NewInvalidMetric(c.desc["cache_used_bytes"], err)
			return
		}
	}
	g, n := prometheus.GaugeValue, prometheus.CounterValue
	put(g, "cache_used_bytes", float64(st.Used))
	put(g, "cache_quota_bytes", float64(int64(set.CacheQuotaGb)<<30))
	put(g, "cache_images", float64(st.Images))
	put(g, "cache_layers", float64(st.Blobs))
	if st.Images > 0 {
		put(g, "cache_oldest_seconds", time.Since(st.Oldest).Seconds())
	}
	put(n, "cache_hits_total", float64(st.Hits))
	put(n, "cache_misses_total", float64(st.Misses))
	put(n, "cache_saved_bytes_total", float64(st.BytesSaved))
	for n, v := range map[string]int64{"runs_open": ops.OpenRuns, "rules_overdue": ops.OverdueRules, "runs_failed_day": ops.FailedRuns, "risks_pending": ops.PendingRisks,
		"risks_expiring": ops.ExpiringRisks, "notifications_unsent": ops.Unsent, "pushed_tags": ops.PushedTags} {
		put(g, n, float64(v))
	}
	put(g, "run_oldest_open_seconds", ops.OldestOpen)
	for _, t := range tags {
		put(g, "tags", float64(t.Count), t.Status)
	}
	b := map[bool]float64{true: 1}
	active := false
	for _, k := range keys {
		active = active || k.SigningKey.State == "active"
		put(g, "signing_key_expiry_seconds", time.Until(k.SigningKey.NotAfter).Seconds(), k.SigningKey.Name, k.SigningKey.State)
		put(g, "resign_pending", float64(k.Pending), k.SigningKey.Name)
	}
	put(g, "signing_key_active", b[active])
	put(g, "signing_enabled", b[platform.SignImages])
	for _, f := range feeds {
		put(g, "feed_max_age_seconds", float64(f.MaxAgeHours)*3600, f.Name)
		put(g, "feed_enabled", b[f.Enabled], f.Name)
		put(g, "feed_failing", b[f.Message != ""], f.Name)
		if f.UpdatedAt != nil {
			put(g, "feed_age_seconds", time.Since(*f.UpdatedAt).Seconds(), f.Name)
		}
	}
}
