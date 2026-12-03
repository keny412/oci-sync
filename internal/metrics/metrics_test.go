// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"context"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"ocisync/internal/dbtest"
)

// gather reads every metric: name, or name{label} for those with labels.
func gather(t *testing.T, c prometheus.Collector) map[string]float64 {
	t.Helper()
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(c)
	fams, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]float64{}
	for _, f := range fams {
		for _, m := range f.Metric {
			var l []string
			for _, p := range m.Label {
				l = append(l, p.GetValue())
			}
			n := f.GetName()
			if len(l) > 0 {
				n += "{" + strings.Join(l, ",") + "}"
			}
			if f.GetType() == dto.MetricType_COUNTER {
				out[n] = m.Counter.GetValue()
			} else {
				out[n] = m.Gauge.GetValue()
			}
		}
	}
	return out
}

func TestOperations(t *testing.T) {
	store, owner := dbtest.New(t)
	ctx := context.Background()
	db, err := pgx.Connect(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	c := New(store)
	quiet := []string{"runs_open", "run_oldest_open_seconds", "rules_overdue", "runs_failed_day", "pushed_tags", "risks_pending", "risks_expiring", "notifications_unsent", "signing_key_active"}
	for n, v := range gather(t, c) {
		for _, q := range quiet {
			if n == "ocisync_"+q && v != 0 {
				t.Errorf("a new installation reports %s %v", n, v)
			}
		}
	}
	// Each comment says whether the row counts.
	_, err = db.Exec(ctx, `
INSERT INTO users (id, username, source) VALUES ('00000000-0000-0000-0000-00000000000a', 'olivia', 'ldap');
INSERT INTO projects (id, slug, display_name, archived_at) VALUES
  ('00000000-0000-0000-0000-000000000001', 'team', 'T', NULL), ('00000000-0000-0000-0000-000000000002', 'gone', 'G', now());
INSERT INTO registries (id, alias, name, type, url, connection, tested_at) VALUES ('00000000-0000-0000-0000-0000000000f0', 'r', 'r', 'oci', 'r', '{}', now());
INSERT INTO rules (id, project_id, registry_id, repository, filter, cron, enabled, next_run_at) VALUES
  ('00000000-0000-0000-0000-000000000011', '00000000-0000-0000-0000-000000000001', '00000000-0000-0000-0000-0000000000f0', 'a', '{}', '0 3 * * *', true, now() - interval '16 minutes'), -- overdue
  ('00000000-0000-0000-0000-000000000012', '00000000-0000-0000-0000-000000000001', '00000000-0000-0000-0000-0000000000f0', 'b', '{}', '0 3 * * *', true, now() - interval '14 minutes'), -- soon
  ('00000000-0000-0000-0000-000000000013', '00000000-0000-0000-0000-000000000001', '00000000-0000-0000-0000-0000000000f0', 'c', '{}', '0 3 * * *', false, NULL),                           -- off
  ('00000000-0000-0000-0000-000000000014', '00000000-0000-0000-0000-000000000002', '00000000-0000-0000-0000-0000000000f0', 'd', '{}', '0 3 * * *', true, now() - interval '1 day');        -- archived
INSERT INTO sync_runs (id, rule_id, rule_version, trigger, status, created_at) VALUES
  ('00000000-0000-0000-0000-000000000021', '00000000-0000-0000-0000-000000000011', 1, 'manual', 'processing', now() - interval '2 hours'), -- open, the oldest
  ('00000000-0000-0000-0000-000000000022', '00000000-0000-0000-0000-000000000012', 1, 'manual', 'queued', now()),                         -- open
  ('00000000-0000-0000-0000-000000000023', '00000000-0000-0000-0000-000000000011', 1, 'manual', 'failed', now() - interval '23 hours'),   -- failed
  ('00000000-0000-0000-0000-000000000024', '00000000-0000-0000-0000-000000000011', 1, 'manual', 'failed', now() - interval '25 hours'),   -- long ago
  ('00000000-0000-0000-0000-000000000025', '00000000-0000-0000-0000-000000000011', 1, 'manual', 'done', now() - interval '3 hours'),
  ('00000000-0000-0000-0000-000000000026', '00000000-0000-0000-0000-000000000014', 1, 'manual', 'done', now());                            -- archived
INSERT INTO sync_items (run_id, repository, tag, digest, status, updated_at) VALUES
  ('00000000-0000-0000-0000-000000000025', 'a', '1', 'x', 'blocked', now() - interval '3 hours'), -- replaced by the next
  ('00000000-0000-0000-0000-000000000021', 'a', '1', 'x', 'pushed', now()),
  ('00000000-0000-0000-0000-000000000021', 'a', '2', 'x', 'pending', now()),                      -- not a result
  ('00000000-0000-0000-0000-000000000025', 'a', '3', 'x', 'blocked', now()),
  ('00000000-0000-0000-0000-000000000026', 'd', '1', 'x', 'blocked', now());                      -- archived
INSERT INTO risk_entries (project_id, registry_id, registry, repository, vuln, family, package, version, severity, kev, state, expires_on, requested_by, requester)
SELECT '00000000-0000-0000-0000-000000000001', '00000000-0000-0000-0000-0000000000f0', 'r', 'a', v, 'f', 'p', '1', 3, false, s, (now() AT TIME ZONE 'utc')::date + d, '00000000-0000-0000-0000-00000000000a', 'o'
FROM (VALUES ('V1', 'pending', 5), ('V2', 'pending_second', 0), ('V3', 'pending', -1), ('V4', 'validated', 30), ('V5', 'validated', 31), ('V6', 'validated', 0), ('V7', 'validated', -1), ('V8', 'rejected', 5)) x(v, s, d);
INSERT INTO notifications (project_id, event, body, created_at, sent_at)
SELECT '00000000-0000-0000-0000-000000000001', 'e', '{}', now() - a::interval, CASE WHEN sent THEN now() END
FROM (VALUES ('2 hours', false), ('2 hours', true), ('30 minutes', false), ('8 days', false)) x(a, sent);
INSERT INTO pushed_tags (project_id, destination, tag, digest, media_type, size, registry_id, repository, source_tag, source, trust, missing_at)
SELECT '00000000-0000-0000-0000-000000000001', 'team/r/a', t, 'x', 'm', 1, '00000000-0000-0000-0000-0000000000f0', 'a', t, 'x', '', CASE WHEN t = '9' THEN now() END FROM (VALUES ('1'), ('2'), ('9')) x(t);
INSERT INTO signing_keys (name, source, ref, chain, thumbprint, not_before, not_after, state, tested_at)
SELECT s, 'vault', 'r', 'c', s, now(), now() + interval '10 days', s, now() FROM (VALUES ('active'), ('staged'), ('verify_only')) x(s);
UPDATE vuln_feeds SET message = 'x', updated_at = now() - interval '2 hours', max_age_hours = 48 WHERE name = 'osv';
UPDATE vuln_feeds SET enabled = false WHERE name = 'kev';
`)
	if err != nil {
		t.Fatal(err)
	}
	got := gather(t, c)
	for n, want := range map[string]float64{
		"runs_open": 2, "run_oldest_open_seconds": 7200, "rules_overdue": 1, "runs_failed_day": 1, "tags{pushed}": 1, "tags{blocked}": 1, "pushed_tags": 2,
		"risks_pending": 2, "risks_expiring": 2, "notifications_unsent": 1, "signing_key_active": 1, "signing_enabled": 1,
		"signing_key_expiry_seconds{active,active}": 864000, "signing_key_expiry_seconds{verify_only,verify_only}": 864000,
		"feed_failing{osv}": 1, "feed_failing{nvd}": 0, "feed_enabled{osv}": 1, "feed_enabled{kev}": 0, "feed_age_seconds{osv}": 7200, "feed_max_age_seconds{osv}": 172800,
	} {
		v, ok := got["ocisync_"+n]
		if !ok || v < want-30 || v > want+30 || want < 100 && v != want {
			t.Errorf("%s: %v, want %v", n, v, want)
		}
	}
	if _, ok := got["ocisync_feed_age_seconds{epss}"]; ok {
		t.Error("a feed that was never fetched has an age")
	}
	if _, ok := got["ocisync_tags{pending}"]; ok {
		t.Error("pending counts as a result")
	}
	if _, err := db.Exec(ctx, "UPDATE platform_settings SET sign_images = false"); err != nil {
		t.Fatal(err)
	}
	if v, ok := gather(t, c)["ocisync_signing_enabled"]; !ok || v != 0 {
		t.Error("signing counts as on while it is off")
	}
	if _, err := db.Exec(ctx, "DELETE FROM signing_keys WHERE state = 'active'"); err != nil {
		t.Fatal(err)
	}
	if gather(t, c)["ocisync_signing_key_active"] != 0 {
		t.Error("a key that is not active counts as active")
	}
}

// Every metric is explained, every alert uses metrics that exist, and the README
// lists them all.
func TestDocumented(t *testing.T) {
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	for n := range names {
		if !strings.HasSuffix(help[n], ".") || !strings.Contains(string(readme), "`ocisync_"+n+"`") {
			t.Errorf("%s is not explained", n)
		}
	}
	if len(help) != len(names) {
		t.Errorf("%d explanations of %d metrics", len(help), len(names))
	}
	alerts, err := os.ReadFile("../../deploy/helm/oci-sync/files/alerts.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`ocisync_[a-z_]+`).FindAllString(string(alerts), -1) {
		n := strings.TrimPrefix(m, "ocisync_")
		if _, ok := names[n]; !ok && m != "ocisync_http_request_seconds_count" {
			t.Errorf("no metric %s, so its alert can never fire", m)
		}
	}
}
