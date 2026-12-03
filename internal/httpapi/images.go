// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"ocisync/internal/audit"
	"ocisync/internal/db/gen"
	"ocisync/internal/httpapi/oas"
	"ocisync/internal/jobs"
	"ocisync/internal/pipeline"
	"ocisync/internal/risk"
	"ocisync/internal/scan"
)

func (s *server) ListImages(ctx context.Context, r oas.ListImagesRequestObject) (oas.ListImagesResponseObject, error) {
	rows, err := s.Store.ProjectImages(ctx, r.ProjectId)
	if err != nil {
		return nil, err
	}
	out := oas.ListImages200JSONResponse{}
	for _, i := range rows {
		v := oas.Image{Id: i.ID, Registry: i.Alias, Repository: i.Repository, Tag: i.Tag, TagDigest: i.TagDigest, Digest: i.Digest, Platform: i.Platform,
			Size: i.Size, Status: oas.ItemStatus(i.Status), Message: i.Message, Cached: i.Cached, ScannedAt: i.ScannedAt, UpdatedAt: i.UpdatedAt}
		if i.Counts != nil {
			v.Counts = &oas.Counts{}
			if err := json.Unmarshal(i.Counts, v.Counts); err != nil {
				return nil, err
			}
		}
		out = append(out, v)
	}
	return out, nil
}

func (s *server) GetImage(ctx context.Context, r oas.GetImageRequestObject) (oas.GetImageResponseObject, error) {
	i, err := s.Store.ProjectImage(ctx, gen.ProjectImageParams{ID: r.ImageId, ProjectID: r.ProjectId})
	if err != nil {
		return nil, err
	}
	out := oas.GetImage200JSONResponse{Id: i.ID, Repository: i.Repository, Digest: i.Digest, Platform: i.Platform, Size: i.Size,
		Reasons: []string{"the image was not scanned"}, Findings: []oas.Finding{}, Unscannable: []oas.Unscannable{}, Misconfigurations: []oas.Misconfiguration{}}
	if err := json.Unmarshal(i.Unscannable, &out.Unscannable); err != nil {
		return nil, err
	}
	if out.Signatures, err = s.signatures(ctx, r.ProjectId, i); err != nil {
		return nil, err
	}
	if i.ScanID == nil {
		return out, nil
	}
	sc, err := s.Store.ScanByID(ctx, *i.ScanID)
	if err != nil {
		return nil, err
	}
	out.ScannedAt, out.Reasons, out.Complete = &sc.CreatedAt, sc.Reasons, len(sc.Reasons) == 0
	var fs []scan.Finding
	if err := json.Unmarshal(sc.Findings, &fs); err != nil {
		return nil, err
	}
	if i.Platform == "chart" {
		var mis []scan.Misconfig
		var notes struct{ Unchecked string }
		if err := errors.Join(json.Unmarshal(sc.Misconfigs, &mis), json.Unmarshal(sc.Feeds, &notes)); err != nil {
			return nil, err
		}
		out.Unchecked = opt(notes.Unchecked)
		for _, m := range mis {
			out.Misconfigurations = append(out.Misconfigurations, oas.Misconfiguration{Id: m.ID, Title: m.Title, Severity: oas.MisconfigurationSeverity(m.Severity.String()), File: m.File, Resource: opt(m.Resource), Message: m.Message})
		}
	}
	rows, err := s.rows(ctx, s.Store.Queries, r.ProjectId)
	if err != nil {
		return nil, err
	}
	pol, err := pipeline.Policy(ctx, s.Store.Queries, r.ProjectId)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	standings := risk.Standings(rows, now)
	for _, f := range fs {
		v := oas.Finding{Id: f.Vuln, Family: f.Family, Package: f.Package, Version: f.Version, Fixed: opt(f.Fixed),
			Severity: oas.FindingSeverity(f.Severity.String()), Rated: f.Rated, Sources: f.Sources, Title: opt(f.Title), Kev: f.KEV}
		for dst, src := range map[**[]string][]string{&v.Aliases: f.Aliases, &v.Binaries: f.Binaries, &v.Cwe: f.CWE} {
			if len(src) > 0 {
				*dst = &src
			}
		}
		if f.CVSS > 0 {
			v.Cvss = &f.CVSS
		}
		if f.EPSS > 0 {
			v.Epss = &f.EPSS
		}
		k := risk.Key{Registry: i.RegistryID, Repository: i.Repository, Vuln: f.Vuln, Family: f.Family, Package: f.Package, Version: f.Version}
		if st, ok := standings[k]; ok && f.Severity >= scan.High {
			v.Decision = &oas.FindingDecision{EntryId: st.Entry.ID, Status: oas.RiskStatus(st.Entry.Status(now)), ExpiresOn: date(st.Row.RiskEntry.ExpiresOn),
				Comment: st.Row.LastComment, Covers: st.Entry.Covers(f, pol, now)}
		}
		out.Findings = append(out.Findings, v)
	}
	return out, nil
}

func (s *server) GetSBOM(ctx context.Context, r oas.GetSBOMRequestObject) (oas.GetSBOMResponseObject, error) {
	i, err := s.Store.ProjectImage(ctx, gen.ProjectImageParams{ID: r.ImageId, ProjectID: r.ProjectId})
	if err != nil {
		return nil, err
	}
	raw, err := s.Store.SBOM(ctx, gen.SBOMParams{ImageID: i.ID, Format: string(r.Format)})
	if err != nil {
		return nil, err
	}
	b, err := pipeline.Unpack(raw)
	if err != nil {
		return nil, err
	}
	return oas.GetSBOM200ApplicationoctetStreamResponse{Body: bytes.NewReader(b), ContentLength: int64(len(b))}, nil
}

// --- vulnerability databases

func (s *server) ListFeeds(ctx context.Context, _ oas.ListFeedsRequestObject) (oas.ListFeedsResponseObject, error) {
	rows, err := s.Store.ListFeeds(ctx)
	if err != nil {
		return nil, err
	}
	out := oas.ListFeeds200JSONResponse{}
	for _, f := range rows {
		stale := f.UpdatedAt == nil || time.Since(*f.UpdatedAt) > time.Duration(f.MaxAgeHours)*time.Hour
		out = append(out, oas.Feed{Name: f.Name, Enabled: f.Enabled, MaxAgeHours: f.MaxAgeHours, UpdatedAt: f.UpdatedAt, FetchedAt: f.FetchedAt,
			CheckedAt: f.CheckedAt, Stale: stale, Records: f.Records, Message: f.Message})
	}
	return out, nil
}

func (s *server) UpdateFeed(ctx context.Context, r oas.UpdateFeedRequestObject) (oas.UpdateFeedResponseObject, error) {
	err := audit.Change(ctx, s.Store, func(q *gen.Queries) (*audit.Entry, error) {
		old, err := q.LockFeed(ctx, string(r.Feed))
		if err != nil || old.Enabled == r.Body.Enabled && old.MaxAgeHours == r.Body.MaxAgeHours {
			return nil, err
		}
		return &audit.Entry{Action: "feed.updated", Target: old.Name,
			Before: audit.State{"enabled": old.Enabled, "maxAgeHours": old.MaxAgeHours},
			After:  audit.State{"enabled": r.Body.Enabled, "maxAgeHours": r.Body.MaxAgeHours}}, q.SetFeed(ctx, gen.SetFeedParams{Name: old.Name, Enabled: r.Body.Enabled, MaxAgeHours: r.Body.MaxAgeHours})
	})
	if err != nil {
		return nil, err
	}
	return oas.UpdateFeed204Response{}, nil
}

func (s *server) RefreshFeeds(ctx context.Context, _ oas.RefreshFeedsRequestObject) (oas.RefreshFeedsResponseObject, error) {
	if _, err := s.Jobs.Insert(ctx, jobs.MirrorFeeds{}, nil); err != nil {
		return nil, err
	}
	return oas.RefreshFeeds202Response{}, nil
}

// --- cache

func (s *server) GetCache(ctx context.Context, _ oas.GetCacheRequestObject) (oas.GetCacheResponseObject, error) {
	set, err := s.Store.CacheSettings(ctx)
	if err != nil {
		return nil, err
	}
	st, err := s.Store.CacheStats(ctx)
	if err != nil {
		return nil, err
	}
	out := oas.GetCache200JSONResponse{Settings: oas.CacheSettings{QuotaGb: set.CacheQuotaGb, RetentionDays: set.CacheRetentionDays},
		UsedBytes: st.Used, NearQuota: st.Used >= int64(set.CacheQuotaGb)<<30/10*9, Images: st.Images, Layers: st.Blobs, Hits: st.Hits, Misses: st.Misses, BytesSaved: st.BytesSaved}
	if st.Images > 0 {
		out.Oldest = &st.Oldest
	}
	return out, nil
}

func (s *server) UpdateCache(ctx context.Context, r oas.UpdateCacheRequestObject) (oas.UpdateCacheResponseObject, error) {
	err := audit.Change(ctx, s.Store, func(q *gen.Queries) (*audit.Entry, error) {
		if _, err := q.LockPlatformSettings(ctx); err != nil {
			return nil, err
		}
		old, err := q.CacheSettings(ctx)
		if err != nil || old.CacheQuotaGb == r.Body.QuotaGb && old.CacheRetentionDays == r.Body.RetentionDays {
			return nil, err
		}
		return &audit.Entry{Action: "cache.updated", Target: "platform",
			Before: audit.State{"quotaGb": old.CacheQuotaGb, "retentionDays": old.CacheRetentionDays},
			After:  audit.State{"quotaGb": r.Body.QuotaGb, "retentionDays": r.Body.RetentionDays}}, q.SetCacheSettings(ctx, gen.SetCacheSettingsParams{CacheQuotaGb: r.Body.QuotaGb, CacheRetentionDays: r.Body.RetentionDays})
	})
	if err != nil {
		return nil, err
	}
	return oas.UpdateCache204Response{}, nil
}

func (s *server) PurgeCache(ctx context.Context, _ oas.PurgeCacheRequestObject) (oas.PurgeCacheResponseObject, error) {
	err := audit.Change(ctx, s.Store, func(*gen.Queries) (*audit.Entry, error) {
		return &audit.Entry{Action: "cache.purged", Target: "platform"}, nil
	})
	if err != nil {
		return nil, err
	}
	if _, err := s.Jobs.Insert(ctx, jobs.CleanCache{Purge: true}, nil); err != nil {
		return nil, err
	}
	return oas.PurgeCache202Response{}, nil
}
