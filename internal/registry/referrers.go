package registry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/regclient/regclient/types/descriptor"
	"github.com/regclient/regclient/types/ref"
)

// maxReferrers bounds what one image may have attached.
const maxReferrers = 100

// Referrers lists what upstream attached to a digest, through the Referrers API
// or the fallback tag.
func (r *Resolver) Referrers(ctx context.Context, repository, dig string) ([]descriptor.Descriptor, error) {
	base, err := ref.New(r.s.conn.URL + "/" + repository)
	if err != nil {
		return nil, err
	}
	list, err := r.rc.ReferrerList(ctx, base.SetDigest(dig))
	if err != nil {
		err = explain(err)
		var f *Failure
		if errors.As(err, &f) && f.Status == "not_found" {
			return nil, nil
		}
		return nil, err
	}
	// Cutting the list short could hide the one signature that matters.
	if len(list.Descriptors) > maxReferrers {
		return nil, &Failure{"error", fmt.Sprintf("the image has more than %d attached artifacts", maxReferrers)}
	}
	return list.Descriptors, nil
}

// MaxChart bounds a chart archive.
const MaxChart = 32 << 20

// Chart downloads a classic chart's archive. The caller verifies its digest.
func (r *Resolver) Chart(ctx context.Context, name, version string) ([]byte, error) {
	if r.helm == nil {
		return nil, errors.New("not a chart repository")
	}
	for _, v := range r.helm.charts[name] {
		if v.version != version {
			continue
		}
		for _, raw := range v.urls {
			base, err := url.Parse(strings.TrimSuffix(r.s.conn.URL, "/") + "/")
			if err != nil {
				return nil, err
			}
			u, err := base.Parse(raw)
			if err != nil || u.Scheme != "https" || u.User != nil {
				continue // oci:// and http:// are not followed
			}
			return r.download(ctx, u, base)
		}
		return nil, &Failure{"error", "the index gives no https address for " + name + " " + version}
	}
	return nil, &Failure{"not_found", name + " " + version + " no longer exists"}
}

func (r *Resolver) download(ctx context.Context, u, base *url.URL) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "oci-sync")
	// An index may point anywhere; the credential goes to its own host only.
	if u.Host == base.Host {
		r.s.authorize(req)
	}
	resp, err := r.s.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, &Failure{"denied", "access to the chart archive is denied"}
	case http.StatusNotFound:
		return nil, &Failure{"not_found", "the chart archive does not exist"}
	default:
		return nil, fmt.Errorf("the chart archive: status %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxChart+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxChart {
		return nil, &Failure{"not_found", "the chart archive is larger than allowed"}
	}
	return b, nil
}

// Helm reports whether this is a classic chart repository.
func (r *Resolver) Helm() bool { return r.helm != nil }

// Image names a repository the way trust policies match it.
func Image(conn Connection, repository string) string {
	return strings.TrimSuffix(strings.TrimPrefix(conn.URL, "https://"), "/") + "/" + repository
}
