// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"net/url"

	"ocisync/internal/config"
	"ocisync/internal/db"
	"ocisync/internal/db/gen"
	"ocisync/internal/egress"
	"ocisync/internal/vulndb"
)

// endpoints tells the API what the builder connects to, for the allowlist.
type endpoints struct {
	store   *db.Store
	cfg     *config.Config
	feeds   *vulndb.Mirror
	maven   *egress.Client
	proxied bool // a platform proxy exists
}

func (e endpoints) add(ctx context.Context, q *gen.Queries, purpose, name, host string, direct, seen bool) error {
	if host == "" {
		return nil
	}
	return q.AddEndpoint(ctx, gen.AddEndpointParams{Purpose: purpose, Name: name, Host: host, Proxied: !direct && e.proxied, Seen: seen})
}

// configured replaces what an earlier start was configured with.
func (e endpoints) configured(ctx context.Context) error {
	c := e.cfg
	type row struct {
		purpose, name, url string
		direct             bool
	}
	rows := []row{{"proxy", "platform proxy", c.ProxyURL, true}, {"internal", "internal registry", "https://" + c.RegistryHost, true}, {"signing", "Vault", c.Sign.VaultAddr, true}}
	for _, u := range c.Scan.MavenURLs {
		rows = append(rows, row{"maven", "Maven", u, c.Scan.MavenDirect})
	}
	if c.Sign.Azure {
		rows = append(rows, row{"signing", "Azure sign-in", "https://login.microsoftonline.com", !e.proxied})
	}
	return e.store.InTx(ctx, func(q *gen.Queries) error {
		if err := q.ClearConfiguredEndpoints(ctx); err != nil {
			return err
		}
		for _, r := range rows {
			u, err := url.Parse(r.url)
			if err != nil {
				continue
			}
			if err := e.add(ctx, q, r.purpose, r.name, u.Host, r.direct, false); err != nil {
				return err
			}
		}
		for feed, host := range e.feeds.Sources.Configured() {
			if err := e.add(ctx, q, "feed", feed, host, c.Scan.FeedsDirect, false); err != nil {
				return err
			}
		}
		return nil
	})
}

// seen adds the hosts that were really contacted, CDNs included.
func (e endpoints) seen(ctx context.Context) error {
	return e.store.InTx(ctx, func(q *gen.Queries) error {
		for feed, hosts := range e.feeds.Seen() {
			for _, h := range hosts {
				if err := e.add(ctx, q, "feed", feed, h, e.cfg.Scan.FeedsDirect, true); err != nil {
					return err
				}
			}
		}
		for _, h := range e.maven.Hosts() {
			if err := e.add(ctx, q, "maven", "Maven", h, e.cfg.Scan.MavenDirect, true); err != nil {
				return err
			}
		}
		return nil
	})
}
