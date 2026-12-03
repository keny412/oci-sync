// SPDX-License-Identifier: Apache-2.0

// Package dbtest gives each test its own migrated PostgreSQL database.
package dbtest

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ocisync/internal/db"
)

const appRole = "ocisync_test_app"

// New returns a store connected as the restricted service role, and the URL of
// the same database as its owner. OCISYNC_TEST_DATABASE_URL must point at a
// throwaway server with superuser rights; `make test` requires it.
func New(t *testing.T) (*db.Store, string) {
	t.Helper()
	admin := os.Getenv("OCISYNC_TEST_DATABASE_URL")
	if admin == "" {
		if os.Getenv("OCISYNC_TEST_REQUIRE_DB") != "" {
			t.Fatal("OCISYNC_TEST_DATABASE_URL is required")
		}
		t.Skip("OCISYNC_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	cfg, err := pgx.ParseConfig(admin)
	if err != nil {
		t.Fatal(err)
	}
	exec := func(sql string) {
		c, err := pgx.ConnectConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close(ctx)
		if _, err := c.Exec(ctx, sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec(fmt.Sprintf(`DO $$ BEGIN
		PERFORM pg_advisory_xact_lock(7226);
		IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '%[1]s') THEN CREATE ROLE %[1]s LOGIN; END IF;
	END $$`, appRole))
	name := "t_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	exec("CREATE DATABASE " + name)

	dsn := func(user string) string {
		return fmt.Sprintf("host=%s port=%d user=%s dbname=%s pool_max_conns=8", cfg.Host, cfg.Port, user, name)
	}
	owner := strings.ReplaceAll(dsn(cfg.User), " pool_max_conns=8", "")
	if err := db.Migrate(ctx, owner, appRole); err != nil {
		t.Fatal(err)
	}
	store, err := db.Open(ctx, dsn(appRole))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		store.Pool.Close()
		exec("DROP DATABASE " + name + " WITH (FORCE)")
	})
	return store, owner
}
