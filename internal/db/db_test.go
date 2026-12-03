// SPDX-License-Identifier: Apache-2.0

package db_test

import (
	"context"
	"database/sql"
	"slices"
	"testing"

	"ocisync/internal/db"
	"ocisync/internal/dbtest"
)

// snapshot describes our schema, without goose's and River's own tables.
func snapshot(t *testing.T, conn *sql.DB) []string {
	t.Helper()
	rows, err := conn.Query(`
		SELECT 'column ' || table_name || '.' || column_name || ' ' || data_type || ' ' || is_nullable || ' ' || coalesce(column_default, '')
		FROM information_schema.columns WHERE table_schema = 'public' AND table_name NOT LIKE 'river%' AND table_name NOT LIKE 'goose%'
		UNION ALL SELECT 'index ' || indexdef FROM pg_indexes WHERE schemaname = 'public' AND tablename NOT LIKE 'river%' AND tablename NOT LIKE 'goose%'
		UNION ALL SELECT 'constraint ' || conrelid::regclass || ' ' || pg_get_constraintdef(oid) FROM pg_constraint
			WHERE connamespace = 'public'::regnamespace AND conrelid::regclass::text NOT LIKE 'river%' AND conrelid::regclass::text NOT LIKE 'goose%'
		UNION ALL SELECT 'trigger ' || pg_get_triggerdef(oid) FROM pg_trigger WHERE NOT tgisinternal AND tgrelid::regclass::text NOT LIKE 'river%'
		UNION ALL SELECT 'function ' || proname FROM pg_proc WHERE pronamespace = 'public'::regnamespace AND proname NOT LIKE 'river%'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

// Every migration can be rolled back, leaves nothing behind, and reapplies to
// the identical schema.
func TestMigrationsRollBack(t *testing.T) {
	_, owner := dbtest.New(t)
	ctx := context.Background()
	conn, p, err := db.Provider(owner)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	full := snapshot(t, conn)
	if len(full) < 100 {
		t.Fatalf("the snapshot sees only %d objects", len(full))
	}
	for range p.ListSources() {
		if _, err := p.Down(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if left := snapshot(t, conn); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	if _, err := p.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if again := snapshot(t, conn); !slices.Equal(full, again) {
		t.Error("reapplying gives a different schema")
	}
}
