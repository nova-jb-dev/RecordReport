package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nova-jb-dev/RecordReport/internal/clock"
)

func seedDomainWithReportData(t *testing.T, ctx context.Context, st *Store, clientName, fqdn string) (Client, Domain, Sender, SenderIdentity, Report) {
	t.Helper()
	cl, err := st.CreateClient(ctx, clientName, "")
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	dom, err := st.CreateDomain(ctx, cl.ID, fqdn, fqdn)
	if err != nil {
		t.Fatalf("CreateDomain: %v", err)
	}
	snd, si, _, err := st.GetOrCreateSenderIdentity(ctx, dom.ID, "provider:m365:matching", "Microsoft 365", "192.0.2.10", true, false)
	if err != nil {
		t.Fatalf("GetOrCreateSenderIdentity: %v", err)
	}
	if _, err := st.SetSenderDecision(ctx, dom.ID, snd.ID, "genuine"); err != nil {
		t.Fatalf("SetSenderDecision: %v", err)
	}
	rep, err := st.InsertReportWithRows(ctx, Report{
		DomainID:     dom.ID,
		OrgName:      "receiver.example",
		ReportID:     "rep-001",
		PolicyDomain: fqdn,
		BeginTS:      1766534400,
		EndTS:        1766620799,
		PublishedP:   "none",
		SchemaFormat: "rfc9990",
	}, []ReportRow{{
		DomainID:         dom.ID,
		SenderIdentityID: si.ID,
		UTCDay:           "2026-12-24",
		SourceIP:         "192.0.2.10",
		MsgCount:         42,
		Disposition:      "none",
		EvalDKIM:         "pass",
		EvalSPF:          "pass",
		DKIMStatus:       "matches",
		SPFStatus:        "matches",
		DMARCPass:        true,
		HeaderFrom:       fqdn,
	}})
	if err != nil {
		t.Fatalf("InsertReportWithRows: %v", err)
	}
	return cl, dom, snd, si, rep
}

func TestC5_UnassignedClientBuiltInAndProtected(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC), time.UTC)

	st, err := Open(ctx, filepath.Join(dir, "app.db"), filepath.Join(dir, "backups"), clk)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	unassigned, err := st.UnassignedClient(ctx)
	if err != nil {
		t.Fatalf("UnassignedClient: %v", err)
	}
	if unassigned.Name != "Unassigned" || !unassigned.IsSystem {
		t.Fatalf("expected system Unassigned client, got %+v", unassigned)
	}
	if err := st.DeleteClient(ctx, unassigned.ID); !errors.Is(err, ErrSystemClient) {
		t.Fatalf("expected ErrSystemClient on delete, got %v", err)
	}
	if _, err := st.UpdateClient(ctx, unassigned.ID, "Renamed", ""); !errors.Is(err, ErrSystemClient) {
		t.Fatalf("expected ErrSystemClient on rename, got %v", err)
	}

	// Creating a domain with clientID 0 automatically assigns it to Unassigned.
	dom, err := st.CreateDomain(ctx, 0, "quick.example", "quick.example")
	if err != nil {
		t.Fatalf("CreateDomain default client: %v", err)
	}
	if dom.ClientID != unassigned.ID {
		t.Fatalf("expected domain assigned to Unassigned (%d), got %d", unassigned.ID, dom.ClientID)
	}
}

// TestB4_DeleteSenderDomainClientWithReportData proves deleting a sender, a domain,
// and a client holding report data all succeed cleanly with NO ACTION DEFERRABLE INITIALLY DEFERRED.
func TestB4_DeleteSenderDomainClientWithReportData(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC), time.UTC)

	st, err := Open(ctx, filepath.Join(dir, "app.db"), filepath.Join(dir, "backups"), clk)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	// 1. Delete a sender holding report rows.
	_, dom1, snd1, _, _ := seedDomainWithReportData(t, ctx, st, "Northgate Motors", "northgate.example")
	if err := st.DeleteSender(ctx, snd1.ID); err != nil {
		t.Fatalf("DeleteSender failed: %v", err)
	}
	rows1, err := st.ListReportRows(ctx, dom1.ID)
	if err != nil || len(rows1) != 0 {
		t.Fatalf("expected 0 report rows after DeleteSender, got %d (err=%v)", len(rows1), err)
	}

	// 2. Delete a domain holding reports, senders, identities, decisions, and report rows.
	_, dom2, _, _, _ := seedDomainWithReportData(t, ctx, st, "Harbour Dental", "harbourdental.example")
	if err := st.DeleteDomain(ctx, dom2.ID); err != nil {
		t.Fatalf("DeleteDomain failed: %v", err)
	}
	if _, err := st.GetDomain(ctx, dom2.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after DeleteDomain, got %v", err)
	}

	// 3. Delete a client holding domains with full report data.
	cl3, dom3, _, _, _ := seedDomainWithReportData(t, ctx, st, "Fernhill School", "fernhill.example")
	if err := st.DeleteClient(ctx, cl3.ID); err != nil {
		t.Fatalf("DeleteClient failed: %v", err)
	}
	if _, err := st.GetDomain(ctx, dom3.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected domain cascaded after DeleteClient, got %v", err)
	}

	// 4. DeleteClientKeepDomains moves domains and all report data to Unassigned in one transaction.
	cl4, dom4, _, _, _ := seedDomainWithReportData(t, ctx, st, "Mill Road Garage", "millroad.example")
	if err := st.DeleteClientKeepDomains(ctx, cl4.ID); err != nil {
		t.Fatalf("DeleteClientKeepDomains failed: %v", err)
	}
	moved, err := st.GetDomain(ctx, dom4.ID)
	if err != nil {
		t.Fatalf("domain missing after DeleteClientKeepDomains: %v", err)
	}
	var unassignedID int64
	cls, _ := st.ListClients(ctx)
	for _, c := range cls {
		if c.IsSystem {
			unassignedID = c.ID
		}
	}
	if moved.ClientID != unassignedID || unassignedID == 0 {
		t.Fatalf("moved domain client_id=%d, want Unassigned %d", moved.ClientID, unassignedID)
	}
	reps, err := st.ListReports(ctx, dom4.ID)
	if err != nil || len(reps) == 0 {
		t.Fatalf("expected reports preserved, len=%d err=%v", len(reps), err)
	}
}

// TestB4_DeleteAfterTableRebuildMigration verifies B4 survives a migration that rebuilds
// a parent table (changing sqlite_schema table order) AND produces a pre-migration backup.
func TestB4_DeleteAfterTableRebuildMigration(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "app.db")
	backupDir := filepath.Join(dir, "backups")
	clk := clock.NewFake(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC), time.UTC)

	st, err := Open(ctx, dbPath, backupDir, clk)
	if err != nil {
		t.Fatalf("Open v1: %v", err)
	}
	curVer, err := st.SchemaVersion(ctx)
	if err != nil {
		t.Fatalf("SchemaVersion: %v", err)
	}
	cl1, dom1, _, _, _ := seedDomainWithReportData(t, ctx, st, "Mill Road Garage", "millroad.example")
	_, dom2, snd2, _, _ := seedDomainWithReportData(t, ctx, st, "Oakridge Clinic", "oakridge.example")
	_ = st.Close()

	// Rebuild reports table (moves reports after senders/sender_identities in sqlite_schema,
	// which broke ON DELETE RESTRICT in ~half of table creation orders).
	nextVer := curVer + 1
	rebuildMigration := Migration{
		Version: nextVer,
		Name:    fmt.Sprintf("%03d_rebuild_reports_test.sql", nextVer),
		SQL: `
CREATE TABLE reports_new (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  org_name TEXT NOT NULL,
  org_email TEXT NOT NULL DEFAULT '',
  report_id TEXT NOT NULL,
  policy_domain TEXT NOT NULL COLLATE NOCASE,
  begin_ts INTEGER NOT NULL,
  end_ts INTEGER NOT NULL,
  published_p TEXT NOT NULL,
  published_sp TEXT NOT NULL DEFAULT '',
  published_np TEXT NOT NULL DEFAULT '',
  published_adkim TEXT NOT NULL DEFAULT '',
  published_aspf TEXT NOT NULL DEFAULT '',
  published_testing TEXT NOT NULL DEFAULT '',
  published_pct INTEGER NULL,
  discovery_method TEXT NOT NULL DEFAULT '',
  generator TEXT NOT NULL DEFAULT '',
  schema_format TEXT NOT NULL CHECK (schema_format IN ('rfc7489', 'rfc9990')),
  imported_at TEXT NOT NULL,
  UNIQUE(org_name, report_id, policy_domain, begin_ts, end_ts)
);
INSERT INTO reports_new SELECT * FROM reports;
CREATE TABLE report_rows_new (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  report_id INTEGER NOT NULL REFERENCES reports_new(id) ON DELETE CASCADE,
  domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  sender_identity_id INTEGER NOT NULL REFERENCES sender_identities(id) ON DELETE NO ACTION DEFERRABLE INITIALLY DEFERRED,
  utc_day TEXT NOT NULL,
  source_ip TEXT NOT NULL,
  ptr_hostname TEXT NOT NULL DEFAULT '',
  ptr_confirmed INTEGER NOT NULL DEFAULT 0 CHECK (ptr_confirmed IN (0, 1)),
  msg_count INTEGER NOT NULL CHECK (msg_count > 0),
  disposition TEXT NOT NULL,
  eval_dkim TEXT NOT NULL,
  eval_spf TEXT NOT NULL,
  dkim_status TEXT NOT NULL CHECK (dkim_status IN ('matches', 'mismatch', 'fails', 'inconsistent')),
  spf_status TEXT NOT NULL CHECK (spf_status IN ('matches', 'mismatch', 'fails', 'inconsistent')),
  dmarc_pass INTEGER NOT NULL CHECK (dmarc_pass IN (0, 1)),
  is_forwarded INTEGER NOT NULL DEFAULT 0 CHECK (is_forwarded IN (0, 1)),
  forwarded_via_sender_id INTEGER NULL REFERENCES senders(id) ON DELETE SET NULL,
  override_reasons_json TEXT NOT NULL DEFAULT '[]',
  header_from TEXT NOT NULL,
  envelope_from TEXT NOT NULL DEFAULT '',
  envelope_to TEXT NOT NULL DEFAULT '',
  auth_dkim_json TEXT NOT NULL DEFAULT '[]',
  auth_spf_json TEXT NOT NULL DEFAULT '[]'
);
INSERT INTO report_rows_new SELECT * FROM report_rows;
DROP TABLE report_rows;
DROP TABLE reports;
ALTER TABLE reports_new RENAME TO reports;
ALTER TABLE report_rows_new RENAME TO report_rows;
`,
	}

	st2, err := openWithMigrations(ctx, dbPath, backupDir, clk, []Migration{rebuildMigration})
	if err != nil {
		t.Fatalf("openWithMigrations v2: %v", err)
	}
	defer func() { _ = st2.Close() }()

	// Verify pre-migration backup was created.
	backups, err := os.ReadDir(backupDir)
	if err != nil || len(backups) == 0 {
		t.Fatalf("expected pre-migration backup file in %s, got %v (err=%v)", backupDir, backups, err)
	}
	expectedPrefix := fmt.Sprintf("pre-migration-v%d-to-v%d-", curVer, nextVer)
	foundPreMig := false
	for _, b := range backups {
		if strings.HasPrefix(b.Name(), expectedPrefix) {
			foundPreMig = true
		}
	}
	if !foundPreMig {
		t.Fatalf("expected %s backup, found %v", expectedPrefix, backups)
	}

	// Verify deleting sender, domain, and client all succeed after table rebuild.
	if err := st2.DeleteSender(ctx, snd2.ID); err != nil {
		t.Fatalf("DeleteSender after rebuild failed: %v", err)
	}
	if err := st2.DeleteDomain(ctx, dom2.ID); err != nil {
		t.Fatalf("DeleteDomain after rebuild failed: %v", err)
	}
	if err := st2.DeleteClient(ctx, cl1.ID); err != nil {
		t.Fatalf("DeleteClient after rebuild failed: %v", err)
	}
	if _, err := st2.GetDomain(ctx, dom1.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected dom1 deleted via client cascade, got %v", err)
	}
}

func TestC9_BackupRestoreWALCleanupAndRollback(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "app.db")
	backupDir := filepath.Join(dir, "backups")
	clk := clock.NewFake(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC), time.UTC)

	st, err := Open(ctx, dbPath, backupDir, clk)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	if err := st.SetSetting(ctx, "stage_days", "30"); err != nil {
		t.Fatalf("SetSetting: %v", err)
	}
	backupFile := filepath.Join(dir, "manual-backup.db")
	if err := st.Backup(ctx, backupFile); err != nil {
		t.Fatalf("Backup: %v", err)
	}

	// Mutate live DB (creating WAL entries) so we can verify restore replaces it cleanly.
	if err := st.SetSetting(ctx, "stage_days", "99"); err != nil {
		t.Fatalf("SetSetting mutate: %v", err)
	}

	// Reject a corrupt non-SQLite file cleanly without touching live data.
	badFile := filepath.Join(dir, "not-a-db.db")
	if err := os.WriteFile(badFile, []byte(strings.Repeat("corrupt", 50)), 0o600); err != nil {
		t.Fatalf("write bad file: %v", err)
	}
	if err := st.Restore(ctx, badFile); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("expected ErrInvalidBackup for corrupt file, got %v", err)
	}

	// Simulate a swap failure after closing and verify original database is put back intact (C9).
	if err := st.restoreWithSwapHook(ctx, backupFile, func() error {
		return errors.New("simulated swap failure")
	}); err == nil {
		t.Fatal("expected simulated swap error")
	}
	valAfterRollback, ok, err := st.GetSetting(ctx, "stage_days")
	if err != nil || !ok || valAfterRollback != "99" {
		t.Fatalf("expected live setting '99' preserved after failed swap rollback, got %q (ok=%v, err=%v)", valAfterRollback, ok, err)
	}

	// Now perform real restore and verify old setting '30' is restored.
	if err := st.Restore(ctx, backupFile); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	valRestored, ok, err := st.GetSetting(ctx, "stage_days")
	if err != nil || !ok || valRestored != "30" {
		t.Fatalf("expected restored setting '30', got %q (ok=%v, err=%v)", valRestored, ok, err)
	}
}

func TestStore_ClosedReturnsErrClosedAcrossMethods(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC), time.UTC)
	st, err := Open(ctx, filepath.Join(dir, "app.db"), filepath.Join(dir, "backups"), clk)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("second Close should be no-op: %v", err)
	}

	checks := []struct {
		name string
		err  error
	}{
		{"SchemaVersion", func() error { _, e := st.SchemaVersion(ctx); return e }()},
		{"UnassignedClient", func() error { _, e := st.UnassignedClient(ctx); return e }()},
		{"CreateClient", func() error { _, e := st.CreateClient(ctx, "A", ""); return e }()},
		{"ListClients", func() error { _, e := st.ListClients(ctx); return e }()},
		{"CreateDomain", func() error { _, e := st.CreateDomain(ctx, 1, "a.example", "a.example"); return e }()},
		{"GetDomain", func() error { _, e := st.GetDomain(ctx, 1); return e }()},
		{"GetDomainByFQDN", func() error { _, e := st.GetDomainByFQDN(ctx, "a.example"); return e }()},
		{"ListDomains", func() error { _, e := st.ListDomains(ctx); return e }()},
		{"ListSelectors", func() error { _, e := st.ListSelectors(ctx, 1); return e }()},
		{"GetCheck", func() error { _, e := st.GetCheck(ctx, 1); return e }()},
		{"ListConfirmedDestinations", func() error { _, e := st.ListConfirmedDestinations(ctx); return e }()},
		{"ListReports", func() error { _, e := st.ListReports(ctx, 1); return e }()},
		{"ListSenders", func() error { _, e := st.ListSenders(ctx, 1); return e }()},
		{"ListSenderIdentities", func() error { _, e := st.ListSenderIdentities(ctx, 1); return e }()},
		{"ListSenderDecisions", func() error { _, e := st.ListSenderDecisions(ctx, 1); return e }()},
		{"ListReportRows", func() error { _, e := st.ListReportRows(ctx, 1); return e }()},
		{"UpsertIPRDNS", st.UpsertIPRDNS(ctx, IPRDNSCache{IP: "192.0.2.10"})},
		{"GetIPRDNS", func() error { _, _, e := st.GetIPRDNS(ctx, "192.0.2.10"); return e }()},
		{"ListIPRDNSBatch", func() error { _, e := st.ListIPRDNSBatch(ctx, []string{"192.0.2.10"}); return e }()},
		{"ListStageHistory", func() error { _, e := st.ListStageHistory(ctx, 1); return e }()},
		{"GetOpenReview", func() error { _, _, e := st.GetOpenReview(ctx, 1); return e }()},
		{"GetSetting", func() error { _, _, e := st.GetSetting(ctx, "stage_days"); return e }()},
		{"SetSetting", st.SetSetting(ctx, "stage_days", "30")},
		{"ListSettings", func() error { _, e := st.ListSettings(ctx); return e }()},
		{"GetPendingSuggestion", func() error { _, _, e := st.GetPendingSuggestion(ctx, 1); return e }()},
		{"DeletePendingSuggestion", st.DeletePendingSuggestion(ctx, 1)},
		{"Backup", st.Backup(ctx, filepath.Join(t.TempDir(), "b.db"))},
		{"Restore", st.Restore(ctx, filepath.Join(t.TempDir(), "r.db"))},
	}
	for _, tc := range checks {
		if !errors.Is(tc.err, ErrClosed) {
			t.Errorf("%s after Close: got %v, want ErrClosed", tc.name, tc.err)
		}
	}
}

func TestUpgradeFrom9bbedb7Database(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "legacy-9bbedb7.db")
	backupDir := filepath.Join(dir, "backups")
	ctx := context.Background()

	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	if _, err := rawDB.ExecContext(ctx, `PRAGMA foreign_keys = ON;`); err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.ExecContext(ctx, `CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);`); err != nil {
		t.Fatal(err)
	}
	for _, m := range []struct {
		ver  int
		file string
	}{
		{1, "migrations/001_init.sql"},
		{2, "migrations/002_pending_suggestions.sql"},
		{3, "migrations/003_check_suggested_spf.sql"},
	} {
		sqlBytes, rerr := embeddedMigrations.ReadFile(m.file)
		if rerr != nil {
			t.Fatalf("read %s: %v", m.file, rerr)
		}
		if _, err := rawDB.ExecContext(ctx, string(sqlBytes)); err != nil {
			t.Fatalf("exec %s: %v", m.file, err)
		}
		if _, err := rawDB.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (?, '2026-12-24T12:00:00Z')`, m.ver); err != nil {
			t.Fatal(err)
		}
	}

	// Populate records across all v3 tables using invented RFC 2606/5737 data.
	_, err = rawDB.ExecContext(ctx, `
		INSERT INTO clients (id, name, notes, is_system, created_at, updated_at) VALUES
			(2, 'Northgate Motors', 'Web agency DNS.', 0, '2026-11-20T10:00:00Z', '2026-11-20T10:00:00Z');
		INSERT INTO domains (id, client_id, fqdn, display_name, target_policy, current_stage, stage_since, last_good_check_id, created_at, updated_at) VALUES
			(10, 2, 'northgate.example', 'northgate.example', 'reject', 'monitor', '2026-11-23T00:00:00Z', 100, '2026-11-20T10:00:00Z', '2026-12-20T10:00:00Z');
		INSERT INTO domain_selectors (domain_id, selector, source, created_at) VALUES
			(10, 's1', 'manual', '2026-11-20T10:00:00Z');
		INSERT INTO checks (id, domain_id, checked_at, overall_status, spf_status, dkim_status, dmarc_status, dns_route, suggested_spf) VALUES
			(100, 10, '2026-12-20T10:00:00Z', 'pass_with_notes', 'ok', 'ok', 'ok', 'direct', 'v=spf1 include:spf.protection.outlook.com -all');
		INSERT INTO check_findings (check_id, protocol, level, code, message, sort_order) VALUES
			(100, 'dmarc', 'warn', 'p_none', 'Policy is p=none', 1);
		INSERT INTO confirmed_report_destinations (source_org_domain, receiving_address, receiving_domain, kind, confirmed_at) VALUES
			('northgate-vans.example', 'quarantine@northgate.example', 'northgate.example', 'shared_client', '2026-12-04T10:00:00Z');
		INSERT INTO reports (id, domain_id, org_name, org_email, report_id, policy_domain, begin_ts, end_ts, published_p, schema_format, imported_at) VALUES
			(200, 10, 'receiver.example', 'dmarc@receiver.example', 'rep-legacy-1', 'northgate.example', 1780272000, 1780358399, 'none', 'rfc7489', '2026-12-05T08:00:00Z');
		INSERT INTO senders (id, domain_id, display_name, is_matching, created_at, updated_at) VALUES
			(300, 10, 'Microsoft 365', 1, '2026-12-05T08:00:00Z', '2026-12-05T08:00:00Z');
		INSERT INTO sender_identities (id, domain_id, sender_id, identity_key, default_name) VALUES
			(310, 10, 300, 'm365', 'Microsoft 365');
		INSERT INTO sender_decisions (sender_id, domain_id, classification, decided_at, updated_at) VALUES
			(300, 10, 'genuine', '2026-12-06T09:00:00Z', '2026-12-06T09:00:00Z');
		INSERT INTO report_rows (report_id, domain_id, sender_identity_id, utc_day, source_ip, msg_count, disposition, eval_dkim, eval_spf, dkim_status, spf_status, dmarc_pass, header_from) VALUES
			(200, 10, 310, '2026-12-04', '192.0.2.10', 250, 'none', 'pass', 'pass', 'matches', 'matches', 1, 'northgate.example');
		INSERT INTO stage_history (domain_id, occurred_at, event_type, to_stage, summary) VALUES
			(10, '2026-11-23T00:00:00Z', 'stage_change', 'monitor', 'Monitoring started');
		INSERT INTO reviews (domain_id, calendar_uid, due_date, cadence_months, status) VALUES
			(10, 'uid-legacy-1', '2026-12-23', 1, 'open');
		INSERT INTO pending_suggestions (domain_id, from_stage, target_stage, host, record_value, suggested_at, gate_passed) VALUES
			(10, 'monitor', 'quarantine', '_dmarc.northgate.example', 'v=DMARC1; p=quarantine; rua=mailto:quarantine@northgate.example', '2026-12-20T10:00:00Z', 1);
		INSERT INTO settings (key, value, updated_at) VALUES
			('stage_days', '45', '2026-12-01T00:00:00Z');
	`)
	if err != nil {
		t.Fatalf("seed legacy data: %v", err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatal(err)
	}

	clk := clock.NewFake(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC), time.UTC)
	st, err := Open(ctx, dbPath, backupDir, clk)
	if err != nil {
		t.Fatalf("Open migrated db: %v", err)
	}
	defer func() { _ = st.Close() }()

	ver, err := st.SchemaVersion(ctx)
	if err != nil || ver < 4 {
		t.Fatalf("SchemaVersion = %d err=%v, want >= 4", ver, err)
	}
	backups, err := os.ReadDir(backupDir)
	if err != nil || len(backups) == 0 {
		t.Fatalf("expected automatic pre-migration backup in %s, got len=%d err=%v", backupDir, len(backups), err)
	}

	clients, _ := st.ListClients(ctx)
	doms, _ := st.ListDomains(ctx)
	sels, _ := st.ListSelectors(ctx, 10)
	chk, err := st.GetCheck(ctx, 100)
	if err != nil {
		t.Fatalf("GetCheck(100): %v", err)
	}
	dests, _ := st.ListConfirmedDestinations(ctx)
	reps, _ := st.ListReports(ctx, 10)
	snds, _ := st.ListSenders(ctx, 10)
	decs, _ := st.ListSenderDecisions(ctx, 10)
	rows, _ := st.ListReportRows(ctx, 10)
	hist, _ := st.ListStageHistory(ctx, 10)
	rev, okRev, _ := st.GetOpenReview(ctx, 10)
	ps, okPS, _ := st.GetPendingSuggestion(ctx, 10)
	stageDaysVal, _, _ := st.GetSetting(ctx, "stage_days")
	appVal, _, _ := st.GetSetting(ctx, "appearance")

	if len(clients) != 2 || len(doms) != 1 || doms[0].FQDN != "northgate.example" ||
		len(sels) != 1 || sels[0].Selector != "s1" ||
		chk.SuggestedSPF == "" || len(chk.Findings) != 1 ||
		len(dests) != 1 || len(reps) != 1 || len(snds) != 1 ||
		len(decs) != 1 || len(rows) != 1 || rows[0].MsgCount != 250 ||
		len(hist) != 1 || !okRev || rev.DueDate != "2026-12-23" ||
		!okPS || ps.TargetStage != "quarantine" || stageDaysVal != "45" || appVal != "system" {
		t.Fatalf("upgrade lost data: clients=%d doms=%d sels=%d findings=%d dests=%d reps=%d snds=%d decs=%d rows=%d hist=%d okRev=%v okPS=%v stageDays=%q appearance=%q",
			len(clients), len(doms), len(sels), len(chk.Findings), len(dests), len(reps), len(snds), len(decs), len(rows), len(hist), okRev, okPS, stageDaysVal, appVal)
	}
}
