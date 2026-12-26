CREATE TABLE IF NOT EXISTS clients (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  notes TEXT NOT NULL DEFAULT '',
  is_system INTEGER NOT NULL DEFAULT 0 CHECK (is_system IN (0, 1)),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

INSERT OR IGNORE INTO clients (name, notes, is_system, created_at, updated_at)
VALUES ('Unassigned', 'Built-in group for quick checks without a client', 1, '1970-01-01T00:00:00Z', '1970-01-01T00:00:00Z');

CREATE TABLE IF NOT EXISTS domains (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  fqdn TEXT NOT NULL UNIQUE COLLATE NOCASE,
  display_name TEXT NOT NULL,
  target_policy TEXT NOT NULL DEFAULT 'reject' CHECK (target_policy IN ('quarantine', 'reject')),
  target_reason TEXT NOT NULL DEFAULT '',
  is_parked INTEGER NOT NULL DEFAULT 0 CHECK (is_parked IN (0, 1)),
  m365_override INTEGER NULL CHECK (m365_override IN (0, 1)),
  current_stage TEXT NOT NULL DEFAULT 'fix_records' CHECK (current_stage IN ('fix_records', 'monitor', 'quarantine', 'reject')),
  stage_since TEXT NULL,
  stage_since_source TEXT NOT NULL DEFAULT 'dns' CHECK (stage_since_source IN ('dns', 'reports')),
  managed_by_parent TEXT NOT NULL DEFAULT '',
  last_good_check_id INTEGER NULL,
  last_attempt_check_id INTEGER NULL,
  regression_flagged INTEGER NOT NULL DEFAULT 0 CHECK (regression_flagged IN (0, 1)),
  regression_summary TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_domains_client ON domains(client_id);
CREATE INDEX IF NOT EXISTS idx_domains_stage ON domains(current_stage);

CREATE TABLE IF NOT EXISTS domain_selectors (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  selector TEXT NOT NULL COLLATE NOCASE,
  source TEXT NOT NULL CHECK (source IN ('manual', 'report')),
  created_at TEXT NOT NULL,
  UNIQUE(domain_id, selector)
);

CREATE TABLE IF NOT EXISTS checks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  checked_at TEXT NOT NULL,
  overall_status TEXT NOT NULL CHECK (overall_status IN ('pass', 'pass_with_notes', 'fail', 'couldnt_check', 'still_updating')),
  spf_status TEXT NOT NULL CHECK (spf_status IN ('ok', 'warn', 'fail', 'rev', 'off', 'err')),
  dkim_status TEXT NOT NULL CHECK (dkim_status IN ('ok', 'warn', 'fail', 'rev', 'off', 'err')),
  dmarc_status TEXT NOT NULL CHECK (dmarc_status IN ('ok', 'warn', 'fail', 'rev', 'off', 'err')),
  dns_route TEXT NOT NULL CHECK (dns_route IN ('direct', 'doh_cloudflare', 'doh_google')),
  dns_cached_warning INTEGER NOT NULL DEFAULT 0 CHECK (dns_cached_warning IN (0, 1)),
  m365_detected INTEGER NOT NULL DEFAULT 0 CHECK (m365_detected IN (0, 1)),
  mx_records_json TEXT NOT NULL DEFAULT '[]',
  spf_records_json TEXT NOT NULL DEFAULT '[]',
  spf_lookup_count INTEGER NOT NULL DEFAULT 0,
  spf_void_count INTEGER NOT NULL DEFAULT 0,
  spf_tree_json TEXT NOT NULL DEFAULT 'null',
  dkim_results_json TEXT NOT NULL DEFAULT '[]',
  dmarc_records_json TEXT NOT NULL DEFAULT '[]',
  dmarc_policy_domain TEXT NOT NULL DEFAULT '',
  dmarc_inherited INTEGER NOT NULL DEFAULT 0 CHECK (dmarc_inherited IN (0, 1)),
  dmarc_parsed_json TEXT NOT NULL DEFAULT 'null',
  rua_checks_json TEXT NOT NULL DEFAULT '[]',
  error_detail TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_checks_domain_time ON checks(domain_id, checked_at DESC);

CREATE TABLE IF NOT EXISTS check_findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  check_id INTEGER NOT NULL REFERENCES checks(id) ON DELETE CASCADE,
  protocol TEXT NOT NULL CHECK (protocol IN ('spf', 'dkim', 'dmarc', 'rua', 'dns')),
  level TEXT NOT NULL CHECK (level IN ('fail', 'warn', 'review', 'note')),
  code TEXT NOT NULL,
  message TEXT NOT NULL,
  action_hint TEXT NOT NULL DEFAULT '',
  sort_order INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_findings_check ON check_findings(check_id);

CREATE TABLE IF NOT EXISTS confirmed_report_destinations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  source_org_domain TEXT NOT NULL COLLATE NOCASE,
  receiving_address TEXT NOT NULL COLLATE NOCASE,
  receiving_domain TEXT NOT NULL COLLATE NOCASE,
  kind TEXT NOT NULL CHECK (kind IN ('shared_client', 'accepted_other')),
  confirmed_at TEXT NOT NULL,
  UNIQUE(source_org_domain, receiving_address, receiving_domain, kind)
);

CREATE TABLE IF NOT EXISTS reports (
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

CREATE INDEX IF NOT EXISTS idx_reports_domain_range ON reports(domain_id, begin_ts, end_ts);

CREATE TABLE IF NOT EXISTS senders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  display_name TEXT NOT NULL,
  detail_text TEXT NOT NULL DEFAULT '',
  is_custom_name INTEGER NOT NULL DEFAULT 0 CHECK (is_custom_name IN (0, 1)),
  is_matching INTEGER NOT NULL DEFAULT 0 CHECK (is_matching IN (0, 1)),
  is_forwarded_group INTEGER NOT NULL DEFAULT 0 CHECK (is_forwarded_group IN (0, 1)),
  suggested_class TEXT NOT NULL DEFAULT '' CHECK (suggested_class IN ('', 'genuine', 'not_ours')),
  suggestion_reason TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_senders_domain ON senders(domain_id);

CREATE TABLE IF NOT EXISTS sender_identities (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  sender_id INTEGER NOT NULL REFERENCES senders(id) ON DELETE CASCADE,
  identity_key TEXT NOT NULL,
  default_name TEXT NOT NULL,
  default_detail TEXT NOT NULL DEFAULT '',
  known_selectors_json TEXT NOT NULL DEFAULT '[]',
  known_networks_json TEXT NOT NULL DEFAULT '[]',
  UNIQUE(domain_id, identity_key)
);

CREATE INDEX IF NOT EXISTS idx_sender_identities_sender ON sender_identities(sender_id);

CREATE TABLE IF NOT EXISTS sender_decisions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sender_id INTEGER NOT NULL UNIQUE REFERENCES senders(id) ON DELETE CASCADE,
  domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  classification TEXT NOT NULL CHECK (classification IN ('genuine', 'not_ours')),
  decided_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS report_rows (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  report_id INTEGER NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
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

CREATE INDEX IF NOT EXISTS idx_rows_domain_day ON report_rows(domain_id, utc_day);
CREATE INDEX IF NOT EXISTS idx_rows_identity ON report_rows(sender_identity_id);
CREATE INDEX IF NOT EXISTS idx_rows_report ON report_rows(report_id);

CREATE TABLE IF NOT EXISTS ip_rdns_cache (
  ip TEXT PRIMARY KEY,
  ptr_hostname TEXT NOT NULL DEFAULT '',
  confirmed INTEGER NOT NULL DEFAULT 0 CHECK (confirmed IN (0, 1)),
  org_domain TEXT NOT NULL DEFAULT '',
  provider_name TEXT NOT NULL DEFAULT '',
  checked_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS stage_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  occurred_at TEXT NOT NULL,
  event_type TEXT NOT NULL,
  from_stage TEXT NOT NULL DEFAULT '',
  to_stage TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  record_snapshot TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_history_domain_time ON stage_history(domain_id, occurred_at DESC);

CREATE TABLE IF NOT EXISTS reviews (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  calendar_uid TEXT NOT NULL,
  ics_sequence INTEGER NOT NULL DEFAULT 0,
  due_date TEXT NOT NULL,
  cadence_months INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'completed')),
  completed_at TEXT NULL,
  completion_kind TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_reviews_open ON reviews(status, due_date);
CREATE INDEX IF NOT EXISTS idx_reviews_domain ON reviews(domain_id, status);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
