CREATE TABLE IF NOT EXISTS pending_suggestions (
  domain_id INTEGER PRIMARY KEY REFERENCES domains(id) ON DELETE CASCADE,
  from_stage TEXT NOT NULL CHECK (from_stage IN ('fix_records', 'monitor', 'quarantine', 'reject')),
  target_stage TEXT NOT NULL CHECK (target_stage IN ('monitor', 'quarantine', 'reject')),
  host TEXT NOT NULL,
  record_value TEXT NOT NULL,
  suggested_at TEXT NOT NULL,
  gate_passed INTEGER NOT NULL DEFAULT 0 CHECK (gate_passed IN (0, 1)),
  gate_snapshot_json TEXT NOT NULL DEFAULT '{}',
  override_used INTEGER NOT NULL DEFAULT 0 CHECK (override_used IN (0, 1)),
  override_reason TEXT NOT NULL DEFAULT '',
  low_volume_ack INTEGER NOT NULL DEFAULT 0 CHECK (low_volume_ack IN (0, 1)),
  is_rollback INTEGER NOT NULL DEFAULT 0 CHECK (is_rollback IN (0, 1)),
  rollback_reason TEXT NOT NULL DEFAULT ''
);
