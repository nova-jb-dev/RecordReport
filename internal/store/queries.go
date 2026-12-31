package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Client represents a managed client group (including built-in Unassigned).
type Client struct {
	ID        int64
	Name      string
	DNSHost   string
	Notes     string
	IsSystem  bool
	CreatedAt time.Time
	UpdatedAt time.Time
}

// Domain represents a tracked email domain belonging to a client.
type Domain struct {
	ID                 int64
	ClientID           int64
	FQDN               string
	DisplayName        string
	TargetPolicy       string // "quarantine" or "reject"
	TargetReason       string
	IsParked           bool
	M365Override       *bool
	CurrentStage       string // "fix_records", "monitor", "quarantine", "reject"
	StageSince         *time.Time
	StageSinceSource   string // "dns" or "reports"
	ManagedByParent    string
	LastGoodCheckID    *int64
	LastAttemptCheckID *int64
	RegressionFlagged  bool
	RegressionSummary  string
	CreatedAt          time.Time
	UpdatedAt          time.Time
}

// Selector represents a custom or report-discovered DKIM selector.
type Selector struct {
	ID        int64
	DomainID  int64
	Selector  string
	Source    string // "manual" or "report"
	CreatedAt time.Time
}

// CheckRecord holds one domain DNS check run.
type CheckRecord struct {
	ID                int64
	DomainID          int64
	CheckedAt         time.Time
	OverallStatus     string // pass, pass_with_notes, fail, couldnt_check, still_updating
	SPFStatus         string // ok, warn, fail, rev, off, err
	DKIMStatus        string
	DMARCStatus       string
	DNSRoute          string // direct, doh_cloudflare, doh_google
	DNSCachedWarning  bool
	M365Detected      bool
	MXRecordsJSON     string
	SPFRecordsJSON    string
	SPFLookupCount    int
	SPFVoidCount      int
	SPFTreeJSON       string
	SuggestedSPF      string
	DKIMResultsJSON   string
	DMARCRecordsJSON  string
	DMARCPolicyDomain string
	DMARCInherited    bool
	DMARCParsedJSON   string
	RUAChecksJSON     string
	ErrorDetail       string
	Findings          []CheckFinding
}

// CheckFinding is a single Fail/Warning/Review/Note attached to a CheckRecord.
type CheckFinding struct {
	ID         int64
	CheckID    int64
	Protocol   string // spf, dkim, dmarc, rua, dns
	Level      string // fail, warn, review, note
	Code       string
	Message    string
	ActionHint string
	SortOrder  int
}

// ConfirmedDestination remembers a user-approved cross-domain or third-party RUA destination.
type ConfirmedDestination struct {
	ID               int64
	SourceOrgDomain  string
	ReceivingAddress string
	ReceivingDomain  string
	Kind             string // "shared_client" or "accepted_other"
	ConfirmedAt      time.Time
}

// Report represents one imported DMARC aggregate XML report header.
type Report struct {
	ID               int64
	DomainID         int64
	OrgName          string
	OrgEmail         string
	ReportID         string
	PolicyDomain     string
	BeginTS          int64
	EndTS            int64
	PublishedP       string
	PublishedSP      string
	PublishedNP      string
	PublishedADKIM   string
	PublishedASPF    string
	PublishedTesting string
	PublishedPct     *int
	DiscoveryMethod  string
	Generator        string
	SchemaFormat     string // "rfc7489" or "rfc9990"
	ImportedAt       time.Time
}

// Sender is a grouped, user-classifiable sending source for a domain.
type Sender struct {
	ID               int64
	DomainID         int64
	DisplayName      string
	DetailText       string
	IsCustomName     bool
	IsMatching       bool
	IsForwardedGroup bool
	SuggestedClass   string // "", "genuine", "not_ours"
	SuggestionReason string
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

// SenderIdentity maps one canonical grouping key onto a Sender (enabling Merge & Split).
type SenderIdentity struct {
	ID                 int64
	DomainID           int64
	SenderID           int64
	IdentityKey        string
	DefaultName        string
	DefaultDetail      string
	KnownSelectorsJSON string
	KnownNetworksJSON  string
}

// SenderDecision records a user's Genuine or Not ours classification for a Sender.
type SenderDecision struct {
	ID             int64
	SenderID       int64
	DomainID       int64
	Classification string // "genuine" or "not_ours"
	DecidedAt      time.Time
	UpdatedAt      time.Time
}

// ReportRow is one parsed <record> row inside a Report.
type ReportRow struct {
	ID                   int64
	ReportID             int64
	DomainID             int64
	SenderIdentityID     int64
	UTCDay               string // YYYY-MM-DD
	SourceIP             string
	PTRHostname          string
	PTRConfirmed         bool
	MsgCount             int64
	Disposition          string
	EvalDKIM             string
	EvalSPF              string
	DKIMStatus           string // matches, mismatch, fails, inconsistent
	SPFStatus            string // matches, mismatch, fails, inconsistent
	DMARCPass            bool
	IsForwarded          bool
	ForwardedViaSenderID *int64
	OverrideReasonsJSON  string
	HeaderFrom           string
	EnvelopeFrom         string
	EnvelopeTo           string
	AuthDKIMJSON         string
	AuthSPFJSON          string
}

// IPRDNSCache caches post-import confirmed reverse DNS lookups (C6).
type IPRDNSCache struct {
	IP           string
	PTRHostname  string
	Confirmed    bool
	OrgDomain    string
	ProviderName string
	CheckedAt    time.Time
}

// StageHistoryEntry records a domain timeline event.
type StageHistoryEntry struct {
	ID             int64
	DomainID       int64
	OccurredAt     time.Time
	EventType      string
	FromStage      string
	ToStage        string
	Summary        string
	Reason         string
	RecordSnapshot string
}

// Review tracks a scheduled review reminder for a domain.
type Review struct {
	ID             int64
	DomainID       int64
	CalendarUID    string
	ICSSequence    int
	DueDate        string // YYYY-MM-DD
	CadenceMonths  int
	Status         string // "open" or "completed"
	CompletedAt    *time.Time
	CompletionKind string
	Reason         string
}

// PendingSuggestion persists a suggested DMARC record together with its suggestion date,
// gate rule snapshot, override reason, and low-volume acknowledgement so confirmation on a
// later day only needs to verify live DNS against the saved suggestion (F3).
type PendingSuggestion struct {
	DomainID         int64
	FromStage        string
	TargetStage      string
	Host             string
	RecordValue      string
	SuggestedAt      time.Time
	GatePassed       bool
	GateSnapshotJSON string
	OverrideUsed     bool
	OverrideReason   string
	LowVolumeAck     bool
	IsRollback       bool
	RollbackReason   string
}

func formatTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

func parseTime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339, s)
	return t.UTC()
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func isUniqueErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique constraint failed")
}

// UnassignedClient returns the built-in system Unassigned client (C5).
func (s *Store) UnassignedClient(ctx context.Context) (Client, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return Client{}, ErrClosed
	}
	var c Client
	var isSys int
	var created, updated string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, name, dns_host, notes, is_system, created_at, updated_at FROM clients WHERE is_system = 1 LIMIT 1`,
	).Scan(&c.ID, &c.Name, &c.DNSHost, &c.Notes, &isSys, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return Client{}, ErrNotFound
	}
	if err != nil {
		return Client{}, err
	}
	c.IsSystem = isSys == 1
	c.CreatedAt = parseTime(created)
	c.UpdatedAt = parseTime(updated)
	return c, nil
}

// GetClient fetches one client by ID.
func (s *Store) GetClient(ctx context.Context, id int64) (Client, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return Client{}, ErrClosed
	}
	var c Client
	var isSys int
	var created, updated string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, name, dns_host, notes, is_system, created_at, updated_at FROM clients WHERE id = ?`, id,
	).Scan(&c.ID, &c.Name, &c.DNSHost, &c.Notes, &isSys, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return Client{}, ErrNotFound
	}
	if err != nil {
		return Client{}, err
	}
	c.IsSystem = isSys == 1
	c.CreatedAt = parseTime(created)
	c.UpdatedAt = parseTime(updated)
	return c, nil
}

// GetClientByName fetches one client case-insensitively by name.
func (s *Store) GetClientByName(ctx context.Context, name string) (Client, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return Client{}, ErrClosed
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return Client{}, ErrNotFound
	}
	var c Client
	var isSys int
	var created, updated string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, name, dns_host, notes, is_system, created_at, updated_at FROM clients WHERE name = ? COLLATE NOCASE LIMIT 1`, name,
	).Scan(&c.ID, &c.Name, &c.DNSHost, &c.Notes, &isSys, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return Client{}, ErrNotFound
	}
	if err != nil {
		return Client{}, err
	}
	c.IsSystem = isSys == 1
	c.CreatedAt = parseTime(created)
	c.UpdatedAt = parseTime(updated)
	return c, nil
}

// CreateClient inserts a new user client with an empty DNS host.
func (s *Store) CreateClient(ctx context.Context, name, notes string) (Client, error) {
	return s.CreateClientWithDNSHost(ctx, name, "", notes)
}

// CreateClientWithDNSHost inserts a new user client with optional DNS host and notes.
func (s *Store) CreateClientWithDNSHost(ctx context.Context, name, dnsHost, notes string) (Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return Client{}, ErrClosed
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return Client{}, errors.New("client name is required")
	}
	dnsHost = strings.TrimSpace(dnsHost)
	notes = strings.TrimSpace(notes)
	now := s.clk.NowUTC()
	nowStr := formatTime(now)
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO clients (name, dns_host, notes, is_system, created_at, updated_at) VALUES (?, ?, ?, 0, ?, ?)`,
		name, dnsHost, notes, nowStr, nowStr,
	)
	if err != nil {
		if isUniqueErr(err) {
			return Client{}, ErrDuplicate
		}
		return Client{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Client{}, err
	}
	return Client{ID: id, Name: name, DNSHost: dnsHost, Notes: notes, IsSystem: false, CreatedAt: now, UpdatedAt: now}, nil
}

// UpdateClient renames or updates notes for a non-system client while keeping its existing DNS host.
func (s *Store) UpdateClient(ctx context.Context, id int64, name, notes string) (Client, error) {
	existing, err := s.GetClient(ctx, id)
	if err != nil {
		return Client{}, err
	}
	return s.UpdateClientWithDNSHost(ctx, id, name, existing.DNSHost, notes)
}

// UpdateClientWithDNSHost updates name, DNS host, and notes for a non-system client.
func (s *Store) UpdateClientWithDNSHost(ctx context.Context, id int64, name, dnsHost, notes string) (Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return Client{}, ErrClosed
	}
	var isSys int
	var created string
	if err := s.db.QueryRowContext(ctx, `SELECT is_system, created_at FROM clients WHERE id = ?`, id).Scan(&isSys, &created); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Client{}, ErrNotFound
		}
		return Client{}, err
	}
	if isSys == 1 {
		return Client{}, ErrSystemClient
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return Client{}, errors.New("client name is required")
	}
	dnsHost = strings.TrimSpace(dnsHost)
	notes = strings.TrimSpace(notes)
	now := s.clk.NowUTC()
	_, err := s.db.ExecContext(ctx,
		`UPDATE clients SET name = ?, dns_host = ?, notes = ?, updated_at = ? WHERE id = ?`,
		name, dnsHost, notes, formatTime(now), id,
	)
	if err != nil {
		if isUniqueErr(err) {
			return Client{}, ErrDuplicate
		}
		return Client{}, err
	}
	return Client{ID: id, Name: name, DNSHost: dnsHost, Notes: notes, IsSystem: false, CreatedAt: parseTime(created), UpdatedAt: now}, nil
}

// DeleteClient deletes a non-system client and cascades all owned domains and report data.
func (s *Store) DeleteClient(ctx context.Context, id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrClosed
	}
	var isSys int
	if err := s.db.QueryRowContext(ctx, `SELECT is_system FROM clients WHERE id = ?`, id).Scan(&isSys); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if isSys == 1 {
		return ErrSystemClient
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM clients WHERE id = ?`, id); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// DeleteClientKeepDomains moves all domains of client id to Unassigned (preserving reports,
// senders, reviews, and history) and deletes the non-system client in one transaction.
func (s *Store) DeleteClientKeepDomains(ctx context.Context, id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrClosed
	}
	var isSys int
	if err := s.db.QueryRowContext(ctx, `SELECT is_system FROM clients WHERE id = ?`, id).Scan(&isSys); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if isSys == 1 {
		return ErrSystemClient
	}
	var unassignedID int64
	if err := s.db.QueryRowContext(ctx, `SELECT id FROM clients WHERE is_system = 1 LIMIT 1`).Scan(&unassignedID); err != nil {
		return fmt.Errorf("lookup unassigned client: %w", err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	nowStr := formatTime(s.clk.NowUTC())
	if _, err := tx.ExecContext(ctx, `UPDATE domains SET client_id = ?, updated_at = ? WHERE client_id = ?`, unassignedID, nowStr, id); err != nil {
		_ = tx.Rollback()
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM clients WHERE id = ?`, id); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// ListClients returns all clients with Unassigned last (or alphabetically among custom clients).
func (s *Store) ListClients(ctx context.Context) ([]Client, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return nil, ErrClosed
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, dns_host, notes, is_system, created_at, updated_at FROM clients ORDER BY is_system ASC, name COLLATE NOCASE ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Client
	for rows.Next() {
		var c Client
		var isSys int
		var created, updated string
		if err := rows.Scan(&c.ID, &c.Name, &c.DNSHost, &c.Notes, &isSys, &created, &updated); err != nil {
			return nil, err
		}
		c.IsSystem = isSys == 1
		c.CreatedAt = parseTime(created)
		c.UpdatedAt = parseTime(updated)
		out = append(out, c)
	}
	return out, rows.Err()
}

// CreateDomain inserts a new domain under clientID (defaulting to Unassigned when clientID <= 0).
func (s *Store) CreateDomain(ctx context.Context, clientID int64, fqdn, displayName string) (Domain, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return Domain{}, ErrClosed
	}
	fqdn = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(fqdn), "."))
	if fqdn == "" {
		return Domain{}, errors.New("domain fqdn is required")
	}
	if displayName == "" {
		displayName = fqdn
	}
	if clientID <= 0 {
		if err := s.db.QueryRowContext(ctx, `SELECT id FROM clients WHERE is_system = 1 LIMIT 1`).Scan(&clientID); err != nil {
			return Domain{}, fmt.Errorf("lookup unassigned client: %w", err)
		}
	}
	now := s.clk.NowUTC()
	nowStr := formatTime(now)
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO domains (client_id, fqdn, display_name, created_at, updated_at) VALUES (?, ?, ?, ?, ?)`,
		clientID, fqdn, displayName, nowStr, nowStr,
	)
	if err != nil {
		if isUniqueErr(err) {
			return Domain{}, ErrDuplicate
		}
		return Domain{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Domain{}, err
	}
	return s.getDomainLocked(ctx, id)
}

func scanDomain(row interface{ Scan(...any) error }) (Domain, error) {
	var d Domain
	var isParked, regFlag int
	var m365 sql.NullInt64
	var stageSince sql.NullString
	var lastGood, lastAttempt sql.NullInt64
	var created, updated string
	err := row.Scan(
		&d.ID, &d.ClientID, &d.FQDN, &d.DisplayName,
		&d.TargetPolicy, &d.TargetReason, &isParked, &m365,
		&d.CurrentStage, &stageSince, &d.StageSinceSource, &d.ManagedByParent,
		&lastGood, &lastAttempt, &regFlag, &d.RegressionSummary,
		&created, &updated,
	)
	if err != nil {
		return Domain{}, err
	}
	d.IsParked = isParked == 1
	if m365.Valid {
		v := m365.Int64 == 1
		d.M365Override = &v
	}
	if stageSince.Valid && stageSince.String != "" {
		t := parseTime(stageSince.String)
		d.StageSince = &t
	}
	if lastGood.Valid {
		v := lastGood.Int64
		d.LastGoodCheckID = &v
	}
	if lastAttempt.Valid {
		v := lastAttempt.Int64
		d.LastAttemptCheckID = &v
	}
	d.RegressionFlagged = regFlag == 1
	d.CreatedAt = parseTime(created)
	d.UpdatedAt = parseTime(updated)
	return d, nil
}

const domainColumns = `id, client_id, fqdn, display_name, target_policy, target_reason, is_parked, m365_override,
	current_stage, stage_since, stage_since_source, managed_by_parent, last_good_check_id, last_attempt_check_id,
	regression_flagged, regression_summary, created_at, updated_at`

func (s *Store) getDomainLocked(ctx context.Context, id int64) (Domain, error) {
	if s.db == nil {
		return Domain{}, ErrClosed
	}
	d, err := scanDomain(s.db.QueryRowContext(ctx, `SELECT `+domainColumns+` FROM domains WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Domain{}, ErrNotFound
	}
	return d, err
}

// GetDomain fetches a domain by ID.
func (s *Store) GetDomain(ctx context.Context, id int64) (Domain, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.getDomainLocked(ctx, id)
}

// GetDomainByFQDN fetches a domain by canonical FQDN.
func (s *Store) GetDomainByFQDN(ctx context.Context, fqdn string) (Domain, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return Domain{}, ErrClosed
	}
	fqdn = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(fqdn), "."))
	d, err := scanDomain(s.db.QueryRowContext(ctx, `SELECT `+domainColumns+` FROM domains WHERE fqdn = ?`, fqdn))
	if errors.Is(err, sql.ErrNoRows) {
		return Domain{}, ErrNotFound
	}
	return d, err
}

// ListDomains returns all domains ordered by FQDN.
func (s *Store) ListDomains(ctx context.Context) ([]Domain, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return nil, ErrClosed
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+domainColumns+` FROM domains ORDER BY fqdn COLLATE NOCASE ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Domain
	for rows.Next() {
		d, err := scanDomain(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// UpdateDomain persists mutable domain metadata, stage, and check pointers.
func (s *Store) UpdateDomain(ctx context.Context, d Domain) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrClosed
	}
	var m365 any
	if d.M365Override != nil {
		m365 = boolToInt(*d.M365Override)
	}
	var stageSince any
	if d.StageSince != nil {
		stageSince = formatTime(*d.StageSince)
	}
	var lastGood, lastAttempt any
	if d.LastGoodCheckID != nil {
		lastGood = *d.LastGoodCheckID
	}
	if d.LastAttemptCheckID != nil {
		lastAttempt = *d.LastAttemptCheckID
	}
	nowStr := formatTime(s.clk.NowUTC())
	res, err := s.db.ExecContext(ctx,
		`UPDATE domains SET client_id = ?, display_name = ?, target_policy = ?, target_reason = ?,
			is_parked = ?, m365_override = ?, current_stage = ?, stage_since = ?, stage_since_source = ?,
			managed_by_parent = ?, last_good_check_id = ?, last_attempt_check_id = ?,
			regression_flagged = ?, regression_summary = ?, updated_at = ?
		WHERE id = ?`,
		d.ClientID, d.DisplayName, d.TargetPolicy, d.TargetReason,
		boolToInt(d.IsParked), m365, d.CurrentStage, stageSince, d.StageSinceSource,
		d.ManagedByParent, lastGood, lastAttempt,
		boolToInt(d.RegressionFlagged), d.RegressionSummary, nowStr, d.ID,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteDomain deletes a domain and cascades all checks, reports, senders, rows, reviews, and history.
func (s *Store) DeleteDomain(ctx context.Context, id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrClosed
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM domains WHERE id = ?`, id)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		_ = tx.Rollback()
		return ErrNotFound
	}
	return tx.Commit()
}

// DeleteSender deletes a sender together with its associated report rows and identities in one transaction (B4).
func (s *Store) DeleteSender(ctx context.Context, senderID int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrClosed
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	// Because report_rows.sender_identity_id is DEFERRABLE INITIALLY DEFERRED,
	// deleting sender first and cleaning up its report_rows before COMMIT works in any order.
	if _, err := tx.ExecContext(ctx, `DELETE FROM report_rows WHERE sender_identity_id IN (SELECT id FROM sender_identities WHERE sender_id = ?)`, senderID); err != nil {
		_ = tx.Rollback()
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM senders WHERE id = ?`, senderID)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		_ = tx.Rollback()
		return ErrNotFound
	}
	return tx.Commit()
}

// AddSelector records a manual or report-discovered selector for a domain (idempotent).
func (s *Store) AddSelector(ctx context.Context, domainID int64, selector, source string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrClosed
	}
	selector = strings.ToLower(strings.TrimSpace(selector))
	if selector == "" {
		return errors.New("selector cannot be empty")
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO domain_selectors (domain_id, selector, source, created_at) VALUES (?, ?, ?, ?)`,
		domainID, selector, source, formatTime(s.clk.NowUTC()),
	)
	return err
}

// RemoveSelector removes a selector for a domain.
func (s *Store) RemoveSelector(ctx context.Context, domainID int64, selector string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrClosed
	}
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM domain_selectors WHERE domain_id = ? AND selector = ? COLLATE NOCASE`,
		domainID, strings.TrimSpace(selector),
	)
	return err
}

// ListSelectors returns all saved custom and report-discovered selectors for a domain.
func (s *Store) ListSelectors(ctx context.Context, domainID int64) ([]Selector, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return nil, ErrClosed
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, domain_id, selector, source, created_at FROM domain_selectors WHERE domain_id = ? ORDER BY selector ASC`,
		domainID,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Selector
	for rows.Next() {
		var sel Selector
		var created string
		if err := rows.Scan(&sel.ID, &sel.DomainID, &sel.Selector, &sel.Source, &created); err != nil {
			return nil, err
		}
		sel.CreatedAt = parseTime(created)
		out = append(out, sel)
	}
	return out, rows.Err()
}

// SaveCheck inserts a check record and all its findings atomically.
func (s *Store) SaveCheck(ctx context.Context, c CheckRecord) (CheckRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return CheckRecord{}, ErrClosed
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return CheckRecord{}, err
	}
	if c.CheckedAt.IsZero() {
		c.CheckedAt = s.clk.NowUTC()
	}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO checks (
			domain_id, checked_at, overall_status, spf_status, dkim_status, dmarc_status,
			dns_route, dns_cached_warning, m365_detected, mx_records_json, spf_records_json,
			spf_lookup_count, spf_void_count, spf_tree_json, suggested_spf, dkim_results_json,
			dmarc_records_json, dmarc_policy_domain, dmarc_inherited, dmarc_parsed_json,
			rua_checks_json, error_detail
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.DomainID, formatTime(c.CheckedAt), c.OverallStatus, c.SPFStatus, c.DKIMStatus, c.DMARCStatus,
		c.DNSRoute, boolToInt(c.DNSCachedWarning), boolToInt(c.M365Detected),
		defaultJSON(c.MXRecordsJSON, "[]"), defaultJSON(c.SPFRecordsJSON, "[]"),
		c.SPFLookupCount, c.SPFVoidCount, defaultJSON(c.SPFTreeJSON, "null"), c.SuggestedSPF,
		defaultJSON(c.DKIMResultsJSON, "[]"), defaultJSON(c.DMARCRecordsJSON, "[]"),
		c.DMARCPolicyDomain, boolToInt(c.DMARCInherited), defaultJSON(c.DMARCParsedJSON, "null"),
		defaultJSON(c.RUAChecksJSON, "[]"), c.ErrorDetail,
	)
	if err != nil {
		_ = tx.Rollback()
		return CheckRecord{}, err
	}
	checkID, err := res.LastInsertId()
	if err != nil {
		_ = tx.Rollback()
		return CheckRecord{}, err
	}
	c.ID = checkID
	for i := range c.Findings {
		f := &c.Findings[i]
		f.CheckID = checkID
		f.SortOrder = i
		fres, err := tx.ExecContext(ctx,
			`INSERT INTO check_findings (check_id, protocol, level, code, message, action_hint, sort_order) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			checkID, f.Protocol, f.Level, f.Code, f.Message, f.ActionHint, i,
		)
		if err != nil {
			_ = tx.Rollback()
			return CheckRecord{}, err
		}
		f.ID, _ = fres.LastInsertId()
	}
	if err := tx.Commit(); err != nil {
		return CheckRecord{}, err
	}
	return c, nil
}

// GetCheck loads a check record and its ordered findings.
func (s *Store) GetCheck(ctx context.Context, checkID int64) (CheckRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return CheckRecord{}, ErrClosed
	}
	var c CheckRecord
	var checkedAt string
	var cached, m365, inherited int
	err := s.db.QueryRowContext(ctx,
		`SELECT id, domain_id, checked_at, overall_status, spf_status, dkim_status, dmarc_status,
			dns_route, dns_cached_warning, m365_detected, mx_records_json, spf_records_json,
			spf_lookup_count, spf_void_count, spf_tree_json, suggested_spf, dkim_results_json,
			dmarc_records_json, dmarc_policy_domain, dmarc_inherited, dmarc_parsed_json,
			rua_checks_json, error_detail
		FROM checks WHERE id = ?`, checkID,
	).Scan(
		&c.ID, &c.DomainID, &checkedAt, &c.OverallStatus, &c.SPFStatus, &c.DKIMStatus, &c.DMARCStatus,
		&c.DNSRoute, &cached, &m365, &c.MXRecordsJSON, &c.SPFRecordsJSON,
		&c.SPFLookupCount, &c.SPFVoidCount, &c.SPFTreeJSON, &c.SuggestedSPF, &c.DKIMResultsJSON,
		&c.DMARCRecordsJSON, &c.DMARCPolicyDomain, &inherited, &c.DMARCParsedJSON,
		&c.RUAChecksJSON, &c.ErrorDetail,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return CheckRecord{}, ErrNotFound
	}
	if err != nil {
		return CheckRecord{}, err
	}
	c.CheckedAt = parseTime(checkedAt)
	c.DNSCachedWarning = cached == 1
	c.M365Detected = m365 == 1
	c.DMARCInherited = inherited == 1

	rows, err := s.db.QueryContext(ctx,
		`SELECT id, check_id, protocol, level, code, message, action_hint, sort_order
		FROM check_findings WHERE check_id = ? ORDER BY sort_order ASC, id ASC`, checkID,
	)
	if err != nil {
		return CheckRecord{}, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var f CheckFinding
		if err := rows.Scan(&f.ID, &f.CheckID, &f.Protocol, &f.Level, &f.Code, &f.Message, &f.ActionHint, &f.SortOrder); err != nil {
			return CheckRecord{}, err
		}
		c.Findings = append(c.Findings, f)
	}
	return c, rows.Err()
}

// SaveConfirmedDestination stores an approved shared-client or third-party RUA destination.
func (s *Store) SaveConfirmedDestination(ctx context.Context, d ConfirmedDestination) (ConfirmedDestination, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ConfirmedDestination{}, ErrClosed
	}
	now := s.clk.NowUTC()
	if d.ConfirmedAt.IsZero() {
		d.ConfirmedAt = now
	}
	d.SourceOrgDomain = strings.ToLower(strings.TrimSpace(d.SourceOrgDomain))
	d.ReceivingAddress = strings.ToLower(strings.TrimSpace(d.ReceivingAddress))
	d.ReceivingDomain = strings.ToLower(strings.TrimSpace(d.ReceivingDomain))
	_, err := s.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO confirmed_report_destinations
			(source_org_domain, receiving_address, receiving_domain, kind, confirmed_at)
		VALUES (?, ?, ?, ?, ?)`,
		d.SourceOrgDomain, d.ReceivingAddress, d.ReceivingDomain, d.Kind, formatTime(d.ConfirmedAt),
	)
	if err != nil {
		return ConfirmedDestination{}, err
	}
	err = s.db.QueryRowContext(ctx,
		`SELECT id, confirmed_at FROM confirmed_report_destinations
		WHERE source_org_domain = ? AND receiving_address = ? AND receiving_domain = ? AND kind = ?`,
		d.SourceOrgDomain, d.ReceivingAddress, d.ReceivingDomain, d.Kind,
	).Scan(&d.ID, new(string))
	return d, err
}

// ListConfirmedDestinations returns all confirmed report destinations.
func (s *Store) ListConfirmedDestinations(ctx context.Context) ([]ConfirmedDestination, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return nil, ErrClosed
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, source_org_domain, receiving_address, receiving_domain, kind, confirmed_at
		FROM confirmed_report_destinations ORDER BY source_org_domain ASC, receiving_domain ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ConfirmedDestination
	for rows.Next() {
		var d ConfirmedDestination
		var ts string
		if err := rows.Scan(&d.ID, &d.SourceOrgDomain, &d.ReceivingAddress, &d.ReceivingDomain, &d.Kind, &ts); err != nil {
			return nil, err
		}
		d.ConfirmedAt = parseTime(ts)
		out = append(out, d)
	}
	return out, rows.Err()
}

// DeleteConfirmedDestination removes a saved report destination confirmation.
func (s *Store) DeleteConfirmedDestination(ctx context.Context, id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrClosed
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM confirmed_report_destinations WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// InsertReportWithRows inserts a report and its rows in one transaction.
// Returns ErrDuplicate when (org_name, report_id, policy_domain, begin_ts, end_ts) already exists.
func (s *Store) InsertReportWithRows(ctx context.Context, r Report, rows []ReportRow) (Report, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return Report{}, ErrClosed
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Report{}, err
	}
	if r.ImportedAt.IsZero() {
		r.ImportedAt = s.clk.NowUTC()
	}
	var pct any
	if r.PublishedPct != nil {
		pct = *r.PublishedPct
	}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO reports (
			domain_id, org_name, org_email, report_id, policy_domain, begin_ts, end_ts,
			published_p, published_sp, published_np, published_adkim, published_aspf,
			published_testing, published_pct, discovery_method, generator, schema_format, imported_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.DomainID, r.OrgName, r.OrgEmail, r.ReportID, strings.ToLower(r.PolicyDomain),
		r.BeginTS, r.EndTS, r.PublishedP, r.PublishedSP, r.PublishedNP,
		r.PublishedADKIM, r.PublishedASPF, r.PublishedTesting, pct,
		r.DiscoveryMethod, r.Generator, r.SchemaFormat, formatTime(r.ImportedAt),
	)
	if err != nil {
		_ = tx.Rollback()
		if isUniqueErr(err) {
			return Report{}, ErrDuplicate
		}
		return Report{}, err
	}
	repID, err := res.LastInsertId()
	if err != nil {
		_ = tx.Rollback()
		return Report{}, err
	}
	r.ID = repID
	for _, row := range rows {
		var fwdVia any
		if row.ForwardedViaSenderID != nil {
			fwdVia = *row.ForwardedViaSenderID
		}
		_, err := tx.ExecContext(ctx,
			`INSERT INTO report_rows (
				report_id, domain_id, sender_identity_id, utc_day, source_ip, ptr_hostname, ptr_confirmed,
				msg_count, disposition, eval_dkim, eval_spf, dkim_status, spf_status, dmarc_pass,
				is_forwarded, forwarded_via_sender_id, override_reasons_json,
				header_from, envelope_from, envelope_to, auth_dkim_json, auth_spf_json
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			repID, row.DomainID, row.SenderIdentityID, row.UTCDay, row.SourceIP, row.PTRHostname,
			boolToInt(row.PTRConfirmed), row.MsgCount, row.Disposition, row.EvalDKIM, row.EvalSPF,
			row.DKIMStatus, row.SPFStatus, boolToInt(row.DMARCPass), boolToInt(row.IsForwarded),
			fwdVia, defaultJSON(row.OverrideReasonsJSON, "[]"),
			row.HeaderFrom, row.EnvelopeFrom, row.EnvelopeTo,
			defaultJSON(row.AuthDKIMJSON, "[]"), defaultJSON(row.AuthSPFJSON, "[]"),
		)
		if err != nil {
			_ = tx.Rollback()
			return Report{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return Report{}, err
	}
	return r, nil
}

// ReportExists checks whether a report with the dedup 5-tuple is already stored.
func (s *Store) ReportExists(ctx context.Context, orgName, reportID, policyDomain string, beginTS, endTS int64) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return false, ErrClosed
	}
	var count int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(1) FROM reports WHERE org_name = ? AND report_id = ? AND policy_domain = ? COLLATE NOCASE AND begin_ts = ? AND end_ts = ?`,
		orgName, reportID, strings.ToLower(policyDomain), beginTS, endTS,
	).Scan(&count)
	return count > 0, err
}

// ListReports returns all reports for a domain ordered by begin_ts descending.
func (s *Store) ListReports(ctx context.Context, domainID int64) ([]Report, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return nil, ErrClosed
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, domain_id, org_name, org_email, report_id, policy_domain, begin_ts, end_ts,
			published_p, published_sp, published_np, published_adkim, published_aspf,
			published_testing, published_pct, discovery_method, generator, schema_format, imported_at
		FROM reports WHERE domain_id = ? ORDER BY begin_ts DESC, id DESC`, domainID,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Report
	for rows.Next() {
		var r Report
		var pct sql.NullInt64
		var imported string
		if err := rows.Scan(
			&r.ID, &r.DomainID, &r.OrgName, &r.OrgEmail, &r.ReportID, &r.PolicyDomain,
			&r.BeginTS, &r.EndTS, &r.PublishedP, &r.PublishedSP, &r.PublishedNP,
			&r.PublishedADKIM, &r.PublishedASPF, &r.PublishedTesting, &pct,
			&r.DiscoveryMethod, &r.Generator, &r.SchemaFormat, &imported,
		); err != nil {
			return nil, err
		}
		if pct.Valid {
			v := int(pct.Int64)
			r.PublishedPct = &v
		}
		r.ImportedAt = parseTime(imported)
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetOrCreateSenderIdentity finds an existing sender identity by (domainID, identityKey)
// or creates a new Sender + SenderIdentity pair.
func (s *Store) GetOrCreateSenderIdentity(ctx context.Context, domainID int64, identityKey, defaultName, defaultDetail string, isMatching, isForwardedGroup bool) (Sender, SenderIdentity, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return Sender{}, SenderIdentity{}, false, ErrClosed
	}

	var si SenderIdentity
	err := s.db.QueryRowContext(ctx,
		`SELECT id, domain_id, sender_id, identity_key, default_name, default_detail, known_selectors_json, known_networks_json
		FROM sender_identities WHERE domain_id = ? AND identity_key = ?`,
		domainID, identityKey,
	).Scan(&si.ID, &si.DomainID, &si.SenderID, &si.IdentityKey, &si.DefaultName, &si.DefaultDetail, &si.KnownSelectorsJSON, &si.KnownNetworksJSON)
	if err == nil {
		snd, err := s.getSenderLocked(ctx, si.SenderID)
		return snd, si, false, err
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Sender{}, SenderIdentity{}, false, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Sender{}, SenderIdentity{}, false, err
	}
	now := s.clk.NowUTC()
	nowStr := formatTime(now)
	sres, err := tx.ExecContext(ctx,
		`INSERT INTO senders (domain_id, display_name, detail_text, is_custom_name, is_matching, is_forwarded_group, created_at, updated_at)
		VALUES (?, ?, ?, 0, ?, ?, ?, ?)`,
		domainID, defaultName, defaultDetail, boolToInt(isMatching), boolToInt(isForwardedGroup), nowStr, nowStr,
	)
	if err != nil {
		_ = tx.Rollback()
		return Sender{}, SenderIdentity{}, false, err
	}
	senderID, err := sres.LastInsertId()
	if err != nil {
		_ = tx.Rollback()
		return Sender{}, SenderIdentity{}, false, err
	}
	ires, err := tx.ExecContext(ctx,
		`INSERT INTO sender_identities (domain_id, sender_id, identity_key, default_name, default_detail)
		VALUES (?, ?, ?, ?, ?)`,
		domainID, senderID, identityKey, defaultName, defaultDetail,
	)
	if err != nil {
		_ = tx.Rollback()
		return Sender{}, SenderIdentity{}, false, err
	}
	identID, err := ires.LastInsertId()
	if err != nil {
		_ = tx.Rollback()
		return Sender{}, SenderIdentity{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return Sender{}, SenderIdentity{}, false, err
	}
	snd := Sender{
		ID:               senderID,
		DomainID:         domainID,
		DisplayName:      defaultName,
		DetailText:       defaultDetail,
		IsMatching:       isMatching,
		IsForwardedGroup: isForwardedGroup,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	si = SenderIdentity{
		ID:                 identID,
		DomainID:           domainID,
		SenderID:           senderID,
		IdentityKey:        identityKey,
		DefaultName:        defaultName,
		DefaultDetail:      defaultDetail,
		KnownSelectorsJSON: "[]",
		KnownNetworksJSON:  "[]",
	}
	return snd, si, true, nil
}

func (s *Store) getSenderLocked(ctx context.Context, id int64) (Sender, error) {
	if s.db == nil {
		return Sender{}, ErrClosed
	}
	var snd Sender
	var custom, matching, fwd int
	var created, updated string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, domain_id, display_name, detail_text, is_custom_name, is_matching, is_forwarded_group,
			suggested_class, suggestion_reason, created_at, updated_at
		FROM senders WHERE id = ?`, id,
	).Scan(
		&snd.ID, &snd.DomainID, &snd.DisplayName, &snd.DetailText,
		&custom, &matching, &fwd, &snd.SuggestedClass, &snd.SuggestionReason, &created, &updated,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return Sender{}, ErrNotFound
	}
	if err != nil {
		return Sender{}, err
	}
	snd.IsCustomName = custom == 1
	snd.IsMatching = matching == 1
	snd.IsForwardedGroup = fwd == 1
	snd.CreatedAt = parseTime(created)
	snd.UpdatedAt = parseTime(updated)
	return snd, nil
}

// ListSenders returns all senders for a domain.
func (s *Store) ListSenders(ctx context.Context, domainID int64) ([]Sender, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return nil, ErrClosed
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, domain_id, display_name, detail_text, is_custom_name, is_matching, is_forwarded_group,
			suggested_class, suggestion_reason, created_at, updated_at
		FROM senders WHERE domain_id = ? ORDER BY id ASC`, domainID,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Sender
	for rows.Next() {
		var snd Sender
		var custom, matching, fwd int
		var created, updated string
		if err := rows.Scan(
			&snd.ID, &snd.DomainID, &snd.DisplayName, &snd.DetailText,
			&custom, &matching, &fwd, &snd.SuggestedClass, &snd.SuggestionReason, &created, &updated,
		); err != nil {
			return nil, err
		}
		snd.IsCustomName = custom == 1
		snd.IsMatching = matching == 1
		snd.IsForwardedGroup = fwd == 1
		snd.CreatedAt = parseTime(created)
		snd.UpdatedAt = parseTime(updated)
		out = append(out, snd)
	}
	return out, rows.Err()
}

// ListSenderIdentities returns all sender identities for a domain.
func (s *Store) ListSenderIdentities(ctx context.Context, domainID int64) ([]SenderIdentity, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return nil, ErrClosed
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, domain_id, sender_id, identity_key, default_name, default_detail, known_selectors_json, known_networks_json
		FROM sender_identities WHERE domain_id = ? ORDER BY id ASC`, domainID,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []SenderIdentity
	for rows.Next() {
		var si SenderIdentity
		if err := rows.Scan(&si.ID, &si.DomainID, &si.SenderID, &si.IdentityKey, &si.DefaultName, &si.DefaultDetail, &si.KnownSelectorsJSON, &si.KnownNetworksJSON); err != nil {
			return nil, err
		}
		out = append(out, si)
	}
	return out, rows.Err()
}

// UpdateSenderIdentityMetadata updates observed selectors and network prefixes for a sender identity.
func (s *Store) UpdateSenderIdentityMetadata(ctx context.Context, identityID int64, selectorsJSON, networksJSON string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrClosed
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE sender_identities SET known_selectors_json = ?, known_networks_json = ? WHERE id = ?`,
		defaultJSON(selectorsJSON, "[]"), defaultJSON(networksJSON, "[]"), identityID,
	)
	return err
}

// UpdateSenderDisplay updates a sender's display name, detail text, and suggestion fields.
func (s *Store) UpdateSenderDisplay(ctx context.Context, senderID int64, displayName, detailText string, customName bool, suggestedClass, suggestionReason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrClosed
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE senders SET display_name = ?, detail_text = ?, is_custom_name = ?, suggested_class = ?, suggestion_reason = ?, updated_at = ?
		WHERE id = ?`,
		displayName, detailText, boolToInt(customName), suggestedClass, suggestionReason, formatTime(s.clk.NowUTC()), senderID,
	)
	return err
}

// SetSenderDecision upserts a Genuine or Not ours classification for a sender.
func (s *Store) SetSenderDecision(ctx context.Context, domainID, senderID int64, classification string) (SenderDecision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return SenderDecision{}, ErrClosed
	}
	if classification != "genuine" && classification != "not_ours" {
		return SenderDecision{}, fmt.Errorf("invalid sender classification %q", classification)
	}
	now := s.clk.NowUTC()
	nowStr := formatTime(now)
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO sender_decisions (sender_id, domain_id, classification, decided_at, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(sender_id) DO UPDATE SET classification = excluded.classification, updated_at = excluded.updated_at`,
		senderID, domainID, classification, nowStr, nowStr,
	)
	if err != nil {
		return SenderDecision{}, err
	}
	var dec SenderDecision
	var decided, updated string
	err = s.db.QueryRowContext(ctx,
		`SELECT id, sender_id, domain_id, classification, decided_at, updated_at FROM sender_decisions WHERE sender_id = ?`,
		senderID,
	).Scan(&dec.ID, &dec.SenderID, &dec.DomainID, &dec.Classification, &decided, &updated)
	dec.DecidedAt = parseTime(decided)
	dec.UpdatedAt = parseTime(updated)
	return dec, err
}

// ListSenderDecisions returns all saved decisions keyed by sender_id for a domain.
func (s *Store) ListSenderDecisions(ctx context.Context, domainID int64) (map[int64]SenderDecision, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return nil, ErrClosed
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, sender_id, domain_id, classification, decided_at, updated_at FROM sender_decisions WHERE domain_id = ?`,
		domainID,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make(map[int64]SenderDecision)
	for rows.Next() {
		var d SenderDecision
		var decided, updated string
		if err := rows.Scan(&d.ID, &d.SenderID, &d.DomainID, &d.Classification, &decided, &updated); err != nil {
			return nil, err
		}
		d.DecidedAt = parseTime(decided)
		d.UpdatedAt = parseTime(updated)
		out[d.SenderID] = d
	}
	return out, rows.Err()
}

// MergeSenders moves all sender_identities from sourceIDs into targetSenderID and deletes empty source senders.
func (s *Store) MergeSenders(ctx context.Context, domainID, targetSenderID int64, sourceIDs []int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrClosed
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	var targetDomain int64
	if err := tx.QueryRowContext(ctx, `SELECT domain_id FROM senders WHERE id = ?`, targetSenderID).Scan(&targetDomain); err != nil {
		_ = tx.Rollback()
		return ErrNotFound
	}
	if targetDomain != domainID {
		_ = tx.Rollback()
		return errors.New("target sender belongs to another domain")
	}
	for _, srcID := range sourceIDs {
		if srcID == targetSenderID {
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE sender_identities SET sender_id = ? WHERE sender_id = ? AND domain_id = ?`,
			targetSenderID, srcID, domainID,
		); err != nil {
			_ = tx.Rollback()
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE report_rows SET forwarded_via_sender_id = ? WHERE forwarded_via_sender_id = ? AND domain_id = ?`,
			targetSenderID, srcID, domainID,
		); err != nil {
			_ = tx.Rollback()
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM senders WHERE id = ? AND domain_id = ?`, srcID, domainID); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// SplitSender detaches the specified identityIDs into newly created senders (leaving at least one identity on senderID).
func (s *Store) SplitSender(ctx context.Context, domainID, senderID int64, identityIDs []int64) ([]int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, ErrClosed
	}
	if len(identityIDs) == 0 {
		return nil, errors.New("at least one identity is required to split")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	var total int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM sender_identities WHERE sender_id = ? AND domain_id = ?`, senderID, domainID).Scan(&total); err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	if total <= 1 {
		_ = tx.Rollback()
		return nil, errors.New("sender only has one identity and cannot be split")
	}
	if len(identityIDs) >= total {
		_ = tx.Rollback()
		return nil, errors.New("cannot detach every identity from a sender; leave at least one")
	}
	var matching, fwd int
	if err := tx.QueryRowContext(ctx, `SELECT is_matching, is_forwarded_group FROM senders WHERE id = ?`, senderID).Scan(&matching, &fwd); err != nil {
		_ = tx.Rollback()
		return nil, err
	}

	nowStr := formatTime(s.clk.NowUTC())
	var createdIDs []int64
	for _, identID := range identityIDs {
		var defName, defDetail string
		err := tx.QueryRowContext(ctx,
			`SELECT default_name, default_detail FROM sender_identities WHERE id = ? AND sender_id = ? AND domain_id = ?`,
			identID, senderID, domainID,
		).Scan(&defName, &defDetail)
		if err != nil {
			_ = tx.Rollback()
			return nil, ErrNotFound
		}
		res, err := tx.ExecContext(ctx,
			`INSERT INTO senders (domain_id, display_name, detail_text, is_custom_name, is_matching, is_forwarded_group, created_at, updated_at)
			VALUES (?, ?, ?, 0, ?, ?, ?, ?)`,
			domainID, defName, defDetail, matching, fwd, nowStr, nowStr,
		)
		if err != nil {
			_ = tx.Rollback()
			return nil, err
		}
		newSenderID, err := res.LastInsertId()
		if err != nil {
			_ = tx.Rollback()
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE sender_identities SET sender_id = ? WHERE id = ?`, newSenderID, identID); err != nil {
			_ = tx.Rollback()
			return nil, err
		}
		createdIDs = append(createdIDs, newSenderID)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return createdIDs, nil
}

// ListReportRows returns all report rows for a domain.
func (s *Store) ListReportRows(ctx context.Context, domainID int64) ([]ReportRow, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return nil, ErrClosed
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, report_id, domain_id, sender_identity_id, utc_day, source_ip, ptr_hostname, ptr_confirmed,
			msg_count, disposition, eval_dkim, eval_spf, dkim_status, spf_status, dmarc_pass,
			is_forwarded, forwarded_via_sender_id, override_reasons_json,
			header_from, envelope_from, envelope_to, auth_dkim_json, auth_spf_json
		FROM report_rows WHERE domain_id = ? ORDER BY utc_day DESC, id ASC`, domainID,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ReportRow
	for rows.Next() {
		var r ReportRow
		var ptrConf, dmarcPass, isFwd int
		var fwdVia sql.NullInt64
		if err := rows.Scan(
			&r.ID, &r.ReportID, &r.DomainID, &r.SenderIdentityID, &r.UTCDay, &r.SourceIP,
			&r.PTRHostname, &ptrConf, &r.MsgCount, &r.Disposition, &r.EvalDKIM, &r.EvalSPF,
			&r.DKIMStatus, &r.SPFStatus, &dmarcPass, &isFwd, &fwdVia, &r.OverrideReasonsJSON,
			&r.HeaderFrom, &r.EnvelopeFrom, &r.EnvelopeTo, &r.AuthDKIMJSON, &r.AuthSPFJSON,
		); err != nil {
			return nil, err
		}
		r.PTRConfirmed = ptrConf == 1
		r.DMARCPass = dmarcPass == 1
		r.IsForwarded = isFwd == 1
		if fwdVia.Valid {
			v := fwdVia.Int64
			r.ForwardedViaSenderID = &v
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// UpdateReportRowPTR updates reverse-DNS fields on stored report rows for an IP (C6).
func (s *Store) UpdateReportRowPTR(ctx context.Context, ip, ptrHost string, confirmed bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrClosed
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE report_rows SET ptr_hostname = ?, ptr_confirmed = ? WHERE source_ip = ?`,
		ptrHost, boolToInt(confirmed), ip,
	)
	return err
}

// UpsertIPRDNS caches a reverse DNS lookup result (C6).
func (s *Store) UpsertIPRDNS(ctx context.Context, c IPRDNSCache) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrClosed
	}
	if c.CheckedAt.IsZero() {
		c.CheckedAt = s.clk.NowUTC()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO ip_rdns_cache (ip, ptr_hostname, confirmed, org_domain, provider_name, checked_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(ip) DO UPDATE SET
			ptr_hostname = excluded.ptr_hostname,
			confirmed = excluded.confirmed,
			org_domain = excluded.org_domain,
			provider_name = excluded.provider_name,
			checked_at = excluded.checked_at`,
		c.IP, c.PTRHostname, boolToInt(c.Confirmed), c.OrgDomain, c.ProviderName, formatTime(c.CheckedAt),
	)
	return err
}

// GetIPRDNS returns a cached reverse DNS entry if present.
func (s *Store) GetIPRDNS(ctx context.Context, ip string) (IPRDNSCache, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return IPRDNSCache{}, false, ErrClosed
	}
	var c IPRDNSCache
	var conf int
	var ts string
	err := s.db.QueryRowContext(ctx,
		`SELECT ip, ptr_hostname, confirmed, org_domain, provider_name, checked_at FROM ip_rdns_cache WHERE ip = ?`, ip,
	).Scan(&c.IP, &c.PTRHostname, &conf, &c.OrgDomain, &c.ProviderName, &ts)
	if errors.Is(err, sql.ErrNoRows) {
		return IPRDNSCache{}, false, nil
	}
	if err != nil {
		return IPRDNSCache{}, false, err
	}
	c.Confirmed = conf == 1
	c.CheckedAt = parseTime(ts)
	return c, true, nil
}

// AddStageHistory appends an immutable event to a domain's timeline.
func (s *Store) AddStageHistory(ctx context.Context, h StageHistoryEntry) (StageHistoryEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return StageHistoryEntry{}, ErrClosed
	}
	if h.OccurredAt.IsZero() {
		h.OccurredAt = s.clk.NowUTC()
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO stage_history (domain_id, occurred_at, event_type, from_stage, to_stage, summary, reason, record_snapshot)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		h.DomainID, formatTime(h.OccurredAt), h.EventType, h.FromStage, h.ToStage, h.Summary, h.Reason, h.RecordSnapshot,
	)
	if err != nil {
		return StageHistoryEntry{}, err
	}
	h.ID, _ = res.LastInsertId()
	return h, nil
}

// ListStageHistory returns a domain's history entries newest first.
func (s *Store) ListStageHistory(ctx context.Context, domainID int64) ([]StageHistoryEntry, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return nil, ErrClosed
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, domain_id, occurred_at, event_type, from_stage, to_stage, summary, reason, record_snapshot
		FROM stage_history WHERE domain_id = ? ORDER BY occurred_at DESC, id DESC`, domainID,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []StageHistoryEntry
	for rows.Next() {
		var h StageHistoryEntry
		var ts string
		if err := rows.Scan(&h.ID, &h.DomainID, &ts, &h.EventType, &h.FromStage, &h.ToStage, &h.Summary, &h.Reason, &h.RecordSnapshot); err != nil {
			return nil, err
		}
		h.OccurredAt = parseTime(ts)
		out = append(out, h)
	}
	return out, rows.Err()
}

// UpsertOpenReview closes any previous open review for domainID and opens a new review,
// reusing the domain's stable random UUID calendar_uid and incrementing ics_sequence (B5).
func (s *Store) UpsertOpenReview(ctx context.Context, domainID int64, calendarUID, dueDate string, cadenceMonths int, completionKind, reason string) (Review, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return Review{}, ErrClosed
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Review{}, err
	}
	var existingUID string
	var maxSeq int
	_ = tx.QueryRowContext(ctx, `SELECT calendar_uid, COALESCE(MAX(ics_sequence), -1) FROM reviews WHERE domain_id = ?`, domainID).Scan(&existingUID, &maxSeq)
	if existingUID != "" {
		calendarUID = existingUID
	}
	nextSeq := maxSeq + 1
	if existingUID == "" {
		nextSeq = 0
	}

	nowStr := formatTime(s.clk.NowUTC())
	if _, err := tx.ExecContext(ctx,
		`UPDATE reviews SET status = 'completed', completed_at = ?, completion_kind = ?, reason = ?
		WHERE domain_id = ? AND status = 'open'`,
		nowStr, completionKind, reason, domainID,
	); err != nil {
		_ = tx.Rollback()
		return Review{}, err
	}

	res, err := tx.ExecContext(ctx,
		`INSERT INTO reviews (domain_id, calendar_uid, ics_sequence, due_date, cadence_months, status)
		VALUES (?, ?, ?, ?, ?, 'open')`,
		domainID, calendarUID, nextSeq, dueDate, cadenceMonths,
	)
	if err != nil {
		_ = tx.Rollback()
		return Review{}, err
	}
	id, _ := res.LastInsertId()
	if err := tx.Commit(); err != nil {
		return Review{}, err
	}
	return Review{
		ID:            id,
		DomainID:      domainID,
		CalendarUID:   calendarUID,
		ICSSequence:   nextSeq,
		DueDate:       dueDate,
		CadenceMonths: cadenceMonths,
		Status:        "open",
	}, nil
}

// GetOpenReview returns the active open review for a domain if one exists.
func (s *Store) GetOpenReview(ctx context.Context, domainID int64) (Review, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return Review{}, false, ErrClosed
	}
	var r Review
	var completed sql.NullString
	err := s.db.QueryRowContext(ctx,
		`SELECT id, domain_id, calendar_uid, ics_sequence, due_date, cadence_months, status, completed_at, completion_kind, reason
		FROM reviews WHERE domain_id = ? AND status = 'open' ORDER BY id DESC LIMIT 1`, domainID,
	).Scan(&r.ID, &r.DomainID, &r.CalendarUID, &r.ICSSequence, &r.DueDate, &r.CadenceMonths, &r.Status, &completed, &r.CompletionKind, &r.Reason)
	if errors.Is(err, sql.ErrNoRows) {
		return Review{}, false, nil
	}
	if err != nil {
		return Review{}, false, err
	}
	if completed.Valid && completed.String != "" {
		t := parseTime(completed.String)
		r.CompletedAt = &t
	}
	return r, true, nil
}

// CloseOpenReviews marks open reviews for a domain completed (used when a domain becomes inherited per B7).
func (s *Store) CloseOpenReviews(ctx context.Context, domainID int64, completionKind, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrClosed
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE reviews SET status = 'completed', completed_at = ?, completion_kind = ?, reason = ?
		WHERE domain_id = ? AND status = 'open'`,
		formatTime(s.clk.NowUTC()), completionKind, reason, domainID,
	)
	return err
}

// GetSetting fetches a single setting value, returning found=false if unset.
func (s *Store) GetSetting(ctx context.Context, key string) (string, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return "", false, ErrClosed
	}
	var val string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return val, err == nil, err
}

// SetSetting upserts a setting key/value pair.
func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrClosed
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key, value, formatTime(s.clk.NowUTC()),
	)
	return err
}

// ListSettings returns all saved settings.
func (s *Store) ListSettings(ctx context.Context) (map[string]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return nil, ErrClosed
	}
	rows, err := s.db.QueryContext(ctx, `SELECT key, value FROM settings`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make(map[string]string)
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

// RowRegroupUpdate describes a single report row's re-evaluated sender identity and reverse DNS fields.
type RowRegroupUpdate struct {
	RowID                   int64
	OldIdentityID           int64
	NewIdentityKey          string
	DefaultName             string
	DefaultDetail           string
	IsMatching              bool
	IsForwarded             bool
	ForwardedViaSenderID    *int64
	ForwardedViaIdentityKey string
	PTRHostname             string
	PTRConfirmed            bool
	AlignedSelector         string
	NetworkPrefix           string
}

// ListDomainIDsForIPs returns all distinct domain IDs that have report rows matching any IP in ips.
func (s *Store) ListDomainIDsForIPs(ctx context.Context, ips []string) ([]int64, error) {
	if len(ips) == 0 {
		return nil, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return nil, ErrClosed
	}

	placeholders := make([]string, len(ips))
	args := make([]any, len(ips))
	for i, ip := range ips {
		placeholders[i] = "?"
		args[i] = ip
	}
	// #nosec G201 -- placeholders contains only literal "?" markers joined by commas.
	q := fmt.Sprintf(`SELECT DISTINCT domain_id FROM report_rows WHERE source_ip IN (%s) ORDER BY domain_id ASC`, strings.Join(placeholders, ","))
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ListIPRDNSBatch returns cached reverse DNS entries for the specified IPs.
func (s *Store) ListIPRDNSBatch(ctx context.Context, ips []string) (map[string]IPRDNSCache, error) {
	out := make(map[string]IPRDNSCache)
	if len(ips) == 0 {
		return out, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return nil, ErrClosed
	}

	const chunkSize = 500
	for start := 0; start < len(ips); start += chunkSize {
		end := start + chunkSize
		if end > len(ips) {
			end = len(ips)
		}
		chunk := ips[start:end]
		placeholders := make([]string, len(chunk))
		args := make([]any, len(chunk))
		for i, ip := range chunk {
			placeholders[i] = "?"
			args[i] = ip
		}
		// #nosec G201 -- placeholders contains only literal "?" markers joined by commas.
		q := fmt.Sprintf(`SELECT ip, ptr_hostname, confirmed, org_domain, provider_name, checked_at FROM ip_rdns_cache WHERE ip IN (%s)`, strings.Join(placeholders, ","))
		rows, err := s.db.QueryContext(ctx, q, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var c IPRDNSCache
			var conf int
			var ts string
			if err := rows.Scan(&c.IP, &c.PTRHostname, &conf, &c.OrgDomain, &c.ProviderName, &ts); err != nil {
				_ = rows.Close()
				return nil, err
			}
			c.Confirmed = conf == 1
			c.CheckedAt = parseTime(ts)
			out[c.IP] = c
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		_ = rows.Close()
	}
	return out, nil
}

// ApplyRegroupedRows updates re-evaluated report rows, creates or updates sender identities,
// preserves user custom names/merges/decisions, and deletes empty identities and senders in ONE transaction (F1).
func (s *Store) ApplyRegroupedRows(ctx context.Context, domainID int64, updates []RowRegroupUpdate) (int, int, error) {
	if len(updates) == 0 {
		return 0, 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return 0, 0, ErrClosed
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	rollback := func(err error) (int, int, error) {
		_ = tx.Rollback()
		return 0, 0, err
	}

	type txSender struct {
		id           int64
		displayName  string
		isCustomName bool
		isMatching   bool
		isForwarded  bool
		identCount   int
		hasDecision  bool
	}
	type txIdent struct {
		id        int64
		senderID  int64
		key       string
		selectors string
		networks  string
	}

	sendersByID := make(map[int64]*txSender)
	sRows, err := tx.QueryContext(ctx,
		`SELECT id, display_name, is_custom_name, is_matching, is_forwarded_group FROM senders WHERE domain_id = ?`, domainID,
	)
	if err != nil {
		return rollback(err)
	}
	for sRows.Next() {
		var ts txSender
		var custom, match, fwd int
		if err := sRows.Scan(&ts.id, &ts.displayName, &custom, &match, &fwd); err != nil {
			_ = sRows.Close()
			return rollback(err)
		}
		ts.isCustomName = custom == 1
		ts.isMatching = match == 1
		ts.isForwarded = fwd == 1
		sendersByID[ts.id] = &ts
	}
	_ = sRows.Close()

	dRows, err := tx.QueryContext(ctx, `SELECT sender_id FROM sender_decisions WHERE domain_id = ?`, domainID)
	if err != nil {
		return rollback(err)
	}
	for dRows.Next() {
		var sid int64
		if err := dRows.Scan(&sid); err != nil {
			_ = dRows.Close()
			return rollback(err)
		}
		if ts, ok := sendersByID[sid]; ok {
			ts.hasDecision = true
		}
	}
	_ = dRows.Close()

	identByKey := make(map[string]*txIdent)
	identByID := make(map[int64]*txIdent)
	iRows, err := tx.QueryContext(ctx,
		`SELECT id, sender_id, identity_key, known_selectors_json, known_networks_json FROM sender_identities WHERE domain_id = ?`, domainID,
	)
	if err != nil {
		return rollback(err)
	}
	for iRows.Next() {
		var ti txIdent
		if err := iRows.Scan(&ti.id, &ti.senderID, &ti.key, &ti.selectors, &ti.networks); err != nil {
			_ = iRows.Close()
			return rollback(err)
		}
		identByKey[ti.key] = &ti
		identByID[ti.id] = &ti
		if ts, ok := sendersByID[ti.senderID]; ok {
			ts.identCount++
		}
	}
	_ = iRows.Close()

	nowStr := formatTime(s.clk.NowUTC())
	// Map oldSenderID -> targetSenderID when rows move onto a different sender so user decisions/names carry over if oldSender empties.
	migratedTo := make(map[int64]int64)
	regroupedRows := 0

	for _, u := range updates {
		var oldSenderID int64
		if oldIdent, ok := identByID[u.OldIdentityID]; ok {
			oldSenderID = oldIdent.senderID
		}

		targetIdent, exists := identByKey[u.NewIdentityKey]
		if !exists {
			// Check whether to attach the new identity to oldSender to preserve user custom names, merges, or decisions.
			reuseOldSender := false
			var oldSnd *txSender
			if oldSenderID > 0 {
				if sObj, ok := sendersByID[oldSenderID]; ok {
					oldSnd = sObj
					if (sObj.isCustomName || sObj.hasDecision || sObj.identCount > 1) &&
						sObj.isMatching == u.IsMatching && sObj.isForwarded == u.IsForwarded {
						reuseOldSender = true
					}
				}
			}

			var targetSenderID int64
			if reuseOldSender {
				targetSenderID = oldSnd.id
				// Upgrade default display name if the user did not set a custom name and it is not a multi-identity merge.
				if !oldSnd.isCustomName && oldSnd.identCount <= 1 {
					if _, err := tx.ExecContext(ctx,
						`UPDATE senders SET display_name = ?, detail_text = ?, updated_at = ? WHERE id = ?`,
						u.DefaultName, u.DefaultDetail, nowStr, targetSenderID,
					); err != nil {
						return rollback(err)
					}
					oldSnd.displayName = u.DefaultName
				}
			} else {
				sres, err := tx.ExecContext(ctx,
					`INSERT INTO senders (domain_id, display_name, detail_text, is_custom_name, is_matching, is_forwarded_group, created_at, updated_at)
					VALUES (?, ?, ?, 0, ?, ?, ?, ?)`,
					domainID, u.DefaultName, u.DefaultDetail, boolToInt(u.IsMatching), boolToInt(u.IsForwarded), nowStr, nowStr,
				)
				if err != nil {
					return rollback(err)
				}
				targetSenderID, err = sres.LastInsertId()
				if err != nil {
					return rollback(err)
				}
				sendersByID[targetSenderID] = &txSender{
					id:          targetSenderID,
					displayName: u.DefaultName,
					isMatching:  u.IsMatching,
					isForwarded: u.IsForwarded,
				}
			}

			ires, err := tx.ExecContext(ctx,
				`INSERT INTO sender_identities (domain_id, sender_id, identity_key, default_name, default_detail)
				VALUES (?, ?, ?, ?, ?)`,
				domainID, targetSenderID, u.NewIdentityKey, u.DefaultName, u.DefaultDetail,
			)
			if err != nil {
				return rollback(err)
			}
			newIdentID, err := ires.LastInsertId()
			if err != nil {
				return rollback(err)
			}
			targetIdent = &txIdent{
				id:        newIdentID,
				senderID:  targetSenderID,
				key:       u.NewIdentityKey,
				selectors: "[]",
				networks:  "[]",
			}
			identByKey[u.NewIdentityKey] = targetIdent
			identByID[newIdentID] = targetIdent
			sendersByID[targetSenderID].identCount++
		}

		if oldSenderID > 0 && targetIdent.senderID != oldSenderID {
			if _, recorded := migratedTo[oldSenderID]; !recorded {
				migratedTo[oldSenderID] = targetIdent.senderID
			}
		}

		var fwdVia any
		if u.ForwardedViaSenderID != nil {
			fwdVia = *u.ForwardedViaSenderID
		} else if u.ForwardedViaIdentityKey != "" {
			if viaIdent, ok := identByKey[u.ForwardedViaIdentityKey]; ok {
				fwdVia = viaIdent.senderID
			}
		}

		if _, err := tx.ExecContext(ctx,
			`UPDATE report_rows
			SET sender_identity_id = ?, ptr_hostname = ?, ptr_confirmed = ?, is_forwarded = ?, forwarded_via_sender_id = ?
			WHERE id = ?`,
			targetIdent.id, u.PTRHostname, boolToInt(u.PTRConfirmed), boolToInt(u.IsForwarded), fwdVia, u.RowID,
		); err != nil {
			return rollback(err)
		}
		if targetIdent.id != u.OldIdentityID {
			regroupedRows++
		}

		// Record observed selector/network on non-forwarded target identities.
		if !u.IsForwarded && (u.AlignedSelector != "" || u.NetworkPrefix != "") {
			newSels, newNets, changed := mergeJSONStringSets(targetIdent.selectors, targetIdent.networks, u.AlignedSelector, u.NetworkPrefix)
			if changed {
				if _, err := tx.ExecContext(ctx,
					`UPDATE sender_identities SET known_selectors_json = ?, known_networks_json = ? WHERE id = ?`,
					newSels, newNets, targetIdent.id,
				); err != nil {
					return rollback(err)
				}
				targetIdent.selectors = newSels
				targetIdent.networks = newNets
			}
		}
	}

	// Remove sender identities that no longer have any report rows.
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM sender_identities WHERE domain_id = ? AND NOT EXISTS (SELECT 1 FROM report_rows r WHERE r.sender_identity_id = sender_identities.id)`,
		domainID,
	); err != nil {
		return rollback(err)
	}

	// Find senders left empty; carry over user decision / custom name if their rows moved to another sender.
	emptyRows, err := tx.QueryContext(ctx,
		`SELECT id FROM senders WHERE domain_id = ? AND NOT EXISTS (SELECT 1 FROM sender_identities si WHERE si.sender_id = senders.id)`,
		domainID,
	)
	if err != nil {
		return rollback(err)
	}
	var emptySenderIDs []int64
	for emptyRows.Next() {
		var id int64
		if err := emptyRows.Scan(&id); err != nil {
			_ = emptyRows.Close()
			return rollback(err)
		}
		emptySenderIDs = append(emptySenderIDs, id)
	}
	_ = emptyRows.Close()

	emptySet := make(map[int64]bool, len(emptySenderIDs))
	for _, emptyID := range emptySenderIDs {
		emptySet[emptyID] = true
	}

	resolveSurvivingTarget := func(startID int64) (int64, bool) {
		cur := startID
		visited := make(map[int64]bool)
		for !visited[cur] {
			visited[cur] = true
			next, ok := migratedTo[cur]
			if !ok || next == cur {
				break
			}
			cur = next
			if !emptySet[cur] && sendersByID[cur] != nil {
				return cur, true
			}
		}
		return 0, false
	}

	for _, emptyID := range emptySenderIDs {
		targetID, ok := resolveSurvivingTarget(emptyID)
		if !ok {
			if _, err := tx.ExecContext(ctx,
				`UPDATE report_rows SET forwarded_via_sender_id = NULL WHERE domain_id = ? AND forwarded_via_sender_id = ?`,
				domainID, emptyID,
			); err != nil {
				return rollback(err)
			}
			continue
		}
		oldSnd := sendersByID[emptyID]
		tgtSnd := sendersByID[targetID]
		if oldSnd != nil && tgtSnd != nil {
			if oldSnd.hasDecision && !tgtSnd.hasDecision {
				if _, err := tx.ExecContext(ctx,
					`UPDATE sender_decisions SET sender_id = ? WHERE sender_id = ?`,
					targetID, emptyID,
				); err != nil {
					return rollback(err)
				}
				tgtSnd.hasDecision = true
			}
			if oldSnd.isCustomName && !tgtSnd.isCustomName {
				if _, err := tx.ExecContext(ctx,
					`UPDATE senders SET display_name = ?, is_custom_name = 1, updated_at = ? WHERE id = ?`,
					oldSnd.displayName, nowStr, targetID,
				); err != nil {
					return rollback(err)
				}
				tgtSnd.isCustomName = true
				tgtSnd.displayName = oldSnd.displayName
			}
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE report_rows SET forwarded_via_sender_id = ? WHERE domain_id = ? AND forwarded_via_sender_id = ?`,
			targetID, domainID, emptyID,
		); err != nil {
			return rollback(err)
		}
	}

	delRes, err := tx.ExecContext(ctx,
		`DELETE FROM senders WHERE domain_id = ? AND NOT EXISTS (SELECT 1 FROM sender_identities si WHERE si.sender_id = senders.id)`,
		domainID,
	)
	if err != nil {
		return rollback(err)
	}
	removedSenders, _ := delRes.RowsAffected()

	// Guarantee every forwarded_via_sender_id points to an existing non-forwarded sender after regrouping (H3).
	if _, err := tx.ExecContext(ctx,
		`UPDATE report_rows SET forwarded_via_sender_id = NULL
		WHERE domain_id = ? AND forwarded_via_sender_id IS NOT NULL
		  AND NOT EXISTS (SELECT 1 FROM senders s WHERE s.id = report_rows.forwarded_via_sender_id AND s.is_forwarded_group = 0)`,
		domainID,
	); err != nil {
		return rollback(err)
	}

	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	return regroupedRows, int(removedSenders), nil
}

func mergeJSONStringSets(selsJSON, netsJSON, sel, net string) (string, string, bool) {
	sels := decodeSimpleJSONArray(selsJSON)
	nets := decodeSimpleJSONArray(netsJSON)
	changed := false
	if sel != "" {
		low := strings.ToLower(sel)
		if !sliceContainsFold(sels, low) {
			sels = append(sels, low)
			changed = true
		}
	}
	if net != "" && !sliceContainsFold(nets, net) {
		nets = append(nets, net)
		changed = true
	}
	if !changed {
		return selsJSON, netsJSON, false
	}
	return encodeSimpleJSONArray(sels), encodeSimpleJSONArray(nets), true
}

func decodeSimpleJSONArray(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "[]" || raw == "null" {
		return nil
	}
	raw = strings.TrimPrefix(raw, "[")
	raw = strings.TrimSuffix(raw, "]")
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(part)
		p = strings.Trim(p, `"`)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func encodeSimpleJSONArray(items []string) string {
	if len(items) == 0 {
		return "[]"
	}
	parts := make([]string, len(items))
	for i, it := range items {
		escaped := strings.ReplaceAll(it, `\`, `\\`)
		escaped = strings.ReplaceAll(escaped, `"`, `\"`)
		parts[i] = `"` + escaped + `"`
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func sliceContainsFold(list []string, target string) bool {
	for _, s := range list {
		if strings.EqualFold(s, target) {
			return true
		}
	}
	return false
}

// SavePendingSuggestion upserts the pending DMARC record suggestion for a domain (F3).
func (s *Store) SavePendingSuggestion(ctx context.Context, ps PendingSuggestion) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrClosed
	}
	if ps.SuggestedAt.IsZero() {
		ps.SuggestedAt = s.clk.NowUTC()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO pending_suggestions (
			domain_id, from_stage, target_stage, host, record_value, suggested_at,
			gate_passed, gate_snapshot_json, override_used, override_reason,
			low_volume_ack, is_rollback, rollback_reason
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(domain_id) DO UPDATE SET
			from_stage = excluded.from_stage,
			target_stage = excluded.target_stage,
			host = excluded.host,
			record_value = excluded.record_value,
			suggested_at = excluded.suggested_at,
			gate_passed = excluded.gate_passed,
			gate_snapshot_json = excluded.gate_snapshot_json,
			override_used = excluded.override_used,
			override_reason = excluded.override_reason,
			low_volume_ack = excluded.low_volume_ack,
			is_rollback = excluded.is_rollback,
			rollback_reason = excluded.rollback_reason`,
		ps.DomainID, ps.FromStage, ps.TargetStage, ps.Host, ps.RecordValue, formatTime(ps.SuggestedAt),
		boolToInt(ps.GatePassed), defaultJSON(ps.GateSnapshotJSON, "{}"),
		boolToInt(ps.OverrideUsed), strings.TrimSpace(ps.OverrideReason),
		boolToInt(ps.LowVolumeAck), boolToInt(ps.IsRollback), strings.TrimSpace(ps.RollbackReason),
	)
	return err
}

// GetPendingSuggestion fetches the saved pending record suggestion for a domain if present (F3).
func (s *Store) GetPendingSuggestion(ctx context.Context, domainID int64) (PendingSuggestion, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return PendingSuggestion{}, false, ErrClosed
	}
	var ps PendingSuggestion
	var ts string
	var gatePassed, overrideUsed, lowVolAck, isRollback int
	err := s.db.QueryRowContext(ctx,
		`SELECT domain_id, from_stage, target_stage, host, record_value, suggested_at,
			gate_passed, gate_snapshot_json, override_used, override_reason,
			low_volume_ack, is_rollback, rollback_reason
		FROM pending_suggestions WHERE domain_id = ?`, domainID,
	).Scan(
		&ps.DomainID, &ps.FromStage, &ps.TargetStage, &ps.Host, &ps.RecordValue, &ts,
		&gatePassed, &ps.GateSnapshotJSON, &overrideUsed, &ps.OverrideReason,
		&lowVolAck, &isRollback, &ps.RollbackReason,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return PendingSuggestion{}, false, nil
	}
	if err != nil {
		return PendingSuggestion{}, false, err
	}
	ps.SuggestedAt = parseTime(ts)
	ps.GatePassed = gatePassed == 1
	ps.OverrideUsed = overrideUsed == 1
	ps.LowVolumeAck = lowVolAck == 1
	ps.IsRollback = isRollback == 1
	return ps, true, nil
}

// DeletePendingSuggestion removes any saved pending record suggestion for a domain.
func (s *Store) DeletePendingSuggestion(ctx context.Context, domainID int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrClosed
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM pending_suggestions WHERE domain_id = ?`, domainID)
	return err
}

// ReassignReportRowsSenderIdentity re-links report_rows when post-import FCrDNS updates a sender identity.
func (s *Store) ReassignReportRowsSenderIdentity(ctx context.Context, domainID int64, sourceIP string, oldIdentID, newIdentID int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrClosed
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE report_rows SET sender_identity_id = ? WHERE domain_id = ? AND source_ip = ? AND sender_identity_id = ?`,
		newIdentID, domainID, sourceIP, oldIdentID,
	)
	return err
}

func defaultJSON(val, fallback string) string {
	if strings.TrimSpace(val) == "" {
		return fallback
	}
	return val
}

// EstateDomainRow holds a fast joined snapshot of one domain, its client, latest check, and open review.
type EstateDomainRow struct {
	Domain        Domain
	ClientName    string
	ClientIsSys   bool
	Check         CheckRecord
	HasCheck      bool
	OpenReviewDue string
}

// ListEstateDomainRows fetches every domain with client, latest check summary, and open review due date in one query.
func (s *Store) ListEstateDomainRows(ctx context.Context) ([]EstateDomainRow, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return nil, ErrClosed
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT
			d.id, d.client_id, d.fqdn, d.display_name, d.target_policy, d.target_reason,
			d.is_parked, d.m365_override, d.current_stage, d.stage_since, d.stage_since_source,
			d.managed_by_parent, d.last_good_check_id, d.last_attempt_check_id,
			d.regression_flagged, d.regression_summary, d.created_at, d.updated_at,
			c.name, c.is_system,
			COALESCE(ck.id, 0), COALESCE(ck.checked_at, ''), COALESCE(ck.overall_status, ''),
			COALESCE(ck.spf_status, ''), COALESCE(ck.dkim_status, ''), COALESCE(ck.dmarc_status, ''),
			COALESCE(ck.rua_checks_json, '[]'), COALESCE(ck.dmarc_parsed_json, 'null'), COALESCE(ck.error_detail, ''),
			COALESCE(r.due_date, '')
		FROM domains d
		JOIN clients c ON c.id = d.client_id
		LEFT JOIN checks ck ON ck.id = COALESCE(d.last_good_check_id, d.last_attempt_check_id)
		LEFT JOIN reviews r ON r.domain_id = d.id AND r.status = 'open'
		ORDER BY d.fqdn COLLATE NOCASE ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []EstateDomainRow
	for rows.Next() {
		var row EstateDomainRow
		var isParked, regFlag, cSys int
		var m365 sql.NullInt64
		var stageSince sql.NullString
		var lastGood, lastAttempt sql.NullInt64
		var created, updated string
		var ckID int64
		var ckAt string
		if err := rows.Scan(
			&row.Domain.ID, &row.Domain.ClientID, &row.Domain.FQDN, &row.Domain.DisplayName,
			&row.Domain.TargetPolicy, &row.Domain.TargetReason, &isParked, &m365,
			&row.Domain.CurrentStage, &stageSince, &row.Domain.StageSinceSource, &row.Domain.ManagedByParent,
			&lastGood, &lastAttempt, &regFlag, &row.Domain.RegressionSummary, &created, &updated,
			&row.ClientName, &cSys,
			&ckID, &ckAt, &row.Check.OverallStatus,
			&row.Check.SPFStatus, &row.Check.DKIMStatus, &row.Check.DMARCStatus,
			&row.Check.RUAChecksJSON, &row.Check.DMARCParsedJSON, &row.Check.ErrorDetail,
			&row.OpenReviewDue,
		); err != nil {
			return nil, err
		}
		row.Domain.IsParked = isParked == 1
		if m365.Valid {
			v := m365.Int64 == 1
			row.Domain.M365Override = &v
		}
		if stageSince.Valid && stageSince.String != "" {
			t := parseTime(stageSince.String)
			row.Domain.StageSince = &t
		}
		if lastGood.Valid {
			v := lastGood.Int64
			row.Domain.LastGoodCheckID = &v
		}
		if lastAttempt.Valid {
			v := lastAttempt.Int64
			row.Domain.LastAttemptCheckID = &v
		}
		row.Domain.RegressionFlagged = regFlag == 1
		row.Domain.CreatedAt = parseTime(created)
		row.Domain.UpdatedAt = parseTime(updated)
		row.ClientIsSys = cSys == 1
		if ckID > 0 {
			row.HasCheck = true
			row.Check.ID = ckID
			row.Check.DomainID = row.Domain.ID
			row.Check.CheckedAt = parseTime(ckAt)
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// ListLatestCheckFindingsMap loads findings for every domain's latest check keyed by check_id.
func (s *Store) ListLatestCheckFindingsMap(ctx context.Context) (map[int64][]CheckFinding, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return nil, ErrClosed
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT f.id, f.check_id, f.protocol, f.level, f.code, f.message, f.action_hint, f.sort_order
		FROM check_findings f
		JOIN domains d ON f.check_id = COALESCE(d.last_good_check_id, d.last_attempt_check_id)
		ORDER BY f.check_id ASC, f.sort_order ASC, f.id ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make(map[int64][]CheckFinding)
	for rows.Next() {
		var f CheckFinding
		if err := rows.Scan(&f.ID, &f.CheckID, &f.Protocol, &f.Level, &f.Code, &f.Message, &f.ActionHint, &f.SortOrder); err != nil {
			return nil, err
		}
		out[f.CheckID] = append(out[f.CheckID], f)
	}
	return out, rows.Err()
}

// ListDomainsWithUnmarkedSendersSince returns domain IDs having >=1 unmarked sender seen on or after cutoffDay.
func (s *Store) ListDomainsWithUnmarkedSendersSince(ctx context.Context, cutoffDay string) (map[int64]bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return nil, ErrClosed
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT DISTINCT r.domain_id
		FROM report_rows r
		JOIN sender_identities si ON si.id = r.sender_identity_id
		LEFT JOIN sender_decisions sd ON sd.sender_id = si.sender_id
		WHERE sd.id IS NULL AND r.utc_day >= ?`, cutoffDay)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make(map[int64]bool)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// ListDomainsWithReports returns a set of domain IDs that have at least one imported DMARC report.
func (s *Store) ListDomainsWithReports(ctx context.Context) (map[int64]bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return nil, ErrClosed
	}
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT domain_id FROM reports`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make(map[int64]bool)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// ListDomainsByClient returns all domains belonging to clientID ordered by FQDN.
func (s *Store) ListDomainsByClient(ctx context.Context, clientID int64) ([]Domain, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return nil, ErrClosed
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+domainColumns+` FROM domains WHERE client_id = ? ORDER BY fqdn COLLATE NOCASE ASC`, clientID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Domain
	for rows.Next() {
		d, err := scanDomain(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// MoveDomainsToClient reassigns the given domain IDs to clientID in one transaction.
func (s *Store) MoveDomainsToClient(ctx context.Context, clientID int64, domainIDs []int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrClosed
	}
	var exists int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM clients WHERE id = ?`, clientID).Scan(&exists); err != nil {
		return err
	}
	if exists == 0 {
		return ErrNotFound
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	nowStr := formatTime(s.clk.NowUTC())
	stmt, err := tx.PrepareContext(ctx, `UPDATE domains SET client_id = ?, updated_at = ? WHERE id = ?`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	defer func() { _ = stmt.Close() }()
	for _, did := range domainIDs {
		if did <= 0 {
			continue
		}
		if _, err := stmt.ExecContext(ctx, clientID, nowStr, did); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// PruneReportsStats reports how many raw reports and report_rows fall before a cutoff timestamp.
type PruneReportsStats struct {
	ReportsCount     int64
	RowsCount        int64
	RemainingReports int64
}

// CountPrunableReports counts reports (and their report_rows) whose end_ts is strictly before cutoffUnix.
func (s *Store) CountPrunableReports(ctx context.Context, cutoffUnix int64) (PruneReportsStats, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return PruneReportsStats{}, ErrClosed
	}
	var st PruneReportsStats
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM reports WHERE end_ts < ?`, cutoffUnix).Scan(&st.ReportsCount); err != nil {
		return PruneReportsStats{}, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM report_rows WHERE report_id IN (SELECT id FROM reports WHERE end_ts < ?)`, cutoffUnix).Scan(&st.RowsCount); err != nil {
		return PruneReportsStats{}, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM reports WHERE end_ts >= ?`, cutoffUnix).Scan(&st.RemainingReports); err != nil {
		return PruneReportsStats{}, err
	}
	return st, nil
}

// PruneReportsBefore deletes raw reports (and cascaded report_rows) whose end_ts is strictly before cutoffUnix.
// Stage history, senders, sender identities, sender classifications, reviews, and confirmed destinations are preserved.
func (s *Store) PruneReportsBefore(ctx context.Context, cutoffUnix int64) (PruneReportsStats, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return PruneReportsStats{}, ErrClosed
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return PruneReportsStats{}, err
	}
	var st PruneReportsStats
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM report_rows WHERE report_id IN (SELECT id FROM reports WHERE end_ts < ?)`, cutoffUnix).Scan(&st.RowsCount); err != nil {
		_ = tx.Rollback()
		return PruneReportsStats{}, err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM reports WHERE end_ts < ?`, cutoffUnix)
	if err != nil {
		_ = tx.Rollback()
		return PruneReportsStats{}, err
	}
	deleted, err := res.RowsAffected()
	if err != nil {
		_ = tx.Rollback()
		return PruneReportsStats{}, err
	}
	st.ReportsCount = deleted
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM reports`).Scan(&st.RemainingReports); err != nil {
		_ = tx.Rollback()
		return PruneReportsStats{}, err
	}
	if err := tx.Commit(); err != nil {
		return PruneReportsStats{}, err
	}
	return st, nil
}
