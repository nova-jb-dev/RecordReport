// Package report parses and extracts DMARC aggregate reports (RFC 7489 and RFC 9990)
// from hostile-untrusted .xml, .xml.gz, .gz, .zip, .eml, and .msg uploads in memory.
package report

// ParsedReport is one validated, normalised DMARC aggregate report ready for storage.
type ParsedReport struct {
	SourceLabel      string // Sanitised display label (never used as filesystem path)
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
	PublishedTesting string // "y", "n", or ""
	PublishedPct     *int
	DiscoveryMethod  string // "psl", "treewalk", or ""
	Generator        string
	SchemaFormat     string // "rfc7489" or "rfc9990"
	Errors           []string
	Rows             []ParsedRow
}

// ParsedRow is one <record> inside an aggregate report.
type ParsedRow struct {
	SourceIP        string
	Count           int64
	Disposition     string // none, pass, quarantine, reject
	EvalDKIM        string // pass, fail
	EvalSPF         string // pass, fail
	OverrideReasons []OverrideReason
	HeaderFrom      string
	EnvelopeFrom    string
	EnvelopeTo      string
	AuthDKIM        []AuthDKIM
	AuthSPF         []AuthSPF
}

// OverrideReason captures a policy_evaluated/reason entry.
type OverrideReason struct {
	Type    string `json:"type"`
	Comment string `json:"comment,omitempty"`
}

// AuthDKIM captures one auth_results/dkim entry.
type AuthDKIM struct {
	Domain      string `json:"domain"`
	Selector    string `json:"selector,omitempty"`
	Result      string `json:"result"`
	HumanResult string `json:"humanResult,omitempty"`
}

// AuthSPF captures one auth_results/spf entry.
type AuthSPF struct {
	Domain      string `json:"domain"`
	Scope       string `json:"scope,omitempty"`
	Result      string `json:"result"`
	HumanResult string `json:"humanResult,omitempty"`
}

// FileFailure describes why a single file or archive member could not be parsed.
type FileFailure struct {
	FileName string `json:"fileName"`
	Reason   string `json:"reason"`
}

// BatchProgress reports streaming per-file upload progress (B8).
type BatchProgress struct {
	ProcessedFiles int
	TotalFiles     int
	CurrentFile    string
}

// ExtractOutcome holds all reports parsed from a single uploaded file plus any non-fatal entry errors.
type ExtractOutcome struct {
	FileName string
	Reports  []ParsedReport
	Skipped  []FileFailure
	Failures []FileFailure
}
