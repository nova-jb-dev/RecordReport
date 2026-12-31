package ui

import (
	"github.com/nova-jb-dev/RecordReport/internal/dmarc"
	"github.com/nova-jb-dev/RecordReport/internal/domain"
	"github.com/nova-jb-dev/RecordReport/internal/spf"
	"github.com/nova-jb-dev/RecordReport/internal/stage"
	"github.com/nova-jb-dev/RecordReport/internal/store"
)

// ClientDTO represents a client group on Dashboard and Estate.
type ClientDTO struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	DNSHost     string `json:"dnsHost"`
	Notes       string `json:"notes"`
	IsSystem    bool   `json:"isSystem"`
	DomainCount int    `json:"domainCount"`
}

// StageCountsDTO summarises domain counts across the four live stages.
type StageCountsDTO struct {
	FixRecords int `json:"fixRecords"`
	Monitor    int `json:"monitor"`
	Quarantine int `json:"quarantine"`
	Reject     int `json:"reject"`
	Total      int `json:"total"`
}

// DashboardDomainItem is one row in the Dashboard domain list and domain switchers.
type DashboardDomainItem struct {
	ID                int64  `json:"id"`
	ClientID          int64  `json:"clientId"`
	ClientName        string `json:"clientName"`
	FQDN              string `json:"fqdn"`
	DisplayName       string `json:"displayName"`
	TargetPolicy      string `json:"targetPolicy"`
	IsParked          bool   `json:"isParked"`
	ManagedByParent   string `json:"managedByParent,omitempty"`
	CurrentStage      string `json:"currentStage"`
	StageLabel        string `json:"stageLabel"`
	StageSince        string `json:"stageSince,omitempty"`
	RegressionFlagged bool   `json:"regressionFlagged"`
	RegressionSummary string `json:"regressionSummary,omitempty"`
	OverallStatus     string `json:"overallStatus"`
	SPFStatus         string `json:"spfStatus"`
	DKIMStatus        string `json:"dkimStatus"`
	DMARCStatus       string `json:"dmarcStatus"`
	MissingRUA        bool   `json:"missingRua,omitempty"`
	LastCheckedAt     string `json:"lastCheckedAt,omitempty"`
	NextReviewDue     string `json:"nextReviewDue,omitempty"`
	ReviewStatus      string `json:"reviewStatus,omitempty"`
	DaysUntilDue      int    `json:"daysUntilDue"`
	HasUnmarkedSender bool   `json:"hasUnmarkedSender,omitempty"`
	ReadyToMove       bool   `json:"readyToMove,omitempty"`
	NeedsDoing        bool   `json:"needsDoing,omitempty"`
	NextAction        string `json:"nextAction"`
	NextRoute         string `json:"nextRoute"`
}

// DashboardData is returned by DashboardService.GetDashboard.
type DashboardData struct {
	Clients         []ClientDTO           `json:"clients"`
	Domains         []DashboardDomainItem `json:"domains"`
	NeedsDoing      []DashboardDomainItem `json:"needsDoing"`
	StageCounts     StageCountsDTO        `json:"stageCounts"`
	OverdueCount    int                   `json:"overdueCount"`
	DueSoonCount    int                   `json:"dueSoonCount"`
	FixCount        int                   `json:"fixCount"`
	NeedsDoingCount int                   `json:"needsDoingCount"`
	IdleCount       int                   `json:"idleCount"`
	EmptyFirstRun   bool                  `json:"emptyFirstRun"`
}

// EstateDomainItem is one compact domain row in Estate.
type EstateDomainItem struct {
	ID                int64  `json:"id"`
	ClientID          int64  `json:"clientId"`
	ClientName        string `json:"clientName"`
	FQDN              string `json:"fqdn"`
	IsParked          bool   `json:"isParked"`
	ManagedByParent   string `json:"managedByParent,omitempty"`
	CurrentStage      string `json:"currentStage"`
	StageLabel        string `json:"stageLabel"`
	RegressionFlagged bool   `json:"regressionFlagged"`
	OverallStatus     string `json:"overallStatus"`
	SPFStatus         string `json:"spfStatus"`
	DKIMStatus        string `json:"dkimStatus"`
	DMARCStatus       string `json:"dmarcStatus"`
	MissingRUA        bool   `json:"missingRua,omitempty"`
	LastCheckedAt     string `json:"lastCheckedAt,omitempty"`
	NextReviewDue     string `json:"nextReviewDue,omitempty"`
	ReviewStatus      string `json:"reviewStatus,omitempty"`
	DaysUntilDue      int    `json:"daysUntilDue"`
}

// EstateClientGroup groups a client's domains together for the Estate screen.
type EstateClientGroup struct {
	ID          int64              `json:"id"`
	Name        string             `json:"name"`
	DNSHost     string             `json:"dnsHost"`
	Notes       string             `json:"notes"`
	IsSystem    bool               `json:"isSystem"`
	DomainCount int                `json:"domainCount"`
	FixCount    int                `json:"fixCount"`
	Domains     []EstateDomainItem `json:"domains"`
}

// EstateData is returned by DashboardService.GetEstate for fast rendering at scale.
type EstateData struct {
	Clients         []ClientDTO         `json:"clients"`
	Groups          []EstateClientGroup `json:"groups"`
	StageCounts     StageCountsDTO      `json:"stageCounts"`
	TotalClients    int                 `json:"totalClients"`
	TotalDomains    int                 `json:"totalDomains"`
	FixCount        int                 `json:"fixCount"`
	OverdueCount    int                 `json:"overdueCount"`
	MissingRUACount int                 `json:"missingRuaCount"`
}

// EstateExportRequest captures active Estate filters for filtered or full CSV/PDF export.
type EstateExportRequest struct {
	UseFilters bool   `json:"useFilters"`
	ClientID   int64  `json:"clientId"`
	Stage      string `json:"stage"`
	Query      string `json:"query"`
	MissingRUA bool   `json:"missingRua"`
}

// ClientDomainRowDTO is one expandable domain row on the Client screen.
type ClientDomainRowDTO struct {
	DomainID          int64                `json:"domainId"`
	FQDN              string               `json:"fqdn"`
	IsParked          bool                 `json:"isParked"`
	ManagedByParent   string               `json:"managedByParent,omitempty"`
	CurrentStage      string               `json:"currentStage"`
	StageLabel        string               `json:"stageLabel"`
	OverallStatus     string               `json:"overallStatus"`
	SPFStatus         string               `json:"spfStatus"`
	DKIMStatus        string               `json:"dkimStatus"`
	DMARCStatus       string               `json:"dmarcStatus"`
	MissingRUA        bool                 `json:"missingRua,omitempty"`
	CheckedAt         string               `json:"checkedAt,omitempty"`
	NextReviewDue     string               `json:"nextReviewDue,omitempty"`
	ReviewStatus      string               `json:"reviewStatus,omitempty"`
	RegressionFlagged bool                 `json:"regressionFlagged"`
	Findings          []store.CheckFinding `json:"findings,omitempty"`
}

// ClientDetailDTO holds all data for the Client page.
type ClientDetailDTO struct {
	ID            int64                `json:"id"`
	Name          string               `json:"name"`
	DNSHost       string               `json:"dnsHost"`
	Notes         string               `json:"notes"`
	IsSystem      bool                 `json:"isSystem"`
	DomainCount   int                  `json:"domainCount"`
	FixCount      int                  `json:"fixCount"`
	LastCheckedAt string               `json:"lastCheckedAt,omitempty"`
	Domains       []ClientDomainRowDTO `json:"domains"`
}

// ParseDomainPreview shows accepted and rejected domain names from raw input or file.
type ParseDomainPreview struct {
	Accepted  []string          `json:"accepted"`
	Rejected  []domain.Rejected `json:"rejected"`
	Truncated bool              `json:"truncated,omitempty"`
}

// DomainImportRowDTO is one validated domain row from an imported CSV/TXT file.
type DomainImportRowDTO struct {
	FQDN                string `json:"fqdn"`
	ClientName          string `json:"clientName"`
	DNSHost             string `json:"dnsHost"`
	Notes               string `json:"notes"`
	AlreadyInClientName string `json:"alreadyInClientName,omitempty"`
}

// ImportClientPreviewDTO summarises a client that will be created or matched during file import.
type ImportClientPreviewDTO struct {
	ID              int64  `json:"id,omitempty"`
	Name            string `json:"name"`
	DNSHost         string `json:"dnsHost"`
	Notes           string `json:"notes"`
	DomainCount     int    `json:"domainCount"`
	IsNew           bool   `json:"isNew"`
	WillFillDNSHost bool   `json:"willFillDnsHost,omitempty"`
	WillFillNotes   bool   `json:"willFillNotes,omitempty"`
}

// DomainImportPreviewDTO is returned by CheckService.OpenDomainImportFile before running DNS checks.
type DomainImportPreviewDTO struct {
	FileName        string                   `json:"fileName"`
	Structured      bool                     `json:"structured"`
	Rows            []DomainImportRowDTO     `json:"rows"`
	NewClients      []ImportClientPreviewDTO `json:"newClients"`
	ExistingClients []ImportClientPreviewDTO `json:"existingClients"`
	UnassignedCount int                      `json:"unassignedCount"`
	DuplicatesCount int                      `json:"duplicatesCount"`
	Rejected        []domain.Rejected        `json:"rejected"`
	Truncated       bool                     `json:"truncated,omitempty"`
}

// ImportDomainsFileRequest submits parsed file rows for client creation, domain assignment, and DNS checks.
type ImportDomainsFileRequest struct {
	FallbackClientID int64                `json:"fallbackClientId"`
	Rows             []DomainImportRowDTO `json:"rows"`
}

// StartBulkCheckRequest starts checking one or many domains under a client.
type StartBulkCheckRequest struct {
	ClientID int64  `json:"clientId"`
	RawInput string `json:"rawInput"`
}

// CheckDomainResultDTO summarises one domain's latest check outcome.
type CheckDomainResultDTO struct {
	DomainID             int64                `json:"domainId"`
	FQDN                 string               `json:"fqdn"`
	ClientID             int64                `json:"clientId"`
	ClientName           string               `json:"clientName"`
	AlreadyInOtherClient bool                 `json:"alreadyInOtherClient,omitempty"`
	TargetClientID       int64                `json:"targetClientId,omitempty"`
	TargetClientName     string               `json:"targetClientName,omitempty"`
	OverallStatus        string               `json:"overallStatus"`
	SPFStatus            string               `json:"spfStatus"`
	DKIMStatus           string               `json:"dkimStatus"`
	DMARCStatus          string               `json:"dmarcStatus"`
	MissingRUA           bool                 `json:"missingRua,omitempty"`
	CurrentStage         string               `json:"currentStage"`
	StageLabel           string               `json:"stageLabel"`
	DNSRoute             string               `json:"dnsRoute"`
	CachedWarning        bool                 `json:"cachedWarning"`
	ErrorDetail          string               `json:"errorDetail,omitempty"`
	CheckedAt            string               `json:"checkedAt,omitempty"`
	Findings             []store.CheckFinding `json:"findings,omitempty"`
}

// CheckSummaryDTO summarises a bulk check or recheck run.
type CheckSummaryDTO struct {
	CheckedAt     string                 `json:"checkedAt,omitempty"`
	Total         int                    `json:"total"`
	PassCount     int                    `json:"passCount"`
	NotesCount    int                    `json:"notesCount"`
	FailCount     int                    `json:"failCount"`
	ErrorCount    int                    `json:"errorCount"`
	UpdatingCount int                    `json:"updatingCount"`
	DNSRoute      string                 `json:"dnsRoute"`
	CachedWarning bool                   `json:"cachedWarning"`
	Cancelled     bool                   `json:"cancelled"`
	Results       []CheckDomainResultDTO `json:"results"`
}

// CheckProgressEvent is emitted as "check:progress" during bulk checks.
type CheckProgressEvent struct {
	Completed     int    `json:"completed"`
	Total         int    `json:"total"`
	CurrentDomain string `json:"currentDomain"`
	Route         string `json:"route"`
}

// DomainSelectorDTO represents a DKIM selector checked for a domain.
type DomainSelectorDTO struct {
	Selector  string   `json:"selector"`
	Source    string   `json:"source"`
	Found     bool     `json:"found"`
	ValidKey  bool     `json:"validKey"`
	KeyBits   int      `json:"keyBits,omitempty"`
	CNAMEs    []string `json:"cnames,omitempty"`
	M365Match bool     `json:"m365Match,omitempty"`
	Error     string   `json:"error,omitempty"`
}

// DomainStageHistoryDTO represents one timeline item on the Domain screen.
type DomainStageHistoryDTO struct {
	ID             int64  `json:"id"`
	OccurredAt     string `json:"occurredAt"`
	EventType      string `json:"eventType"`
	FromStage      string `json:"fromStage,omitempty"`
	ToStage        string `json:"toStage,omitempty"`
	Summary        string `json:"summary"`
	Reason         string `json:"reason,omitempty"`
	RecordSnapshot string `json:"recordSnapshot,omitempty"`
}

// DomainDetailDTO holds all data needed by the Domain screen.
type DomainDetailDTO struct {
	ID                    int64                   `json:"id"`
	ClientID              int64                   `json:"clientId"`
	ClientName            string                  `json:"clientName"`
	FQDN                  string                  `json:"fqdn"`
	DisplayName           string                  `json:"displayName"`
	TargetPolicy          string                  `json:"targetPolicy"`
	TargetReason          string                  `json:"targetReason,omitempty"`
	IsParked              bool                    `json:"isParked"`
	M365Override          *bool                   `json:"m365Override,omitempty"`
	M365Effective         bool                    `json:"m365Effective"`
	M365Detected          bool                    `json:"m365Detected"`
	CurrentStage          string                  `json:"currentStage"`
	StageLabel            string                  `json:"stageLabel"`
	StageSince            string                  `json:"stageSince,omitempty"`
	StageSinceSource      string                  `json:"stageSinceSource,omitempty"`
	ManagedByParent       string                  `json:"managedByParent,omitempty"`
	ParentDomainID        int64                   `json:"parentDomainId,omitempty"`
	RegressionFlagged     bool                    `json:"regressionFlagged"`
	RegressionSummary     string                  `json:"regressionSummary,omitempty"`
	OverallStatus         string                  `json:"overallStatus"`
	SPFStatus             string                  `json:"spfStatus"`
	DKIMStatus            string                  `json:"dkimStatus"`
	DMARCStatus           string                  `json:"dmarcStatus"`
	MissingRUA            bool                    `json:"missingRua,omitempty"`
	DNSRoute              string                  `json:"dnsRoute,omitempty"`
	CachedWarning         bool                    `json:"cachedWarning"`
	LastCheckedAt         string                  `json:"lastCheckedAt,omitempty"`
	ErrorDetail           string                  `json:"errorDetail,omitempty"`
	MXHosts               []string                `json:"mxHosts,omitempty"`
	SPFRecords            []string                `json:"spfRecords,omitempty"`
	SPFLookupCount        int                     `json:"spfLookupCount"`
	SPFVoidCount          int                     `json:"spfVoidCount"`
	SPFTree               *spf.TreeNode           `json:"spfTree,omitempty"`
	SPFPolicyNote         string                  `json:"spfPolicyNote,omitempty"`
	SuggestedSPF          string                  `json:"suggestedSpf,omitempty"`
	SuggestedSPFNote      string                  `json:"suggestedSpfNote,omitempty"`
	DKIMDisclaimer        string                  `json:"dkimDisclaimer,omitempty"`
	DKIMSelectors         []DomainSelectorDTO     `json:"dkimSelectors,omitempty"`
	CustomSelectors       []store.Selector        `json:"customSelectors,omitempty"`
	DMARCRecords          []string                `json:"dmarcRecords,omitempty"`
	DMARCParsed           *dmarc.Record           `json:"dmarcParsed,omitempty"`
	DMARCPolicyDomain     string                  `json:"dmarcPolicyDomain,omitempty"`
	DMARCInherited        bool                    `json:"dmarcInherited"`
	IsSubdomainOrg        bool                    `json:"isSubdomainOrg"`
	RUAChecks             []dmarc.RUACheck        `json:"ruaChecks,omitempty"`
	Findings              []store.CheckFinding    `json:"findings,omitempty"`
	Gate                  stage.GateEvaluation    `json:"gate"`
	SavedSuggestion       *stage.SuggestedRecord  `json:"savedSuggestion,omitempty"`
	WithdrawnSuggestion   *stage.SuggestedRecord  `json:"withdrawnSuggestion,omitempty"`
	WithdrawnNeedsRecheck bool                    `json:"withdrawnNeedsRecheck,omitempty"`
	NeedsReportAddress    bool                    `json:"needsReportAddress,omitempty"`
	FixTargetStage        string                  `json:"fixTargetStage,omitempty"`
	CanRollback           bool                    `json:"canRollback"`
	RollbackStage         string                  `json:"rollbackStage,omitempty"`
	RollbackRecord        *stage.SuggestedRecord  `json:"rollbackRecord,omitempty"`
	OpenReview            *ReviewDTO              `json:"openReview,omitempty"`
	History               []DomainStageHistoryDTO `json:"history,omitempty"`
}

// ReviewDTO represents an open review and its due classification.
type ReviewDTO struct {
	ID            int64  `json:"id"`
	DueDate       string `json:"dueDate"`
	CadenceMonths int    `json:"cadenceMonths"`
	ICSSequence   int    `json:"icsSequence"`
	StatusLabel   string `json:"statusLabel"`
	ReviewStatus  string `json:"reviewStatus"`
	DaysUntilDue  int    `json:"daysUntilDue"`
}

// SuggestStageRequest triggers stage.SuggestNextRecord for standard move, override, or Fix-records repair.
type SuggestStageRequest struct {
	DomainID       int64  `json:"domainId"`
	TargetStage    string `json:"targetStage"`
	Override       bool   `json:"override"`
	OverrideReason string `json:"overrideReason"`
	LowVolumeAck   bool   `json:"lowVolumeAck"`
}

// SuggestStageResponse returns the saved suggestion and evaluated gate.
type SuggestStageResponse struct {
	Suggestion stage.SuggestedRecord `json:"suggestion"`
	Gate       stage.GateEvaluation  `json:"gate"`
}

// ConfirmPublishedRequest triggers "I've published it, check DNS".
type ConfirmPublishedRequest struct {
	DomainID       int64  `json:"domainId"`
	TargetStage    string `json:"targetStage"`
	ExpectedValue  string `json:"expectedValue"`
	Override       bool   `json:"override"`
	OverrideReason string `json:"overrideReason"`
	LowVolumeAck   bool   `json:"lowVolumeAck"`
}

// ConfirmResultDTO reports live DNS confirmation outcome.
type ConfirmResultDTO struct {
	Confirmed   bool             `json:"confirmed"`
	Status      string           `json:"status"`
	LiveRaw     string           `json:"liveRaw,omitempty"`
	ExpectedRaw string           `json:"expectedRaw,omitempty"`
	Notes       []string         `json:"notes,omitempty"`
	Differences []string         `json:"differences,omitempty"`
	ErrorDetail string           `json:"errorDetail,omitempty"`
	Domain      *DomainDetailDTO `json:"domain,omitempty"`
}

// UpdateDomainSettingsRequest updates per-domain policy target, parked flag, M365 override, client, and custom selectors.
type UpdateDomainSettingsRequest struct {
	DomainID            int64    `json:"domainId"`
	ClientID            int64    `json:"clientId"`
	TargetPolicy        string   `json:"targetPolicy"`
	TargetReason        string   `json:"targetReason"`
	IsParked            bool     `json:"isParked"`
	M365Override        *bool    `json:"m365Override"`
	CustomSelectors     []string `json:"customSelectors,omitempty"`
	SyncCustomSelectors bool     `json:"syncCustomSelectors,omitempty"`
}

// DayCoverageDTO represents one day in the 30-day UTC coverage bar chart.
type DayCoverageDTO struct {
	Date    string `json:"date"`
	Label   string `json:"label"`
	Covered bool   `json:"covered"`
}

// SenderIdentityDTO represents one underlying identity inside a sender group (for Merge/Split).
type SenderIdentityDTO struct {
	ID            int64  `json:"id"`
	IdentityKey   string `json:"identityKey"`
	DefaultName   string `json:"defaultName"`
	DefaultDetail string `json:"defaultDetail"`
}

// SenderDTO represents one row in the Reports sender table.
type SenderDTO struct {
	ID                    int64               `json:"id"`
	DisplayName           string              `json:"displayName"`
	DetailText            string              `json:"detailText"`
	IsCustomName          bool                `json:"isCustomName"`
	IsMatching            bool                `json:"isMatching"`
	IsForwardedGroup      bool                `json:"isForwardedGroup"`
	IsMicrosoft365        bool                `json:"isMicrosoft365"`
	Classification        string              `json:"classification"`
	SuggestedClass        string              `json:"suggestedClass,omitempty"`
	SuggestionReason      string              `json:"suggestionReason,omitempty"`
	EmailsTotal           int64               `json:"emailsTotal"`
	Emails30d             int64               `json:"emails30d"`
	SPFStatus             string              `json:"spfStatus"`
	DKIMStatus            string              `json:"dkimStatus"`
	DMARCPass             bool                `json:"dmarcPass"`
	LastSeenDay           string              `json:"lastSeenDay,omitempty"`
	ExemptForwarded       bool                `json:"exemptForwarded"`
	SiblingUnmatchedCount int64               `json:"siblingUnmatchedCount,omitempty"`
	SiblingUnmatchedNote  string              `json:"siblingUnmatchedNote,omitempty"`
	NonMatchingHint       string              `json:"nonMatchingHint,omitempty"`
	Identities            []SenderIdentityDTO `json:"identities,omitempty"`
}

// DomainReportsDTO holds all data for the Reports screen.
type DomainReportsDTO struct {
	DomainID              int64                    `json:"domainId"`
	DomainFQDN            string                   `json:"domainFqdn"`
	CurrentStage          string                   `json:"currentStage"`
	StageLabel            string                   `json:"stageLabel"`
	ManagedByParent       string                   `json:"managedByParent,omitempty"`
	NeedsReportAddress    bool                     `json:"needsReportAddress,omitempty"`
	ReportCount           int                      `json:"reportCount"`
	WindowDays            int                      `json:"windowDays"`
	ViewWindowDays        int                      `json:"viewWindowDays"`
	CoveredDaysCount      int                      `json:"coveredDaysCount"`
	MissingSummary        string                   `json:"missingSummary"`
	WindowStartLabel      string                   `json:"windowStartLabel"`
	WindowEndLabel        string                   `json:"windowEndLabel"`
	Days                  []DayCoverageDTO         `json:"days"`
	Senders               []SenderDTO              `json:"senders"`
	Gate                  stage.GateEvaluation     `json:"gate"`
	RDNSInProgress        bool                     `json:"rdnsInProgress"`
	PendingIPs            []string                 `json:"pendingIps,omitempty"`
	PendingUnknownDomains []UnknownReportDomainDTO `json:"pendingUnknownDomains,omitempty"`
}

// FiledReportSummaryDTO counts newly imported reports filed to one domain.
type FiledReportSummaryDTO struct {
	DomainID   int64  `json:"domainId"`
	DomainFQDN string `json:"domainFqdn"`
	NewCount   int    `json:"newCount"`
	DupCount   int    `json:"dupCount"`
}

// UnknownReportDomainDTO describes reports whose policy domain is not yet in RecordReport.
type UnknownReportDomainDTO struct {
	PolicyDomain string `json:"policyDomain"`
	ReportCount  int    `json:"reportCount"`
}

// ImportFailureDTO describes a file that failed to import.
type ImportFailureDTO struct {
	FileName string `json:"fileName"`
	Reason   string `json:"reason"`
}

// ImportSummaryDTO summarises a manual report upload immediately after import (before async rDNS completes).
type ImportSummaryDTO struct {
	UploadID         int64                    `json:"uploadId"`
	FilesRead        int                      `json:"filesRead"`
	UnreadFiles      int                      `json:"unreadFiles"`
	NewReports       int                      `json:"newReports"`
	Duplicates       int                      `json:"duplicates"`
	SkippedCount     int                      `json:"skippedCount"`
	FailedCount      int                      `json:"failedCount"`
	Cancelled        bool                     `json:"cancelled"`
	FiledByDomain    []FiledReportSummaryDTO  `json:"filedByDomain,omitempty"`
	UnknownDomains   []UnknownReportDomainDTO `json:"unknownDomains,omitempty"`
	Skipped          []ImportFailureDTO       `json:"skipped,omitempty"`
	Failures         []ImportFailureDTO       `json:"failures,omitempty"`
	RDNSInProgress   bool                     `json:"rdnsInProgress"`
	PendingRDNSCount int                      `json:"pendingRdnsCount"`
}

// ImportProgressEvent is emitted as "reports:progress".
type ImportProgressEvent struct {
	UploadID       int64  `json:"uploadId"`
	ProcessedFiles int    `json:"processedFiles"`
	TotalFiles     int    `json:"totalFiles"`
	CurrentFile    string `json:"currentFile"`
}

// UploadStateDTO exposes running upload progress and finished upload summaries until dismissed (K4).
type UploadStateDTO struct {
	InProgress bool                 `json:"inProgress"`
	Progress   *ImportProgressEvent `json:"progress,omitempty"`
	Summaries  []ImportSummaryDTO   `json:"summaries,omitempty"`
}

// SettingsDTO holds all application settings and status for the Settings screen.
type SettingsDTO struct {
	Appearance            string                       `json:"appearance"`
	StageDays             int                          `json:"stageDays"`
	ReportDaysNeeded      int                          `json:"reportDaysNeeded"`
	ReportWindowDays      int                          `json:"reportWindowDays"`
	PassRatePct           float64                      `json:"passRatePct"`
	LowVolumeMin          int64                        `json:"lowVolumeMin"`
	ReviewMonthsChange    int                          `json:"reviewMonthsChange"`
	ReviewMonthsTarget    int                          `json:"reviewMonthsTarget"`
	UsualMailboxes        []string                     `json:"usualMailboxes"`
	DNSConcurrency        int                          `json:"dnsConcurrency"`
	ActiveDNSRoute        string                       `json:"activeDnsRoute"`
	ConfirmedDestinations []store.ConfirmedDestination `json:"confirmedDestinations"`
	DBPath                string                       `json:"dbPath"`
	AppName               string                       `json:"appName"`
	AppVersion            string                       `json:"appVersion"`
	Publisher             string                       `json:"publisher"`
	AppFooter             string                       `json:"appFooter"`
}

// SettingsUpdateDTO validates and persists editable settings.
type SettingsUpdateDTO struct {
	StageDays          int      `json:"stageDays"`
	ReportDaysNeeded   int      `json:"reportDaysNeeded"`
	PassRatePct        float64  `json:"passRatePct"`
	LowVolumeMin       int64    `json:"lowVolumeMin"`
	ReviewMonthsChange int      `json:"reviewMonthsChange"`
	ReviewMonthsTarget int      `json:"reviewMonthsTarget"`
	UsualMailboxes     []string `json:"usualMailboxes"`
	DNSConcurrency     int      `json:"dnsConcurrency"`
}

// DNSRouteTestDTO reports live DNS route diagnostics.
type DNSRouteTestDTO struct {
	OK            bool   `json:"ok"`
	Route         string `json:"route"`
	RouteLabel    string `json:"routeLabel"`
	CachedWarning bool   `json:"cachedWarning"`
	Detail        string `json:"detail"`
}

// PruneReportsPreviewDTO previews how many raw reports and rows will be removed before housekeeping runs.
type PruneReportsPreviewDTO struct {
	KeepDays         int    `json:"keepDays"`
	CutoffDate       string `json:"cutoffDate"`
	ReportsToDelete  int64  `json:"reportsToDelete"`
	RowsToDelete     int64  `json:"rowsToDelete"`
	RemainingReports int64  `json:"remainingReports"`
}

// PruneReportsResultDTO summarises a completed report housekeeping prune and its safety backup.
type PruneReportsResultDTO struct {
	KeepDays         int    `json:"keepDays"`
	CutoffDate       string `json:"cutoffDate"`
	DeletedReports   int64  `json:"deletedReports"`
	DeletedRows      int64  `json:"deletedRows"`
	RemainingReports int64  `json:"remainingReports"`
	BackupPath       string `json:"backupPath"`
}
