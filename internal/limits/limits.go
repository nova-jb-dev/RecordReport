// Package limits centralises all security, upload, XML, DNS, and storage limits.
package limits

import "time"

const (
	// Upload & archive limits (per Section 8 and B8).
	MaxFilesPerUpload     = 5000
	MaxUploadFileBytes    = 25 << 20  // 25 MiB per uploaded file
	MaxTotalUploadBytes   = 1 << 30   // 1 GiB per upload batch
	MaxUnpackedEntryBytes = 50 << 20  // 50 MiB per single unpacked XML entry
	MaxUnpackedTotalBytes = 250 << 20 // 250 MiB per uploaded file (not per batch)
	MaxCompressionRatio   = 100       // Applied once unpacked size exceeds MinBytesForRatioCheck
	MinBytesForRatioCheck = 1 << 20   // 1 MiB
	MaxZipEntries         = 5000
	MaxContainerNesting   = 4
	MaxMsgAttachments     = 500

	// XML parsing & reverse DNS limits.
	MaxXMLDepth          = 32
	MaxRowsPerReport     = 50000
	MaxDKIMResultsPerRow = 100
	MaxTextFieldRunes    = 1024
	AllowXMLDoctype      = false
	MaxNewRDNSPerUpload  = 1000 // C6

	// DNS & bulk check limits.
	MaxDomainsPerBatch      = 1000
	MaxDomainInputFileBytes = 2 << 20 // 2 MiB
	MaxDomainNameLength     = 253
	MaxDNSLabelLength       = 63
	DefaultDNSConcurrency   = 20
	MinDNSConcurrency       = 1
	MaxDNSConcurrency       = 50
	UDPQueryTimeout         = 2500 * time.Millisecond
	TCPDoHQueryTimeout      = 4000 * time.Millisecond
	DNSRetries              = 1
	EDNSBufferSize          = 1232
	MaxCNAMEHops            = 8
	MaxDMARCTreeWalk        = 8 // RFC 9989 §4.10
	MaxSPFLookupsEvaluated  = 15
	MaxSPFLookupsAllowed    = 10
	MaxSPFVoidLookupsWarn   = 2
	MaxSPFRecursionDepth    = 10

	// Storage, backup/restore, and logging limits.
	MaxRestoreDBBytes      = 512 << 20 // 512 MiB
	MaxLogFileBytes        = 5 << 20   // 5 MiB
	MaxLogBackups          = 3
	DefaultReportViewDays  = 30
	MaxReportViewDays      = 365
	MinReportRetentionDays = 30
	MaxReportRetentionDays = 3650 // 10 years

	// Signed update limits.
	MaxUpdateManifestBytes  = 64 << 10  // 64 KiB cap on release-signed.json
	MaxUpdateInstallerBytes = 256 << 20 // 256 MiB cap on signed installer download
	UpdateCheckTimeout      = 10 * time.Second
	UpdateDownloadTimeout   = 5 * time.Minute
	UpdateCheckInterval     = 24 * time.Hour
)
