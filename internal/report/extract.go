package report

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/nova-jb-dev/RecordReport/internal/limits"
	"github.com/richardlehane/mscfb"
	"golang.org/x/text/encoding/unicode"
	"golang.org/x/text/transform"
)

// ProcessFiles streams and parses uploaded files one at a time (constant memory per B8),
// invoking onFile after each file so stored data stays committed if the user cancels.
func ProcessFiles(
	ctx context.Context,
	filePaths []string,
	onFile func(ExtractOutcome) error,
	onProgress func(BatchProgress),
) error {
	if len(filePaths) > limits.MaxFilesPerUpload {
		return fmt.Errorf("%w: upload has %d files (maximum %d)", ErrLimitExceeded, len(filePaths), limits.MaxFilesPerUpload)
	}

	var totalBatchBytes int64
	for idx, fp := range filePaths {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		displayName := sanitiseLabel(filepath.Base(fp))
		if onProgress != nil {
			onProgress(BatchProgress{
				ProcessedFiles: idx,
				TotalFiles:     len(filePaths),
				CurrentFile:    displayName,
			})
		}

		outcome := ExtractOutcome{FileName: displayName}

		info, err := os.Stat(fp)
		if err != nil {
			outcome.Failures = append(outcome.Failures, FileFailure{FileName: displayName, Reason: fmt.Sprintf("could not read file: %v", err)})
		} else if info.IsDir() {
			outcome.Failures = append(outcome.Failures, FileFailure{FileName: displayName, Reason: "folders cannot be imported directly; drop files inside it instead"})
		} else if info.Size() > limits.MaxUploadFileBytes {
			outcome.Failures = append(outcome.Failures, FileFailure{FileName: displayName, Reason: fmt.Sprintf("file exceeds %d MiB limit", limits.MaxUploadFileBytes>>20)})
		} else if totalBatchBytes+info.Size() > limits.MaxTotalUploadBytes {
			outcome.Failures = append(outcome.Failures, FileFailure{FileName: displayName, Reason: fmt.Sprintf("upload batch exceeded %d GiB limit", limits.MaxTotalUploadBytes>>30)})
		} else {
			totalBatchBytes += info.Size()
			raw, readErr := readBoundedFile(fp, limits.MaxUploadFileBytes)
			if readErr != nil {
				outcome.Failures = append(outcome.Failures, FileFailure{FileName: displayName, Reason: readErr.Error()})
			} else {
				// Per B8: MaxUnpackedTotalBytes (250 MiB) applies per uploaded file, not across the batch.
				budget := &fileBudget{remaining: limits.MaxUnpackedTotalBytes}
				extractBytes(raw, displayName, 0, budget, &outcome)
				finalizeOutcome(&outcome, budget)
			}
		}

		if onFile != nil {
			if err := onFile(outcome); err != nil {
				return err
			}
		}
	}
	if onProgress != nil {
		onProgress(BatchProgress{
			ProcessedFiles: len(filePaths),
			TotalFiles:     len(filePaths),
		})
	}
	return nil
}

// ExtractBytes extracts all DMARC reports from one in-memory uploaded file (.xml, .gz, .zip, .eml, .msg).
func ExtractBytes(raw []byte, displayName string) ExtractOutcome {
	clean := sanitiseLabel(displayName)
	out := ExtractOutcome{FileName: clean}
	if int64(len(raw)) > limits.MaxUploadFileBytes {
		out.Failures = append(out.Failures, FileFailure{FileName: clean, Reason: fmt.Sprintf("file exceeds %d MiB limit", limits.MaxUploadFileBytes>>20)})
		return out
	}
	budget := &fileBudget{remaining: limits.MaxUnpackedTotalBytes}
	extractBytes(raw, clean, 0, budget, &out)
	finalizeOutcome(&out, budget)
	return out
}

type fileBudget struct {
	remaining   int64
	emptyEmails []FileFailure
}

func (b *fileBudget) addEmptyEmail(depth int, out *ExtractOutcome, fail FileFailure) {
	if depth > 0 && b != nil {
		b.emptyEmails = append(b.emptyEmails, fail)
		return
	}
	out.Failures = append(out.Failures, fail)
}

func finalizeOutcome(out *ExtractOutcome, b *fileBudget) {
	if b == nil || len(b.emptyEmails) == 0 {
		return
	}
	// If some sibling/attached emails produced reports (or another error already occurred),
	// list non-report attached emails as skipped rather than failed.
	if len(out.Reports) > 0 || len(out.Failures) > 0 {
		out.Skipped = append(out.Skipped, b.emptyEmails...)
		return
	}
	out.Failures = append(out.Failures, b.emptyEmails...)
}

func (b *fileBudget) consume(n int64) error {
	b.remaining -= n
	if b.remaining < 0 {
		return fmt.Errorf("%w: unpacked data for this file exceeded %d MiB", ErrLimitExceeded, limits.MaxUnpackedTotalBytes>>20)
	}
	return nil
}

func extractBytes(raw []byte, label string, depth int, budget *fileBudget, out *ExtractOutcome) {
	if depth > limits.MaxContainerNesting {
		out.Failures = append(out.Failures, FileFailure{FileName: label, Reason: fmt.Sprintf("archive nesting exceeded %d levels", limits.MaxContainerNesting)})
		return
	}

	kind := detectFormat(raw, label)
	switch kind {
	case "xml":
		rep, err := ParseXML(raw, label)
		if err != nil {
			out.Failures = append(out.Failures, FileFailure{FileName: label, Reason: err.Error()})
			return
		}
		out.Reports = append(out.Reports, rep)

	case "gz":
		unpacked, err := unpackGzip(raw, budget)
		if err != nil {
			out.Failures = append(out.Failures, FileFailure{FileName: label, Reason: err.Error()})
			return
		}
		innerLabel := strings.TrimSuffix(label, ".gz")
		if innerLabel == label || innerLabel == "" {
			innerLabel = label + " (unpacked)"
		}
		extractBytes(unpacked, innerLabel, depth+1, budget, out)

	case "zip":
		extractZip(raw, label, depth, budget, out)

	case "msg":
		extractMSG(raw, label, depth, budget, out)

	case "eml":
		extractEML(raw, label, depth, budget, out)

	default:
		out.Failures = append(out.Failures, FileFailure{FileName: label, Reason: "unsupported file type (accepted: .xml, .xml.gz, .gz, .zip, .eml, .msg)"})
	}
}

func detectFormat(raw []byte, label string) string {
	// Prefer magic bytes over untrusted filenames.
	if len(raw) >= 2 && raw[0] == 0x1F && raw[1] == 0x8B {
		return "gz"
	}
	if len(raw) >= 4 && raw[0] == 'P' && raw[1] == 'K' && (raw[2] == 0x03 || raw[2] == 0x05) {
		return "zip"
	}
	if len(raw) >= 8 && bytes.Equal(raw[:8], []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}) {
		return "msg"
	}
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if len(trimmed) >= 2 && ((trimmed[0] == 0xFF && trimmed[1] == 0xFE) || (trimmed[0] == 0xFE && trimmed[1] == 0xFF)) {
		return "xml"
	}
	if bytes.HasPrefix(trimmed, []byte("<")) {
		return "xml"
	}
	low := strings.ToLower(label)
	switch {
	case strings.HasSuffix(low, ".xml"):
		return "xml"
	case strings.HasSuffix(low, ".gz"):
		return "gz"
	case strings.HasSuffix(low, ".zip"):
		return "zip"
	case strings.HasSuffix(low, ".msg"):
		return "msg"
	case strings.HasSuffix(low, ".eml"):
		return "eml"
	}
	// Fallback sniff for RFC 5322 email headers (Content-Type / From / Subject / Received).
	if bytes.Contains(raw[:minInt(len(raw), 1024)], []byte("Content-Type:")) ||
		bytes.Contains(raw[:minInt(len(raw), 1024)], []byte("MIME-Version:")) {
		return "eml"
	}
	return ""
}

func unpackGzip(compressed []byte, budget *fileBudget) ([]byte, error) {
	gr, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, fmt.Errorf("invalid gzip stream: %w", err)
	}
	defer func() { _ = gr.Close() }()
	return readDecompressed(gr, int64(len(compressed)), budget)
}

func extractZip(raw []byte, label string, depth int, budget *fileBudget, out *ExtractOutcome) {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		out.Failures = append(out.Failures, FileFailure{FileName: label, Reason: fmt.Sprintf("invalid zip archive: %v", err)})
		return
	}
	if len(zr.File) > limits.MaxZipEntries {
		out.Failures = append(out.Failures, FileFailure{
			FileName: label,
			Reason:   fmt.Sprintf("%v: zip has %d entries (maximum %d)", ErrLimitExceeded, len(zr.File), limits.MaxZipEntries),
		})
		return
	}

	foundAny := false
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		// Never trust zip entry names as paths; strip directories for safe display only.
		entryDisplay := label + " -> " + sanitiseLabel(f.Name)
		if isUnsafeZipName(f.Name) {
			out.Failures = append(out.Failures, FileFailure{
				FileName: entryDisplay,
				Reason:   "rejected zip entry with unsafe path traversal name",
			})
			continue
		}
		foundAny = true
		rc, err := f.Open()
		if err != nil {
			out.Failures = append(out.Failures, FileFailure{FileName: entryDisplay, Reason: fmt.Sprintf("could not open zip entry: %v", err)})
			continue
		}
		var compSize int64
		if f.CompressedSize64 > uint64(math.MaxInt64) {
			_ = rc.Close()
			out.Failures = append(out.Failures, FileFailure{FileName: entryDisplay, Reason: "zip entry declares an invalid compressed size"})
			continue
		}
		compSize = int64(f.CompressedSize64)
		if compSize <= 0 {
			compSize = 1
		}
		data, readErr := readDecompressed(rc, compSize, budget)
		_ = rc.Close()
		if readErr != nil {
			out.Failures = append(out.Failures, FileFailure{FileName: entryDisplay, Reason: readErr.Error()})
			continue
		}
		extractBytes(data, entryDisplay, depth+1, budget, out)
	}
	if !foundAny {
		out.Failures = append(out.Failures, FileFailure{FileName: label, Reason: "zip archive contained no report files"})
	}
}

func extractEML(raw []byte, label string, depth int, budget *fileBudget, out *ExtractOutcome) {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		out.Failures = append(out.Failures, FileFailure{FileName: label, Reason: fmt.Sprintf("invalid email (.eml): %v", err)})
		return
	}
	ct := msg.Header.Get("Content-Type")
	if ct == "" {
		budget.addEmptyEmail(depth, out, FileFailure{FileName: label, Reason: "email has no Content-Type or attachments"})
		return
	}
	failuresBefore := len(out.Failures)
	attachmentsFound := 0
	walkMIMEPart(ct, msg.Header.Get("Content-Transfer-Encoding"), msg.Header.Get("Content-Disposition"), msg.Body, label, depth, budget, &attachmentsFound, out)
	if attachmentsFound == 0 && len(out.Failures) == failuresBefore {
		budget.addEmptyEmail(depth, out, FileFailure{FileName: label, Reason: "email contained no DMARC report attachments"})
	}
}

func walkMIMEPart(ct, cte, cd string, body io.Reader, label string, depth int, budget *fileBudget, attachmentsFound *int, out *ExtractOutcome) bool {
	mediaType, params, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	mediaType = strings.ToLower(mediaType)

	if strings.HasPrefix(mediaType, "multipart/") {
		boundary := params["boundary"]
		if boundary == "" {
			return false
		}
		mr := multipart.NewReader(body, boundary)
		for {
			part, err := mr.NextPart()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				out.Failures = append(out.Failures, FileFailure{FileName: label, Reason: fmt.Sprintf("damaged MIME part: %v", err)})
				return false
			}
			stop := walkMIMEPart(
				part.Header.Get("Content-Type"),
				part.Header.Get("Content-Transfer-Encoding"),
				part.Header.Get("Content-Disposition"),
				part,
				label,
				depth,
				budget,
				attachmentsFound,
				out,
			)
			_ = part.Close()
			if stop {
				return true
			}
		}
		return false
	}

	// Skip plain human-readable body parts unless a report attachment or attached email container.
	filename := params["name"]
	if cd != "" {
		if _, cdParams, cdErr := mime.ParseMediaType(cd); cdErr == nil && cdParams["filename"] != "" {
			filename = cdParams["filename"]
		}
	}
	isEmailPart := mediaType == "message/rfc822" || hasEmailExtension(filename)
	isReportType := isEmailPart ||
		mediaType == "application/gzip" || mediaType == "application/x-gzip" ||
		mediaType == "application/zip" || mediaType == "application/x-zip-compressed" ||
		mediaType == "text/xml" || mediaType == "application/xml" ||
		hasReportExtension(filename)

	if !isReportType {
		return false
	}

	if *attachmentsFound >= limits.MaxMsgAttachments {
		out.Failures = append(out.Failures, FileFailure{FileName: label, Reason: fmt.Sprintf("email exceeded maximum %d attachments", limits.MaxMsgAttachments)})
		return true
	}

	*attachmentsFound++
	decodedReader := decodeCTE(body, cte)
	data, err := readBoundedReader(decodedReader, limits.MaxUploadFileBytes)
	if err != nil {
		out.Failures = append(out.Failures, FileFailure{FileName: label + " -> " + sanitiseLabel(filename), Reason: err.Error()})
		return false
	}
	if err := budget.consume(int64(len(data))); err != nil {
		out.Failures = append(out.Failures, FileFailure{FileName: label, Reason: err.Error()})
		return true
	}
	partLabel := label
	if filename != "" {
		partLabel = label + " -> " + sanitiseLabel(filename)
	} else if mediaType == "message/rfc822" {
		partLabel = fmt.Sprintf("%s -> attached-%d.eml", label, *attachmentsFound)
	}
	if mediaType == "message/rfc822" && detectFormat(data, partLabel) == "" {
		if depth+1 > limits.MaxContainerNesting {
			out.Failures = append(out.Failures, FileFailure{FileName: partLabel, Reason: fmt.Sprintf("archive nesting exceeded %d levels", limits.MaxContainerNesting)})
			return false
		}
		extractEML(data, partLabel, depth+1, budget, out)
		return false
	}
	extractBytes(data, partLabel, depth+1, budget, out)
	return false
}

// extractMSG reads attachments from classic Outlook .msg (OLE2 / MS-CFB) files in memory using mscfb.
func extractMSG(raw []byte, label string, depth int, budget *fileBudget, out *ExtractOutcome) {
	reader, err := mscfb.New(bytes.NewReader(raw))
	if err != nil {
		out.Failures = append(out.Failures, FileFailure{FileName: label, Reason: fmt.Sprintf("invalid Outlook .msg file: %v", err)})
		return
	}

	type msgAttach struct {
		longName  string
		shortName string
		data      []byte
	}
	attachments := make(map[string]*msgAttach)
	var order []string

	for {
		entry, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			out.Failures = append(out.Failures, FileFailure{FileName: label, Reason: fmt.Sprintf("error reading .msg streams: %v", err)})
			return
		}
		// Find top-level attachment storage __attach_version1.0_#XXXXXXXX in Path.
		attachKey := ""
		for _, seg := range entry.Path {
			if strings.HasPrefix(strings.ToLower(seg), "__attach_version1.0_") {
				attachKey = seg
				break
			}
		}
		if attachKey == "" {
			continue
		}
		att, exists := attachments[attachKey]
		if !exists {
			if len(attachments) >= limits.MaxMsgAttachments {
				out.Failures = append(out.Failures, FileFailure{FileName: label, Reason: fmt.Sprintf(".msg exceeded maximum %d attachments", limits.MaxMsgAttachments)})
				break
			}
			att = &msgAttach{}
			attachments[attachKey] = att
			order = append(order, attachKey)
		}

		nameUpper := strings.ToUpper(entry.Name)
		switch nameUpper {
		case "__SUBSTG1.0_3707001F": // PR_ATTACH_LONG_FILENAME (UTF-16LE)
			if b, rerr := readBoundedReader(entry, 4096); rerr == nil {
				att.longName = decodeUTF16LE(b)
			}
		case "__SUBSTG1.0_3707001E": // PR_ATTACH_LONG_FILENAME (ASCII/ANSI)
			if b, rerr := readBoundedReader(entry, 4096); rerr == nil {
				att.longName = strings.TrimRight(string(b), "\x00")
			}
		case "__SUBSTG1.0_3704001F": // PR_ATTACH_FILENAME (UTF-16LE)
			if b, rerr := readBoundedReader(entry, 4096); rerr == nil {
				att.shortName = decodeUTF16LE(b)
			}
		case "__SUBSTG1.0_3704001E": // PR_ATTACH_FILENAME (ASCII/ANSI)
			if b, rerr := readBoundedReader(entry, 4096); rerr == nil {
				att.shortName = strings.TrimRight(string(b), "\x00")
			}
		case "__SUBSTG1.0_37010102": // PR_ATTACH_DATA_BIN
			b, rerr := readBoundedReader(entry, limits.MaxUploadFileBytes)
			if rerr != nil {
				out.Failures = append(out.Failures, FileFailure{FileName: label + " -> " + attachKey, Reason: rerr.Error()})
				continue
			}
			if berr := budget.consume(int64(len(b))); berr != nil {
				out.Failures = append(out.Failures, FileFailure{FileName: label, Reason: berr.Error()})
				return
			}
			att.data = b
		}
	}

	extracted := 0
	for _, k := range order {
		att := attachments[k]
		if len(att.data) == 0 {
			continue
		}
		fname := att.longName
		if fname == "" {
			fname = att.shortName
		}
		if fname == "" {
			fname = k
		}
		// Only attempt to parse attachments that sniff as supported formats or have report extensions.
		if detectFormat(att.data, fname) == "" {
			continue
		}
		extracted++
		extractBytes(att.data, label+" -> "+sanitiseLabel(fname), depth+1, budget, out)
	}
	if extracted == 0 {
		budget.addEmptyEmail(depth, out, FileFailure{FileName: label, Reason: "Outlook .msg contained no DMARC report attachments"})
	}
}

func readDecompressed(r io.Reader, compressedBytes int64, budget *fileBudget) ([]byte, error) {
	if compressedBytes <= 0 {
		compressedBytes = 1
	}
	var buf bytes.Buffer
	chunk := make([]byte, 32*1024)
	var total int64

	for {
		n, err := r.Read(chunk)
		if n > 0 {
			total += int64(n)
			if total > limits.MaxUnpackedEntryBytes {
				return nil, fmt.Errorf("%w: unpacked entry exceeded %d MiB", ErrLimitExceeded, limits.MaxUnpackedEntryBytes>>20)
			}
			if errB := budget.consume(int64(n)); errB != nil {
				return nil, errB
			}
			if total > limits.MinBytesForRatioCheck && total/compressedBytes > limits.MaxCompressionRatio {
				return nil, fmt.Errorf("%w: compression ratio exceeded %d:1 (possible archive bomb)", ErrLimitExceeded, limits.MaxCompressionRatio)
			}
			buf.Write(chunk[:n])
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("decompression failed: %w", err)
		}
	}
	return buf.Bytes(), nil
}

func readBoundedFile(fp string, maxBytes int64) ([]byte, error) {
	// #nosec G304 -- user-selected report upload file opened read-only under strict byte limit.
	f, err := os.Open(filepath.Clean(fp))
	if err != nil {
		return nil, fmt.Errorf("open file: %w", err)
	}
	defer func() { _ = f.Close() }()
	return readBoundedReader(f, maxBytes)
}

func readBoundedReader(r io.Reader, maxBytes int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: data exceeded %d bytes", ErrLimitExceeded, maxBytes)
	}
	return data, nil
}

func decodeCTE(r io.Reader, cte string) io.Reader {
	switch strings.ToLower(strings.TrimSpace(cte)) {
	case "base64":
		return base64.NewDecoder(base64.StdEncoding, r)
	case "quoted-printable":
		return quotedprintable.NewReader(r)
	default:
		return r
	}
}

func decodeUTF16LE(b []byte) string {
	dec := unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM).NewDecoder()
	out, _, err := transform.Bytes(dec, b)
	if err != nil {
		return strings.TrimRight(string(b), "\x00")
	}
	return strings.TrimRight(string(out), "\x00")
}

func hasEmailExtension(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	return strings.HasSuffix(low, ".eml") || strings.HasSuffix(low, ".msg")
}

func hasReportExtension(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	for _, ext := range []string{".xml", ".xml.gz", ".gz", ".zip"} {
		if strings.HasSuffix(low, ext) {
			return true
		}
	}
	return false
}

func isUnsafeZipName(name string) bool {
	if name == "" {
		return true
	}
	if strings.HasPrefix(name, "/") || strings.HasPrefix(name, "\\") {
		return true
	}
	if len(name) >= 2 && name[1] == ':' {
		return true
	}
	if strings.ContainsRune(name, '\x00') {
		return true
	}
	norm := strings.ReplaceAll(name, "\\", "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func sanitiseLabel(name string) string {
	norm := strings.ReplaceAll(strings.TrimSpace(name), "\\", "/")
	base := path.Base(norm)
	if base == "." || base == "/" || base == "" {
		base = "unnamed"
	}
	return clampRunes(base)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
