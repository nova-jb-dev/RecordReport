package report

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/nova-jb-dev/RecordReport/internal/limits"
	"golang.org/x/text/encoding/ianaindex"
	"golang.org/x/text/encoding/unicode"
	"golang.org/x/text/transform"
)

var (
	// ErrDoctypeRejected is returned whenever an XML document declares a DOCTYPE or ENTITY.
	ErrDoctypeRejected = errors.New("XML DOCTYPE/ENTITY declarations are rejected for security")
	// ErrLimitExceeded is returned when an upload or report violates internal/limits caps.
	ErrLimitExceeded = errors.New("security limit exceeded")
)

type xmlFeedback struct {
	XMLName         xml.Name           `xml:"feedback"`
	Version         string             `xml:"version"`
	ReportMetadata  xmlReportMetadata  `xml:"report_metadata"`
	PolicyPublished xmlPolicyPublished `xml:"policy_published"`
	Records         []xmlRecord        `xml:"record"`
}

type xmlReportMetadata struct {
	OrgName          string       `xml:"org_name"`
	Email            string       `xml:"email"`
	ExtraContactInfo string       `xml:"extra_contact_info"`
	ReportID         string       `xml:"report_id"`
	DateRange        xmlDateRange `xml:"date_range"`
	Errors           []string     `xml:"error"`
	Generator        string       `xml:"generator"`
}

type xmlDateRange struct {
	Begin string `xml:"begin"`
	End   string `xml:"end"`
}

type xmlPolicyPublished struct {
	Domain          string `xml:"domain"`
	DiscoveryMethod string `xml:"discovery_method"`
	ADKIM           string `xml:"adkim"`
	ASPF            string `xml:"aspf"`
	P               string `xml:"p"`
	SP              string `xml:"sp"`
	NP              string `xml:"np"`
	Pct             string `xml:"pct"`
	FO              string `xml:"fo"`
	Testing         string `xml:"testing"`
}

type xmlRecord struct {
	Row         xmlRow         `xml:"row"`
	Identifiers xmlIdentifiers `xml:"identifiers"`
	AuthResults xmlAuthResults `xml:"auth_results"`
}

type xmlRow struct {
	SourceIP        string             `xml:"source_ip"`
	Count           string             `xml:"count"`
	PolicyEvaluated xmlPolicyEvaluated `xml:"policy_evaluated"`
}

type xmlPolicyEvaluated struct {
	Disposition string      `xml:"disposition"`
	DKIM        string      `xml:"dkim"`
	SPF         string      `xml:"spf"`
	Reasons     []xmlReason `xml:"reason"`
}

type xmlReason struct {
	Type    string `xml:"type"`
	Comment string `xml:"comment"`
}

type xmlIdentifiers struct {
	HeaderFrom   string `xml:"header_from"`
	EnvelopeFrom string `xml:"envelope_from"`
	EnvelopeTo   string `xml:"envelope_to"`
}

type xmlAuthResults struct {
	DKIM []xmlAuthDKIM `xml:"dkim"`
	SPF  []xmlAuthSPF  `xml:"spf"`
}

type xmlAuthDKIM struct {
	Domain      string `xml:"domain"`
	Selector    string `xml:"selector"`
	Result      string `xml:"result"`
	HumanResult string `xml:"human_result"`
}

type xmlAuthSPF struct {
	Domain      string `xml:"domain"`
	Scope       string `xml:"scope"`
	Result      string `xml:"result"`
	HumanResult string `xml:"human_result"`
}

// ParseXML validates and parses a single DMARC aggregate report XML payload (RFC 7489 or RFC 9990).
func ParseXML(raw []byte, sourceLabel string) (ParsedReport, error) {
	if int64(len(raw)) > limits.MaxUnpackedEntryBytes {
		return ParsedReport{}, fmt.Errorf("%w: XML report exceeds %d bytes", ErrLimitExceeded, limits.MaxUnpackedEntryBytes)
	}

	utf8Bytes, err := normaliseToUTF8(raw)
	if err != nil {
		return ParsedReport{}, fmt.Errorf("decode XML character set: %w", err)
	}

	// Pre-scan token stream to reject DOCTYPE/ENTITY, enforce max element depth and record count,
	// and detect namespace (RFC 9990 vs RFC 7489).
	ns, err := preScanXML(utf8Bytes)
	if err != nil {
		return ParsedReport{}, err
	}

	dec := xml.NewDecoder(bytes.NewReader(utf8Bytes))
	dec.Entity = map[string]string{} // Never expand custom or external entities.
	dec.CharsetReader = charsetReader

	var fb xmlFeedback
	if err := dec.Decode(&fb); err != nil {
		return ParsedReport{}, fmt.Errorf("parse DMARC XML: %w", err)
	}

	orgName := clampRunes(strings.TrimSpace(fb.ReportMetadata.OrgName))
	reportID := clampRunes(strings.TrimSpace(fb.ReportMetadata.ReportID))
	policyDom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(fb.PolicyPublished.Domain), "."))
	if orgName == "" || reportID == "" || policyDom == "" {
		return ParsedReport{}, errors.New("DMARC report is missing required org_name, report_id, or policy_published.domain")
	}

	beginTS, err := parseTimestamp(fb.ReportMetadata.DateRange.Begin)
	if err != nil {
		return ParsedReport{}, fmt.Errorf("invalid date_range.begin: %w", err)
	}
	endTS, err := parseTimestamp(fb.ReportMetadata.DateRange.End)
	if err != nil {
		return ParsedReport{}, fmt.Errorf("invalid date_range.end: %w", err)
	}
	if endTS < beginTS {
		return ParsedReport{}, errors.New("invalid date_range: end is before begin")
	}

	pubP := normalisePolicyValue(fb.PolicyPublished.P)
	if pubP == "" {
		return ParsedReport{}, fmt.Errorf("invalid or missing policy_published.p %q", fb.PolicyPublished.P)
	}

	var pctPtr *int
	if pctStr := strings.TrimSpace(fb.PolicyPublished.Pct); pctStr != "" {
		if n, err := strconv.Atoi(pctStr); err == nil && n >= 0 && n <= 100 {
			pctPtr = &n
		}
	}

	schemaFmt := "rfc7489"
	if strings.Contains(ns, "dmarc-2.0") ||
		strings.TrimSpace(fb.PolicyPublished.DiscoveryMethod) != "" ||
		strings.TrimSpace(fb.PolicyPublished.NP) != "" ||
		strings.TrimSpace(fb.PolicyPublished.Testing) != "" ||
		strings.TrimSpace(fb.ReportMetadata.Generator) != "" {
		schemaFmt = "rfc9990"
	}

	if len(fb.Records) == 0 {
		return ParsedReport{}, errors.New("DMARC report contains no <record> entries")
	}
	if len(fb.Records) > limits.MaxRowsPerReport {
		return ParsedReport{}, fmt.Errorf("%w: report has %d rows (max %d)", ErrLimitExceeded, len(fb.Records), limits.MaxRowsPerReport)
	}

	var rows []ParsedRow
	for _, r := range fb.Records {
		ipStr := strings.TrimSpace(r.Row.SourceIP)
		if addr, err := netip.ParseAddr(ipStr); err == nil {
			ipStr = addr.Unmap().String()
		} else if ipStr == "" {
			continue
		}

		cnt, err := strconv.ParseInt(strings.TrimSpace(r.Row.Count), 10, 64)
		if err != nil || cnt <= 0 {
			continue
		}

		headerFrom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Identifiers.HeaderFrom), "."))
		if headerFrom == "" {
			headerFrom = policyDom
		}

		disp := strings.ToLower(strings.TrimSpace(r.Row.PolicyEvaluated.Disposition))
		if disp == "" {
			disp = "none"
		}
		if disp == "pass" {
			schemaFmt = "rfc9990"
		}

		evalDKIM := normaliseEval(r.Row.PolicyEvaluated.DKIM)
		evalSPF := normaliseEval(r.Row.PolicyEvaluated.SPF)

		var reasons []OverrideReason
		for _, rsn := range r.Row.PolicyEvaluated.Reasons {
			t := strings.ToLower(strings.TrimSpace(rsn.Type))
			if t == "" {
				continue
			}
			reasons = append(reasons, OverrideReason{
				Type:    clampRunes(t),
				Comment: clampRunes(strings.TrimSpace(rsn.Comment)),
			})
		}

		var dkimAuth []AuthDKIM
		for i, d := range r.AuthResults.DKIM {
			if i >= limits.MaxDKIMResultsPerRow {
				break
			}
			dkimAuth = append(dkimAuth, AuthDKIM{
				Domain:      strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d.Domain), ".")),
				Selector:    strings.ToLower(strings.TrimSpace(d.Selector)),
				Result:      strings.ToLower(strings.TrimSpace(d.Result)),
				HumanResult: clampRunes(strings.TrimSpace(d.HumanResult)),
			})
		}

		var spfAuth []AuthSPF
		for _, s := range r.AuthResults.SPF {
			spfAuth = append(spfAuth, AuthSPF{
				Domain:      strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s.Domain), ".")),
				Scope:       strings.ToLower(strings.TrimSpace(s.Scope)),
				Result:      strings.ToLower(strings.TrimSpace(s.Result)),
				HumanResult: clampRunes(strings.TrimSpace(s.HumanResult)),
			})
		}

		rows = append(rows, ParsedRow{
			SourceIP:        clampRunes(ipStr),
			Count:           cnt,
			Disposition:     disp,
			EvalDKIM:        evalDKIM,
			EvalSPF:         evalSPF,
			OverrideReasons: reasons,
			HeaderFrom:      clampRunes(headerFrom),
			EnvelopeFrom:    clampRunes(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Identifiers.EnvelopeFrom), "."))),
			EnvelopeTo:      clampRunes(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Identifiers.EnvelopeTo), "."))),
			AuthDKIM:        dkimAuth,
			AuthSPF:         spfAuth,
		})
	}
	if len(rows) == 0 {
		return ParsedReport{}, errors.New("DMARC report contained no valid rows with positive counts")
	}

	var errs []string
	for _, e := range fb.ReportMetadata.Errors {
		e = clampRunes(strings.TrimSpace(e))
		if e != "" {
			errs = append(errs, e)
		}
	}

	return ParsedReport{
		SourceLabel:      sourceLabel,
		OrgName:          orgName,
		OrgEmail:         clampRunes(strings.TrimSpace(fb.ReportMetadata.Email)),
		ReportID:         reportID,
		PolicyDomain:     policyDom,
		BeginTS:          beginTS,
		EndTS:            endTS,
		PublishedP:       pubP,
		PublishedSP:      normalisePolicyValue(fb.PolicyPublished.SP),
		PublishedNP:      normalisePolicyValue(fb.PolicyPublished.NP),
		PublishedADKIM:   strings.ToLower(strings.TrimSpace(fb.PolicyPublished.ADKIM)),
		PublishedASPF:    strings.ToLower(strings.TrimSpace(fb.PolicyPublished.ASPF)),
		PublishedTesting: strings.ToLower(strings.TrimSpace(fb.PolicyPublished.Testing)),
		PublishedPct:     pctPtr,
		DiscoveryMethod:  strings.ToLower(strings.TrimSpace(fb.PolicyPublished.DiscoveryMethod)),
		Generator:        clampRunes(strings.TrimSpace(fb.ReportMetadata.Generator)),
		SchemaFormat:     schemaFmt,
		Errors:           errs,
		Rows:             rows,
	}, nil
}

func preScanXML(data []byte) (string, error) {
	// Quick raw check for DOCTYPE/ENTITY before tokenising.
	upperSample := bytes.ToUpper(data)
	if bytes.Contains(upperSample, []byte("<!DOCTYPE")) || bytes.Contains(upperSample, []byte("<!ENTITY")) {
		return "", ErrDoctypeRejected
	}

	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Entity = map[string]string{}
	dec.CharsetReader = charsetReader

	depth := 0
	recordCount := 0
	rootNS := ""
	sawRoot := false

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", fmt.Errorf("malformed XML: %w", err)
		}
		switch t := tok.(type) {
		case xml.Directive:
			up := strings.ToUpper(string(t))
			if strings.Contains(up, "DOCTYPE") || strings.Contains(up, "ENTITY") {
				return "", ErrDoctypeRejected
			}
		case xml.StartElement:
			depth++
			if depth > limits.MaxXMLDepth {
				return "", fmt.Errorf("%w: XML nesting exceeds %d levels", ErrLimitExceeded, limits.MaxXMLDepth)
			}
			if !sawRoot {
				sawRoot = true
				if !strings.EqualFold(t.Name.Local, "feedback") {
					return "", fmt.Errorf("unexpected XML root element <%s> (expected <feedback>)", t.Name.Local)
				}
				rootNS = t.Name.Space
			}
			if strings.EqualFold(t.Name.Local, "record") && depth == 2 {
				recordCount++
				if recordCount > limits.MaxRowsPerReport {
					return "", fmt.Errorf("%w: report exceeds %d rows", ErrLimitExceeded, limits.MaxRowsPerReport)
				}
			}
		case xml.EndElement:
			if depth > 0 {
				depth--
			}
		}
	}
	if !sawRoot {
		return "", errors.New("empty XML document")
	}
	return rootNS, nil
}

func normaliseToUTF8(raw []byte) ([]byte, error) {
	// Handle UTF-16LE / UTF-16BE BOMs cleanly.
	if len(raw) >= 2 && ((raw[0] == 0xFF && raw[1] == 0xFE) || (raw[0] == 0xFE && raw[1] == 0xFF)) {
		dec := unicode.UTF16(unicode.LittleEndian, unicode.UseBOM).NewDecoder()
		out, _, err := transform.Bytes(dec, raw)
		if err != nil {
			return nil, err
		}
		return stripXMLPrologEncoding(bytes.TrimPrefix(out, []byte{0xEF, 0xBB, 0xBF})), nil
	}
	// Strip UTF-8 BOM.
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})

	// If valid UTF-8 with no conflicting encoding declaration, return as-is.
	encName := sniffXMLEncoding(raw)
	if encName != "" && !strings.EqualFold(encName, "utf-8") && !strings.EqualFold(encName, "utf8") && !strings.EqualFold(encName, "us-ascii") && !strings.EqualFold(encName, "ascii") {
		enc, err := ianaindex.MIME.Encoding(encName)
		if err != nil || enc == nil {
			enc, err = ianaindex.IANA.Encoding(encName)
		}
		if err != nil || enc == nil {
			return nil, fmt.Errorf("unsupported XML charset %q", encName)
		}
		out, _, err := transform.Bytes(enc.NewDecoder(), raw)
		if err != nil {
			return nil, err
		}
		return stripXMLPrologEncoding(out), nil
	}

	// If invalid UTF-8 without explicit charset (common mis-encoded Windows-1252 / ISO-8859-1 report),
	// transcode from Windows-1252 gracefully.
	if !utf8.Valid(raw) {
		enc, err := ianaindex.IANA.Encoding("windows-1252")
		if err == nil && enc != nil {
			if out, _, terr := transform.Bytes(enc.NewDecoder(), raw); terr == nil {
				return stripXMLPrologEncoding(out), nil
			}
		}
	}
	return raw, nil
}

func sniffXMLEncoding(raw []byte) string {
	headLen := len(raw)
	if headLen > 256 {
		headLen = 256
	}
	head := string(raw[:headLen])
	start := strings.Index(head, "<?xml")
	if start < 0 {
		return ""
	}
	end := strings.Index(head[start:], "?>")
	if end < 0 {
		return ""
	}
	prolog := head[start : start+end]
	low := strings.ToLower(prolog)
	idx := strings.Index(low, "encoding")
	if idx < 0 {
		return ""
	}
	rest := strings.TrimSpace(prolog[idx+len("encoding"):])
	if !strings.HasPrefix(rest, "=") {
		return ""
	}
	rest = strings.TrimSpace(rest[1:])
	if len(rest) < 2 {
		return ""
	}
	quote := rest[0]
	if quote != '"' && quote != '\'' {
		return ""
	}
	closeIdx := strings.IndexByte(rest[1:], quote)
	if closeIdx < 0 {
		return ""
	}
	return strings.TrimSpace(rest[1 : 1+closeIdx])
}

func stripXMLPrologEncoding(utf8XML []byte) []byte {
	// Replace non-UTF-8 encoding declaration with UTF-8 so encoding/xml does not re-decode.
	headLen := len(utf8XML)
	if headLen > 256 {
		headLen = 256
	}
	head := string(utf8XML[:headLen])
	start := strings.Index(head, "<?xml")
	if start < 0 {
		return utf8XML
	}
	end := strings.Index(head[start:], "?>")
	if end < 0 {
		return utf8XML
	}
	var b bytes.Buffer
	b.Write(utf8XML[:start])
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>`)
	b.Write(utf8XML[start+end+2:])
	return b.Bytes()
}

func charsetReader(charset string, input io.Reader) (io.Reader, error) {
	if strings.EqualFold(charset, "utf-8") || strings.EqualFold(charset, "utf8") || strings.EqualFold(charset, "us-ascii") {
		return input, nil
	}
	enc, err := ianaindex.MIME.Encoding(charset)
	if err != nil || enc == nil {
		enc, err = ianaindex.IANA.Encoding(charset)
	}
	if err != nil || enc == nil {
		return nil, fmt.Errorf("unsupported charset %q", charset)
	}
	return transform.NewReader(input, enc.NewDecoder()), nil
}

func parseTimestamp(s string) (int64, error) {
	s = strings.TrimSpace(s)
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v <= 0 {
		return 0, fmt.Errorf("invalid unix timestamp %q", s)
	}
	return v, nil
}

func normalisePolicyValue(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "none":
		return "none"
	case "quarantine":
		return "quarantine"
	case "reject":
		return "reject"
	default:
		return ""
	}
}

func normaliseEval(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "pass":
		return "pass"
	default:
		return "fail"
	}
}

func clampRunes(s string) string {
	if utf8.RuneCountInString(s) <= limits.MaxTextFieldRunes {
		return s
	}
	runes := []rune(s)
	return string(runes[:limits.MaxTextFieldRunes])
}
