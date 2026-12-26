// Package dkim evaluates DKIM public key DNS records according to RFC 6376 and Microsoft 365 rules.
package dkim

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/nova-jb-dev/RecordReport/internal/dnsx"
)

// PublishNotSigningNote is the required plain-English reminder that DNS does not prove active signing.
const PublishNotSigningNote = "DNS shows DKIM is published, not that mail is being signed. Reports show that."

var (
	msLegacyCNAME = regexp.MustCompile(`^selector[12]-[a-z0-9-]+\._domainkey\.[a-z0-9-]+\.onmicrosoft\.com$`)
	msNewCNAME    = regexp.MustCompile(`^selector[12]-[a-z0-9-]+\._domainkey\.[a-z0-9-]+\.[a-z]-v1\.dkim\.mail\.microsoft$`)
)

// Finding represents one DKIM finding.
type Finding struct {
	Level      string // fail, warn, note
	Code       string
	Message    string
	ActionHint string
}

// SelectorResult holds the lookup and key-validation result for one selector.
type SelectorResult struct {
	Selector         string   `json:"selector"`
	QueryName        string   `json:"queryName"`
	Found            bool     `json:"found"`
	ValidKey         bool     `json:"validKey"`
	Revoked          bool     `json:"revoked,omitempty"`
	KeyType          string   `json:"keyType,omitempty"`
	KeyBits          int      `json:"keyBits,omitempty"`
	CNAMEChain       []string `json:"cnameChain,omitempty"`
	MicrosoftCNAME   bool     `json:"microsoftCname,omitempty"`
	MicrosoftFormat  string   `json:"microsoftFormat,omitempty"` // "legacy" or "new"
	RawRecord        string   `json:"rawRecord,omitempty"`
	Error            string   `json:"error,omitempty"`
	TransientOutcome string   `json:"transientOutcome,omitempty"`
}

// Result is the aggregated DKIM check result for a domain.
type Result struct {
	Status            string // ok, fail, off, err, still_updating
	Route             dnsx.Route
	CachedWarning     bool
	SingleNSWarning   bool
	SingleNSDetail    string
	Selectors         []SelectorResult
	HasMicrosoftCNAME bool
	Findings          []Finding
	DetailNote        string
	ErrorDetail       string
}

// Options configures DKIM checking for a domain.
type Options struct {
	IsParked       bool
	ExtraSelectors []string // User-added and report-discovered selectors
	M365MX         bool
	M365Override   *bool
	CloudflareMX   bool
}

// Check verifies selector1, selector2, and any extra selectors for fqdn.
func Check(ctx context.Context, resolver dnsx.Resolver, fqdn string, opts Options) Result {
	fqdn = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(fqdn), "."))
	if opts.IsParked {
		return Result{
			Status: "off",
			Findings: []Finding{{
				Level:   "note",
				Code:    "dkim_parked",
				Message: "Marked as parked: it sends no email, so DKIM is not needed.",
			}},
		}
	}

	selectors := buildSelectorList(opts.ExtraSelectors, opts.CloudflareMX)
	res := Result{
		DetailNote: PublishNotSigningNote,
	}

	validCount := 0
	msValidCount := 0
	msCNAMEWithoutKey := false
	revokedCount := 0
	transientErrors := 0
	stillUpdatingCount := 0
	var shortRSA []SelectorResult

	recordDNSProps := func(dnsRes dnsx.Result) {
		if res.Route == "" || dnsRes.CachedWarning {
			res.Route = dnsRes.Route
		}
		if dnsRes.CachedWarning {
			res.CachedWarning = true
		}
		if dnsRes.SingleNSWarning && !res.SingleNSWarning {
			res.SingleNSWarning = true
			res.SingleNSDetail = dnsRes.SingleNSDetail
		}
	}

	// K6: Probe one random selector name to detect DKIM wildcards (e.g. *._domainkey TXT "v=DKIM1; p=").
	hasWildcard := false
	var wildcardProbe dnsx.Result
	if probeSel := randomProbeSelector(); probeSel != "" {
		probeQName := probeSel + "._domainkey." + fqdn
		wildcardProbe = resolver.QueryOwn(ctx, probeQName, dnsx.TypeTXT)
		recordDNSProps(wildcardProbe)
		switch wildcardProbe.Outcome {
		case dnsx.OutcomeTempError:
			transientErrors++
			res.ErrorDetail = wildcardProbe.Detail
		case dnsx.OutcomeStillUpdating:
			stillUpdatingCount++
			res.ErrorDetail = wildcardProbe.Detail
		case dnsx.OutcomeOK:
			if len(wildcardProbe.TXTs) > 0 {
				hasWildcard = true
			}
		}
	}

	for _, sel := range selectors {
		qname := sel + "._domainkey." + fqdn
		dnsRes := resolver.QueryOwn(ctx, qname, dnsx.TypeTXT)
		recordDNSProps(dnsRes)

		sr := SelectorResult{
			Selector:   sel,
			QueryName:  qname,
			CNAMEChain: dnsRes.CNAMEs,
		}
		for _, cn := range dnsRes.CNAMEs {
			if ok, format := MatchMicrosoftCNAME(cn, sel); ok {
				sr.MicrosoftCNAME = true
				sr.MicrosoftFormat = format
				res.HasMicrosoftCNAME = true
				break
			}
		}

		switch dnsRes.Outcome {
		case dnsx.OutcomeTempError:
			transientErrors++
			sr.TransientOutcome = string(dnsRes.Outcome)
			sr.Error = dnsRes.Detail
			res.ErrorDetail = dnsRes.Detail
		case dnsx.OutcomeStillUpdating:
			stillUpdatingCount++
			sr.TransientOutcome = string(dnsRes.Outcome)
			sr.Error = dnsRes.Detail
			res.ErrorDetail = dnsRes.Detail
		case dnsx.OutcomeNXDOMAIN, dnsx.OutcomeNODATA:
			if sr.MicrosoftCNAME {
				msCNAMEWithoutKey = true
			}
		case dnsx.OutcomeOK:
			if hasWildcard && sameWildcardAnswer(dnsRes, wildcardProbe) {
				// Selector returned the exact wildcard response: ignore it.
				break
			}
			for _, txt := range dnsRes.TXTs {
				parsed, ok := parseDKIMKey(txt)
				if !ok {
					continue
				}
				sr.Found = true
				sr.RawRecord = txt
				sr.KeyType = parsed.keyType
				sr.KeyBits = parsed.keyBits
				sr.Revoked = parsed.revoked
				sr.ValidKey = parsed.valid
				sr.Error = parsed.errMsg
				break
			}
			if sr.ValidKey {
				validCount++
				if sel == "selector1" || sel == "selector2" {
					msValidCount++
				}
				if sr.KeyType == "rsa" && sr.KeyBits > 0 && sr.KeyBits < 2048 {
					shortRSA = append(shortRSA, sr)
				}
			} else if sr.Revoked {
				revokedCount++
			} else if sr.MicrosoftCNAME {
				msCNAMEWithoutKey = true
			}
		}

		res.Selectors = append(res.Selectors, sr)
	}

	usesM365 := opts.M365MX || res.HasMicrosoftCNAME
	if opts.M365Override != nil {
		usesM365 = *opts.M365Override
	}

	if hasWildcard {
		res.Findings = append(res.Findings, Finding{
			Level:   "note",
			Code:    "dkim_wildcard",
			Message: "This domain has a DKIM wildcard, so unknown selectors look revoked. That is fine.",
		})
	}

	if validCount == 0 {
		if stillUpdatingCount > 0 {
			res.Status = "still_updating"
			return res
		}
		if transientErrors > 0 {
			res.Status = "err"
			return res
		}
		res.Status = "fail"
		switch {
		case msCNAMEWithoutKey:
			res.Findings = append(res.Findings, Finding{
				Level:      "fail",
				Code:       "dkim_m365_not_enabled",
				Message:    "Microsoft 365 DKIM CNAME records are published, but no public key is behind them yet.",
				ActionHint: "DKIM probably still needs switching on in Microsoft Defender.",
			})
		case revokedCount > 0:
			hint := "Publish a valid DKIM key."
			if usesM365 {
				hint = "Publish a valid DKIM key or copy the CNAME values from Microsoft Defender."
			}
			res.Findings = append(res.Findings, Finding{
				Level:      "fail",
				Code:       "dkim_revoked",
				Message:    "DKIM selector found, but its public key is empty (revoked).",
				ActionHint: hint,
			})
		default:
			if usesM365 {
				res.Findings = append(res.Findings, Finding{
					Level:      "fail",
					Code:       "dkim_missing",
					Message:    "No DKIM record found at selector1, selector2, or any saved selectors. DNS cannot list selectors automatically.",
					ActionHint: "Copy the two exact CNAME values from Microsoft Defender (or add your sender's custom selector).",
				})
			} else {
				res.Findings = append(res.Findings, Finding{
					Level:   "fail",
					Code:    "dkim_missing",
					Message: "No DKIM key found at the selectors checked. Add the selector your mail service uses.",
				})
			}
		}
		return res
	}

	res.Status = "ok"

	// Note if only one of the two Microsoft selectors has a key.
	if msValidCount == 1 && (res.HasMicrosoftCNAME || hasSelector(res.Selectors, "selector1", "selector2")) {
		bothCNAMEs := hasM365CNAME(res.Selectors, "selector1") && hasM365CNAME(res.Selectors, "selector2")
		if bothCNAMEs {
			res.Findings = append(res.Findings, Finding{
				Level:   "note",
				Code:    "dkim_single_ms_selector",
				Message: "The other selector has no key yet. This is normal until the first key rotation.",
			})
		} else {
			res.Findings = append(res.Findings, Finding{
				Level:      "note",
				Code:       "dkim_single_ms_selector",
				Message:    "Only one of the two Microsoft selectors (selector1 / selector2) has a valid key.",
				ActionHint: "Publish both selector1 and selector2 CNAME records from Microsoft Defender so key rotation works.",
			})
		}
	}

	for _, sr := range shortRSA {
		hint := "Rotate to a 2048-bit key when practical."
		if sr.MicrosoftCNAME || ((sr.Selector == "selector1" || sr.Selector == "selector2") && usesM365) {
			hint = fmt.Sprintf(
				"It can be rotated to 2048-bit in Exchange Online PowerShell with: Rotate-DkimSigningConfig -KeySize 2048 -Identity %s. It upgrades only the inactive selector, so run it again after that rotation takes effect to upgrade the other one.",
				fqdn,
			)
		}
		res.Findings = append(res.Findings, Finding{
			Level:      "note",
			Code:       "dkim_short_rsa",
			Message:    fmt.Sprintf("DKIM selector %s uses a %d-bit RSA key (shorter than 2048 bits).", sr.Selector, sr.KeyBits),
			ActionHint: hint,
		})
	}

	return res
}

// MatchMicrosoftCNAME checks both legacy .onmicrosoft.com and new .dkim.mail.microsoft CNAME shapes
// and verifies that the target prefix matches the selector (selector1 or selector2).
func MatchMicrosoftCNAME(target, selector string) (bool, string) {
	t := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(target), "."))
	sel := strings.ToLower(strings.TrimSpace(selector))
	if sel != "selector1" && sel != "selector2" {
		return false, ""
	}
	if !strings.HasPrefix(t, sel+"-") {
		return false, ""
	}
	if msLegacyCNAME.MatchString(t) {
		return true, "legacy"
	}
	if msNewCNAME.MatchString(t) {
		return true, "new"
	}
	return false, ""
}

func randomProbeSelector() string {
	var buf [6]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "rrprobe-wildcard"
	}
	return "rrprobe-" + hex.EncodeToString(buf[:])
}

func sameWildcardAnswer(a, b dnsx.Result) bool {
	if len(a.TXTs) == 0 || len(a.TXTs) != len(b.TXTs) || len(a.CNAMEs) != len(b.CNAMEs) {
		return false
	}
	aTXTs := append([]string(nil), a.TXTs...)
	bTXTs := append([]string(nil), b.TXTs...)
	sort.Strings(aTXTs)
	sort.Strings(bTXTs)
	for i := range aTXTs {
		if strings.TrimSpace(aTXTs[i]) != strings.TrimSpace(bTXTs[i]) {
			return false
		}
	}
	for i := range a.CNAMEs {
		if !strings.EqualFold(strings.TrimSuffix(a.CNAMEs[i], "."), strings.TrimSuffix(b.CNAMEs[i], ".")) {
			return false
		}
	}
	return true
}

func buildSelectorList(extra []string, cloudflareMX bool) []string {
	out := []string{"selector1", "selector2"}
	seen := map[string]struct{}{
		"selector1": {},
		"selector2": {},
	}
	if cloudflareMX {
		out = append(out, "cf2024-1")
		seen["cf2024-1"] = struct{}{}
	}
	for _, s := range extra {
		clean := strings.ToLower(strings.TrimSpace(s))
		if clean == "" {
			continue
		}
		if _, ok := seen[clean]; !ok {
			seen[clean] = struct{}{}
			out = append(out, clean)
		}
	}
	return out
}

func hasSelector(results []SelectorResult, names ...string) bool {
	for _, r := range results {
		if !r.ValidKey {
			continue
		}
		for _, n := range names {
			if r.Selector == n {
				return true
			}
		}
	}
	return false
}

func hasM365CNAME(results []SelectorResult, name string) bool {
	for _, r := range results {
		if r.Selector == name && r.MicrosoftCNAME {
			return true
		}
	}
	return false
}

type parsedKey struct {
	valid   bool
	revoked bool
	keyType string
	keyBits int
	errMsg  string
}

func parseDKIMKey(txt string) (parsedKey, bool) {
	tags := make(map[string]string)
	hasP := false
	for _, part := range strings.Split(txt, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		tags[key] = val
		if key == "p" {
			hasP = true
		}
	}
	if v, ok := tags["v"]; ok && !strings.EqualFold(v, "DKIM1") {
		return parsedKey{}, false
	}
	if !hasP {
		return parsedKey{}, false
	}

	ktype := strings.ToLower(tags["k"])
	if ktype == "" {
		ktype = "rsa"
	}
	pVal := strings.Join(strings.Fields(tags["p"]), "")
	if pVal == "" {
		return parsedKey{valid: false, revoked: true, keyType: ktype, errMsg: "public key is empty (revoked)"}, true
	}

	der, err := base64.StdEncoding.DecodeString(pVal)
	if err != nil {
		return parsedKey{valid: false, keyType: ktype, errMsg: "invalid base64 public key"}, true
	}

	switch ktype {
	case "rsa":
		pub, err := x509.ParsePKIXPublicKey(der)
		if err == nil {
			if rsaPub, ok := pub.(*rsa.PublicKey); ok {
				return parsedKey{valid: true, keyType: "rsa", keyBits: rsaPub.N.BitLen()}, true
			}
		}
		if rsaPub, err2 := x509.ParsePKCS1PublicKey(der); err2 == nil {
			return parsedKey{valid: true, keyType: "rsa", keyBits: rsaPub.N.BitLen()}, true
		}
		return parsedKey{valid: false, keyType: "rsa", errMsg: "invalid RSA public key"}, true
	case "ed25519":
		if len(der) == ed25519.PublicKeySize {
			return parsedKey{valid: true, keyType: "ed25519", keyBits: 256}, true
		}
		if pub, err := x509.ParsePKIXPublicKey(der); err == nil {
			if _, ok := pub.(ed25519.PublicKey); ok {
				return parsedKey{valid: true, keyType: "ed25519", keyBits: 256}, true
			}
		}
		return parsedKey{valid: false, keyType: "ed25519", errMsg: "invalid Ed25519 public key"}, true
	default:
		return parsedKey{valid: false, keyType: ktype, errMsg: fmt.Sprintf("unsupported key type %q", ktype)}, true
	}
}
