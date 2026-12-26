// Package spf evaluates SPF records according to RFC 7208 and RecordReport check rules.
package spf

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/nova-jb-dev/RecordReport/internal/dnsx"
	"github.com/nova-jb-dev/RecordReport/internal/limits"
)

// NeutralAllPolicyNote is the neutral informational sentence shown in SPF details (Section A) for Microsoft 365 domains.
const NeutralAllPolicyNote = "Microsoft recommends ending SPF with -all, while RFC 9989 section 7.1 notes that -all can cause mail servers to reject forwarded mail before DKIM and DMARC are checked; both ~all and -all are accepted here."

// NonM365AllPolicyNote is the neutral informational sentence shown in SPF details for non-Microsoft 365 domains.
const NonM365AllPolicyNote = "RFC 9989 section 7.1 notes that -all can cause mail servers to reject forwarded mail before DKIM and DMARC are checked; both ~all and -all are accepted here."

// DetailNoteForDomain returns the contextual SPF policy note for Microsoft 365 or other domains.
func DetailNoteForDomain(usesM365 bool) string {
	if usesM365 {
		return NeutralAllPolicyNote
	}
	return NonM365AllPolicyNote
}

// Finding represents one SPF check finding.
type Finding struct {
	Level      string // fail, warn, note
	Code       string
	Message    string
	ActionHint string
}

// TreeNode represents a domain's SPF record and nested include/redirect lookups.
type TreeNode struct {
	Domain   string      `json:"domain"`
	Record   string      `json:"record,omitempty"`
	Lookups  int         `json:"lookups"`
	Void     bool        `json:"void,omitempty"`
	Loop     bool        `json:"loop,omitempty"`
	Macro    bool        `json:"macro,omitempty"`
	Error    string      `json:"error,omitempty"`
	Children []*TreeNode `json:"children,omitempty"`
}

// Result is the evaluated SPF check outcome.
type Result struct {
	Status                string // ok, warn, fail, err, still_updating
	Route                 dnsx.Route
	CachedWarning         bool
	SingleNSWarning       bool
	SingleNSDetail        string
	RawRecords            []string
	LookupCount           int
	VoidCount             int
	Tree                  *TreeNode
	AllMechanism          string // "-all", "~all", "?all", "+all", ""
	HasRedirect           bool
	HasPTR                bool
	HasOutlookInclude     bool
	MacroStoppedFullCount bool
	IncompleteCount       bool
	FailedIncludes        []string
	MergedSuggestion      string
	DetailNote            string
	Findings              []Finding
	ErrorDetail           string
}

// Options controls contextual SPF checks for a domain.
type Options struct {
	UsesM365 bool
	IsParked bool
}

// Check looks up and evaluates SPF for fqdn.
func Check(ctx context.Context, resolver dnsx.Resolver, fqdn string, opts Options) Result {
	fqdn = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(fqdn), "."))
	res := Result{
		DetailNote: DetailNoteForDomain(opts.UsesM365),
	}

	dnsRes := resolver.QueryOwn(ctx, fqdn, dnsx.TypeTXT)
	res.Route = dnsRes.Route
	res.CachedWarning = dnsRes.CachedWarning
	res.SingleNSWarning = dnsRes.SingleNSWarning
	res.SingleNSDetail = dnsRes.SingleNSDetail

	switch dnsRes.Outcome {
	case dnsx.OutcomeTempError:
		res.Status = "err"
		res.ErrorDetail = dnsRes.Detail
		return res
	case dnsx.OutcomeStillUpdating:
		res.Status = "still_updating"
		res.ErrorDetail = dnsRes.Detail
		return res
	}

	var spfRecs []string
	for _, txt := range dnsRes.TXTs {
		if isSPFRecord(txt) {
			spfRecs = append(spfRecs, strings.TrimSpace(txt))
		}
	}
	res.RawRecords = spfRecs

	validateCandidate := func(cand string) (string, Result, bool) {
		if cand == "" {
			return "", Result{}, false
		}
		candRes := evaluateSingleRecord(ctx, resolver, fqdn, cand, opts)
		if candRes.Status == "fail" {
			return "", candRes, false
		}
		return cand, candRes, true
	}

	if len(spfRecs) == 0 {
		res.Status = "fail"
		hint := "Publish one SPF TXT record at the domain apex."
		if opts.IsParked {
			hint = "Publish v=spf1 -all as a TXT record for this parked domain."
			if cand, _, ok := validateCandidate("v=spf1 -all"); ok {
				res.MergedSuggestion = cand
			}
		} else if opts.UsesM365 {
			hint = "Publish v=spf1 include:spf.protection.outlook.com -all (or ~all)."
			if cand, _, ok := validateCandidate("v=spf1 include:spf.protection.outlook.com -all"); ok {
				res.MergedSuggestion = cand
			}
		}
		res.Findings = append(res.Findings, Finding{
			Level:      "fail",
			Code:       "spf_missing",
			Message:    "No SPF record found.",
			ActionHint: hint,
		})
		return res
	}

	if len(spfRecs) > 1 {
		res.Status = "fail"
		res.Findings = append(res.Findings, Finding{
			Level:      "fail",
			Code:       "spf_multiple",
			Message:    fmt.Sprintf("%d SPF records found. Only one is allowed, so receivers treat SPF as broken.", len(spfRecs)),
			ActionHint: "Delete the extra SPF records and publish a single merged SPF record.",
		})
		cand := SuggestMergedSPF(spfRecs, opts.UsesM365, opts.IsParked)
		if valid, _, ok := validateCandidate(cand); ok {
			res.MergedSuggestion = valid
		} else if cand != "" {
			_, candRes, _ := validateCandidate(cand)
			for _, f := range candRes.Findings {
				if f.Level == "fail" {
					res.Findings = append(res.Findings, f)
				}
			}
		}
		return res
	}

	single := evaluateSingleRecord(ctx, resolver, fqdn, spfRecs[0], opts)
	single.Route = res.Route
	single.CachedWarning = res.CachedWarning
	single.SingleNSWarning = res.SingleNSWarning
	single.SingleNSDetail = res.SingleNSDetail
	single.RawRecords = res.RawRecords
	single.DetailNote = res.DetailNote
	if single.Status == "fail" && (opts.IsParked || opts.UsesM365) {
		cand := SuggestMergedSPF(spfRecs, opts.UsesM365, opts.IsParked)
		if valid, _, ok := validateCandidate(cand); ok {
			single.MergedSuggestion = valid
		}
	}
	return single
}

func evaluateSingleRecord(ctx context.Context, resolver dnsx.Resolver, fqdn, record string, opts Options) Result {
	res := Result{
		DetailNote: DetailNoteForDomain(opts.UsesM365),
	}
	eval := &evaluator{
		ctx:      ctx,
		resolver: resolver,
		res:      &res,
	}
	root := eval.walk(fqdn, record, 0, map[string]bool{fqdn: true}, true)
	res.Tree = root

	// Evaluate findings on parsed root record.
	hasFail := eval.syntaxFailed || eval.loopFound

	if res.AllMechanism == "+all" {
		hasFail = true
		res.Findings = append(res.Findings, Finding{
			Level:      "fail",
			Code:       "spf_plus_all",
			Message:    "SPF ends with +all, which allows any server on the internet to send as this domain.",
			ActionHint: "Replace +all with -all or ~all.",
		})
	}

	if res.LookupCount > limits.MaxSPFLookupsAllowed {
		hasFail = true
		res.Findings = append(res.Findings, Finding{
			Level:      "fail",
			Code:       "spf_too_many_lookups",
			Message:    fmt.Sprintf("SPF uses %d DNS lookups (maximum allowed is %d).", res.LookupCount, limits.MaxSPFLookupsAllowed),
			ActionHint: "Remove unused include entries so total lookups stay at 10 or fewer.",
		})
	} else if res.LookupCount >= 9 {
		res.Findings = append(res.Findings, Finding{
			Level:      "warn",
			Code:       "spf_near_lookup_limit",
			Message:    fmt.Sprintf("SPF uses %d of %d allowed DNS lookups.", res.LookupCount, limits.MaxSPFLookupsAllowed),
			ActionHint: "Trim unused includes so a future sender does not break SPF.",
		})
	}

	if res.VoidCount > limits.MaxSPFVoidLookupsWarn {
		res.Findings = append(res.Findings, Finding{
			Level:      "warn",
			Code:       "spf_void_lookups",
			Message:    fmt.Sprintf("SPF caused %d void DNS lookups (RFC 7208 recommends at most %d).", res.VoidCount, limits.MaxSPFVoidLookupsWarn),
			ActionHint: "Remove broken or non-existent include/a/mx targets.",
		})
	}

	if res.AllMechanism == "?all" {
		res.Findings = append(res.Findings, Finding{
			Level:      "warn",
			Code:       "spf_neutral_all",
			Message:    "SPF ends with ?all (neutral), which gives no protection against unauthorised senders.",
			ActionHint: "Change ?all to -all or ~all.",
		})
	} else if res.AllMechanism == "" && !res.HasRedirect {
		res.Findings = append(res.Findings, Finding{
			Level:      "warn",
			Code:       "spf_no_all",
			Message:    "SPF has no all mechanism and no redirect modifier.",
			ActionHint: "Add -all or ~all at the end of the SPF record.",
		})
	}

	if res.HasPTR {
		res.Findings = append(res.Findings, Finding{
			Level:      "warn",
			Code:       "spf_ptr",
			Message:    "SPF uses the deprecated ptr mechanism, which is slow and unreliable.",
			ActionHint: "Replace ptr with ip4, ip6, a, mx, or include mechanisms.",
		})
	}

	if opts.IsParked {
		if !isExactParkedSPF(record) {
			hasFail = true
			res.Findings = append(res.Findings, Finding{
				Level:      "fail",
				Code:       "spf_parked_not_strict",
				Message:    "Parked domain SPF must be exactly v=spf1 -all.",
				ActionHint: "Replace the SPF record with v=spf1 -all.",
			})
		}
	} else if opts.UsesM365 && !res.HasOutlookInclude {
		res.Findings = append(res.Findings, Finding{
			Level:      "warn",
			Code:       "spf_missing_m365",
			Message:    "This domain appears to use Microsoft 365, but include:spf.protection.outlook.com is missing from SPF.",
			ActionHint: "Add include:spf.protection.outlook.com to the SPF record, or update the Microsoft 365 setting if it does not send through Microsoft 365.",
		})
	}

	if res.MacroStoppedFullCount {
		res.Findings = append(res.Findings, Finding{
			Level:      "note",
			Code:       "spf_macro_present",
			Message:    "SPF contains a macro (such as %{...}), which RecordReport does not evaluate, so the DNS lookup count may be higher in practice.",
			ActionHint: "Check the macro target manually if you are close to the 10-lookup limit.",
		})
	}

	// Per Section A: accept both ~all and -all on active domains with NO note.

	switch {
	case hasFail:
		res.Status = "fail"
	case hasWarn(res.Findings):
		res.Status = "warn"
	default:
		res.Status = "ok"
	}
	return res
}

type evaluator struct {
	ctx          context.Context
	resolver     dnsx.Resolver
	res          *Result
	syntaxFailed bool
	loopFound    bool
}

func (e *evaluator) walk(curDomain, record string, depth int, stack map[string]bool, isRoot bool) *TreeNode {
	node := &TreeNode{
		Domain: curDomain,
		Record: record,
	}
	if depth > limits.MaxSPFRecursionDepth {
		e.loopFound = true
		node.Loop = true
		node.Error = "maximum include depth exceeded"
		e.res.Findings = append(e.res.Findings, Finding{
			Level:      "fail",
			Code:       "spf_depth",
			Message:    "SPF include chain exceeded maximum recursion depth.",
			ActionHint: "Simplify nested SPF includes.",
		})
		return node
	}

	fields := strings.Fields(record)
	if len(fields) == 0 || !strings.EqualFold(fields[0], "v=spf1") {
		e.syntaxFailed = true
		node.Error = "invalid SPF version prefix"
		e.res.Findings = append(e.res.Findings, Finding{
			Level:      "fail",
			Code:       "spf_syntax",
			Message:    fmt.Sprintf("Invalid SPF record on %s: must start with v=spf1.", curDomain),
			ActionHint: "Fix the SPF record syntax.",
		})
		return node
	}

	var redirectTarget string
	seenRedirect := false
	seenExp := false

	for _, term := range fields[1:] {
		if hasMacro(term) {
			e.res.MacroStoppedFullCount = true
			node.Macro = true
			// Still count the mechanism itself toward lookup count if it's a DNS-querying mechanism.
			if isLookupTerm(term) {
				e.res.LookupCount++
				node.Lookups++
			}
			continue
		}

		// Modifiers contain '=' (redirect=, exp=).
		if eqIdx := strings.IndexByte(term, '='); eqIdx > 0 {
			name := strings.ToLower(term[:eqIdx])
			val := strings.TrimSuffix(strings.ToLower(term[eqIdx+1:]), ".")
			switch name {
			case "redirect":
				if seenRedirect || val == "" || !isValidSPFTermDomain(val) {
					e.syntaxFailed = true
					e.res.Findings = append(e.res.Findings, Finding{
						Level:      "fail",
						Code:       "spf_syntax",
						Message:    fmt.Sprintf("Invalid redirect modifier %q in SPF for %s.", term, curDomain),
						ActionHint: "Fix or remove the duplicate/malformed redirect modifier.",
					})
					return node
				}
				seenRedirect = true
				redirectTarget = val
				if isRoot {
					e.res.HasRedirect = true
				}
			case "exp":
				if seenExp || val == "" {
					e.syntaxFailed = true
					e.res.Findings = append(e.res.Findings, Finding{
						Level:      "fail",
						Code:       "spf_syntax",
						Message:    fmt.Sprintf("Invalid exp modifier %q in SPF for %s.", term, curDomain),
						ActionHint: "Fix or remove the malformed exp modifier.",
					})
					return node
				}
				seenExp = true
			default:
				// RFC 7208 §6: unknown modifiers with valid name syntax are ignored.
				if !isValidModifierName(name) {
					e.syntaxFailed = true
					e.res.Findings = append(e.res.Findings, Finding{
						Level:      "fail",
						Code:       "spf_syntax",
						Message:    fmt.Sprintf("Invalid SPF term %q on %s.", term, curDomain),
						ActionHint: "Fix the SPF syntax error.",
					})
					return node
				}
			}
			continue
		}

		qual := "+"
		body := term
		if len(body) > 0 && strings.ContainsRune("+-~?", rune(body[0])) {
			qual = body[:1]
			body = body[1:]
		}

		mech := strings.ToLower(body)
		arg := ""
		if colon := strings.IndexByte(body, ':'); colon >= 0 {
			mech = strings.ToLower(body[:colon])
			arg = body[colon+1:]
		} else if slash := strings.IndexByte(body, '/'); slash >= 0 {
			mech = strings.ToLower(body[:slash])
			arg = body[slash:]
		}

		switch mech {
		case "all":
			if arg != "" {
				e.addSyntaxError(curDomain, term)
				return node
			}
			if isRoot && e.res.AllMechanism == "" {
				e.res.AllMechanism = qual + "all"
			}
		case "ip4":
			if !validIPArg(arg, true) {
				e.addSyntaxError(curDomain, term)
				return node
			}
		case "ip6":
			if !validIPArg(arg, false) {
				e.addSyntaxError(curDomain, term)
				return node
			}
		case "include":
			target := strings.ToLower(strings.TrimSuffix(arg, "."))
			if target == "" || !isValidSPFTermDomain(target) {
				e.addSyntaxError(curDomain, term)
				return node
			}
			if target == "spf.protection.outlook.com" {
				e.res.HasOutlookInclude = true
			}
			e.res.LookupCount++
			node.Lookups++
			if stack[target] {
				e.loopFound = true
				child := &TreeNode{Domain: target, Loop: true, Error: "include loop"}
				node.Children = append(node.Children, child)
				e.res.Findings = append(e.res.Findings, Finding{
					Level:      "fail",
					Code:       "spf_loop",
					Message:    fmt.Sprintf("SPF include loop detected at %s.", target),
					ActionHint: "Remove the circular include from the SPF record.",
				})
				continue
			}
			if e.res.LookupCount > limits.MaxSPFLookupsEvaluated {
				continue
			}
			child := e.resolveInclude(target, depth+1, stack)
			node.Children = append(node.Children, child)
		case "a":
			target, ok := parseDomainWithOptionalCIDR(arg, curDomain)
			if !ok {
				e.addSyntaxError(curDomain, term)
				return node
			}
			e.res.LookupCount++
			node.Lookups++
			if e.res.LookupCount <= limits.MaxSPFLookupsEvaluated {
				e.checkVoidAddressLookup(target)
			}
		case "mx":
			target, ok := parseDomainWithOptionalCIDR(arg, curDomain)
			if !ok {
				e.addSyntaxError(curDomain, term)
				return node
			}
			e.res.LookupCount++
			node.Lookups++
			if e.res.LookupCount <= limits.MaxSPFLookupsEvaluated {
				mxRes := e.resolver.QuerySingle(e.ctx, target, dnsx.TypeMX)
				if mxRes.Outcome == dnsx.OutcomeNXDOMAIN || mxRes.Outcome == dnsx.OutcomeNODATA {
					e.res.VoidCount++
				}
			}
		case "ptr":
			target := curDomain
			if arg != "" {
				target = strings.ToLower(strings.TrimSuffix(arg, "."))
				if !isValidSPFTermDomain(target) {
					e.addSyntaxError(curDomain, term)
					return node
				}
			}
			e.res.HasPTR = true
			e.res.LookupCount++
			node.Lookups++
			_ = target
		case "exists":
			target := strings.ToLower(strings.TrimSuffix(arg, "."))
			if target == "" || !isValidSPFTermDomain(target) {
				e.addSyntaxError(curDomain, term)
				return node
			}
			e.res.LookupCount++
			node.Lookups++
			if e.res.LookupCount <= limits.MaxSPFLookupsEvaluated {
				aRes := e.resolver.QuerySingle(e.ctx, target, dnsx.TypeA)
				if aRes.Outcome == dnsx.OutcomeNXDOMAIN || aRes.Outcome == dnsx.OutcomeNODATA {
					e.res.VoidCount++
				}
			}
		default:
			e.addSyntaxError(curDomain, term)
			return node
		}
	}

	// RFC 7208 §6.1: redirect applies only if there is no 'all' mechanism in the current record.
	if redirectTarget != "" && (!isRoot || e.res.AllMechanism == "") {
		if redirectTarget == "spf.protection.outlook.com" {
			e.res.HasOutlookInclude = true
		}
		e.res.LookupCount++
		node.Lookups++
		if stack[redirectTarget] {
			e.loopFound = true
			node.Children = append(node.Children, &TreeNode{Domain: redirectTarget, Loop: true, Error: "redirect loop"})
			e.res.Findings = append(e.res.Findings, Finding{
				Level:      "fail",
				Code:       "spf_loop",
				Message:    fmt.Sprintf("SPF redirect loop detected at %s.", redirectTarget),
				ActionHint: "Remove the circular redirect from the SPF record.",
			})
		} else if e.res.LookupCount <= limits.MaxSPFLookupsEvaluated {
			child := e.resolveInclude(redirectTarget, depth+1, stack)
			node.Children = append(node.Children, child)
		}
	}

	return node
}

func (e *evaluator) resolveInclude(target string, depth int, stack map[string]bool) *TreeNode {
	txtRes := e.resolver.QuerySingle(e.ctx, target, dnsx.TypeTXT)
	if txtRes.Outcome == dnsx.OutcomeNXDOMAIN || txtRes.Outcome == dnsx.OutcomeNODATA {
		e.res.VoidCount++
		// F7: Under RFC 7208 section 5.2, an include with no SPF record behind it is a PermError.
		e.res.Findings = append(e.res.Findings, Finding{
			Level:      "warn",
			Code:       "spf_dead_include",
			Message:    fmt.Sprintf("SPF include %s has no SPF record (permanent error under RFC 7208 section 5.2).", target),
			ActionHint: fmt.Sprintf("Remove include:%s if that service is no longer used, or check the hostname.", target),
		})
		return &TreeNode{Domain: target, Void: true, Error: "no SPF record found (void lookup)"}
	}
	if txtRes.Outcome != dnsx.OutcomeOK {
		// F6: Name any SPF include that could not be looked up and report that the count is incomplete.
		e.res.IncompleteCount = true
		e.res.FailedIncludes = append(e.res.FailedIncludes, target)
		detail := txtRes.Detail
		if detail == "" {
			detail = string(txtRes.Outcome)
		}
		e.res.Findings = append(e.res.Findings, Finding{
			Level:      "warn",
			Code:       "spf_include_lookup_failed",
			Message:    fmt.Sprintf("Couldn't look up SPF include %s (%s), so the DNS lookup count is incomplete.", target, detail),
			ActionHint: "Recheck later to confirm the full SPF lookup count stays within 10.",
		})
		return &TreeNode{Domain: target, Error: detail}
	}
	var spfs []string
	for _, t := range txtRes.TXTs {
		if isSPFRecord(t) {
			spfs = append(spfs, strings.TrimSpace(t))
		}
	}
	if len(spfs) == 0 {
		e.res.VoidCount++
		// F7: TXT records exist without any v=spf1 record -> also a PermError under RFC 7208 section 5.2.
		e.res.Findings = append(e.res.Findings, Finding{
			Level:      "warn",
			Code:       "spf_dead_include",
			Message:    fmt.Sprintf("SPF include %s has no v=spf1 record (permanent error under RFC 7208 section 5.2).", target),
			ActionHint: fmt.Sprintf("Remove include:%s if that service is no longer used, or check the hostname.", target),
		})
		return &TreeNode{Domain: target, Void: true, Error: "no v=spf1 record found (void lookup)"}
	}
	if len(spfs) > 1 {
		e.syntaxFailed = true
		e.res.Findings = append(e.res.Findings, Finding{
			Level:      "fail",
			Code:       "spf_include_multiple",
			Message:    fmt.Sprintf("Included domain %s has multiple SPF records.", target),
			ActionHint: "Contact the sender or remove the broken include.",
		})
		return &TreeNode{Domain: target, Error: "multiple SPF records"}
	}

	nextStack := make(map[string]bool, len(stack)+1)
	for k, v := range stack {
		nextStack[k] = v
	}
	nextStack[target] = true
	return e.walk(target, spfs[0], depth, nextStack, false)
}

func (e *evaluator) checkVoidAddressLookup(target string) {
	aRes := e.resolver.QuerySingle(e.ctx, target, dnsx.TypeA)
	if aRes.Outcome == dnsx.OutcomeOK && len(aRes.IPs) > 0 {
		return
	}
	aaaaRes := e.resolver.QuerySingle(e.ctx, target, dnsx.TypeAAAA)
	if aaaaRes.Outcome == dnsx.OutcomeOK && len(aaaaRes.IPs) > 0 {
		return
	}
	if (aRes.Outcome == dnsx.OutcomeNXDOMAIN || aRes.Outcome == dnsx.OutcomeNODATA) &&
		(aaaaRes.Outcome == dnsx.OutcomeNXDOMAIN || aaaaRes.Outcome == dnsx.OutcomeNODATA) {
		e.res.VoidCount++
	}
}

func (e *evaluator) addSyntaxError(curDomain, term string) {
	e.syntaxFailed = true
	e.res.Findings = append(e.res.Findings, Finding{
		Level:      "fail",
		Code:       "spf_syntax",
		Message:    fmt.Sprintf("Syntax error in SPF record on %s at %q.", curDomain, term),
		ActionHint: "Correct the syntax error in the SPF TXT record.",
	})
}

func isSPFRecord(txt string) bool {
	trimmed := strings.TrimSpace(txt)
	lower := strings.ToLower(trimmed)
	return lower == "v=spf1" || strings.HasPrefix(lower, "v=spf1 ") || strings.HasPrefix(lower, "v=spf1\t")
}

func isExactParkedSPF(rec string) bool {
	fields := strings.Fields(strings.ToLower(rec))
	return len(fields) == 2 && fields[0] == "v=spf1" && fields[1] == "-all"
}

func hasMacro(term string) bool {
	return strings.Contains(term, "%{") || strings.Contains(term, "%%") || strings.Contains(term, "%_") || strings.Contains(term, "%-")
}

func isLookupTerm(term string) bool {
	lower := strings.ToLower(strings.TrimLeft(term, "+-~?"))
	for _, p := range []string{"include:", "a:", "a/", "mx:", "mx/", "ptr:", "exists:", "redirect="} {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	return lower == "a" || lower == "mx" || lower == "ptr"
}

func validIPArg(arg string, isV4 bool) bool {
	if arg == "" {
		return false
	}
	if strings.Contains(arg, "/") {
		p, err := netip.ParsePrefix(arg)
		if err != nil {
			return false
		}
		if isV4 {
			return p.Addr().Is4()
		}
		return p.Addr().Is6()
	}
	a, err := netip.ParseAddr(arg)
	if err != nil {
		return false
	}
	if isV4 {
		return a.Is4()
	}
	return a.Is6()
}

func parseDomainWithOptionalCIDR(arg, fallback string) (string, bool) {
	if arg == "" {
		return fallback, true
	}
	host := arg
	cidr := ""
	if idx := strings.IndexByte(arg, '/'); idx >= 0 {
		host = arg[:idx]
		cidr = arg[idx+1:]
	}
	if host == "" {
		host = fallback
	} else {
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		if !isValidSPFTermDomain(host) {
			return "", false
		}
	}
	if cidr != "" {
		// Allow dual-cidr like /24//64 per RFC 7208 §5.3.
		parts := strings.Split(cidr, "//")
		if len(parts) > 2 {
			return "", false
		}
		for i, p := range parts {
			if p == "" {
				continue
			}
			n, err := strconv.Atoi(p)
			if err != nil || n < 0 || (i == 0 && n > 32 && len(parts) == 2) || n > 128 {
				return "", false
			}
		}
	}
	return host, true
}

func isValidSPFTermDomain(d string) bool {
	if d == "" || len(d) > limits.MaxDomainNameLength || !strings.Contains(d, ".") {
		return false
	}
	for _, lbl := range strings.Split(d, ".") {
		if len(lbl) == 0 || len(lbl) > limits.MaxDNSLabelLength {
			return false
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
			if !ok {
				return false
			}
		}
	}
	return true
}

func isValidModifierName(name string) bool {
	if len(name) == 0 {
		return false
	}
	if name[0] < 'a' || name[0] > 'z' {
		return false
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

// suggestMergedSPF merges multiple v=spf1 records into one clean suggestion.
// Per Section A: for Microsoft 365 domains (or parked domains), end the merged suggestion with -all.
// SuggestMergedSPF merges multiple SPF TXT records into a single clean record ending in -all.
func SuggestMergedSPF(recs []string, usesM365, isParked bool) string {
	if isParked {
		return "v=spf1 -all"
	}
	var terms []string
	seen := make(map[string]struct{})
	hasOutlook := false
	allQual := ""
	for _, r := range recs {
		for _, tok := range strings.Fields(r) {
			low := strings.ToLower(tok)
			if low == "v=spf1" {
				continue
			}
			if low == "-all" || low == "~all" || low == "?all" || low == "+all" || low == "all" {
				if low == "-all" || allQual == "" {
					allQual = low
				}
				continue
			}
			if low == "include:spf.protection.outlook.com" {
				hasOutlook = true
			}
			if _, ok := seen[low]; !ok {
				seen[low] = struct{}{}
				terms = append(terms, tok)
			}
		}
	}
	if len(terms) == 0 {
		return ""
	}
	if usesM365 || hasOutlook {
		allQual = "-all"
	} else if allQual == "" || allQual == "+all" || allQual == "all" || allQual == "?all" {
		allQual = "~all"
	}
	parts := append([]string{"v=spf1"}, terms...)
	parts = append(parts, allQual)
	return strings.Join(parts, " ")
}

func hasWarn(findings []Finding) bool {
	for _, f := range findings {
		if f.Level == "warn" {
			return true
		}
	}
	return false
}
