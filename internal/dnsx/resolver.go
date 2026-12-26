package dnsx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/nova-jb-dev/RecordReport/internal/limits"
)

const (
	defaultCloudflareDoH = "https://cloudflare-dns.com/dns-query"
	defaultGoogleDoH     = "https://dns.google/dns-query"
)

// Client implements Resolver using github.com/miekg/dns and RFC 8484 DoH.
type Client struct {
	cfg        Config
	httpClient *http.Client

	mu            sync.RWMutex
	activeRoute   Route
	port53Blocked bool
	timedOutZones map[string]struct{}
	nsCache       map[string]cachedNS
}

type cachedNS struct {
	ips       []string
	expiresAt time.Time
}

// New creates a new dnsx Client.
func New(cfg Config) *Client {
	if cfg.CloudflareDoHURL == "" {
		cfg.CloudflareDoHURL = defaultCloudflareDoH
	}
	if cfg.GoogleDoHURL == "" {
		cfg.GoogleDoHURL = defaultGoogleDoH
	}
	if cfg.UDPTimeout <= 0 {
		cfg.UDPTimeout = limits.UDPQueryTimeout
	}
	if cfg.TCPDoHTimeout <= 0 {
		cfg.TCPDoHTimeout = limits.TCPDoHQueryTimeout
	}
	if cfg.Retries < 0 {
		cfg.Retries = limits.DNSRetries
	}
	return &Client{
		cfg: cfg,
		httpClient: &http.Client{
			Timeout: cfg.TCPDoHTimeout,
		},
		activeRoute:   RouteDirect,
		timedOutZones: make(map[string]struct{}),
		nsCache:       make(map[string]cachedNS),
	}
}

// ActiveRoute returns the most recently successful DNS route.
func (c *Client) ActiveRoute() Route {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.activeRoute
}

// ResetRunState clears per-run port-53 block memory so the next check run probes direct DNS again (F5).
func (c *Client) ResetRunState() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.port53Blocked = false
	c.timedOutZones = make(map[string]struct{})
	c.activeRoute = RouteDirect
}

// IsPort53Blocked reports whether port 53 has been marked blocked for the current run.
func (c *Client) IsPort53Blocked() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.port53Blocked
}

func (c *Client) markPort53Blocked() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.port53Blocked = true
}

func (c *Client) recordPort53Timeout(ctx context.Context, zone string) {
	shouldProbe := false
	c.mu.Lock()
	if zone != "" {
		c.timedOutZones[zone] = struct{}{}
	}
	// Check whether several different zones timed out before probing port 53 (F5 & H2).
	if !c.port53Blocked && len(c.timedOutZones) >= 3 {
		shouldProbe = true
	}
	c.mu.Unlock()

	if !shouldProbe {
		return
	}
	if c.probePort53Open(ctx) {
		c.mu.Lock()
		c.timedOutZones = make(map[string]struct{})
		c.mu.Unlock()
		return
	}
	if ctx.Err() == nil {
		c.markPort53Blocked()
	}
}

// probePort53Open sends one UDP DNS query to 1.1.1.1 on port 53 before concluding port 53 is blocked (H2).
// Any DNS reply (even an error Rcode) proves port 53 is open.
func (c *Client) probePort53Open(ctx context.Context) bool {
	if ctx.Err() != nil {
		return true
	}
	probeCtx, cancel := context.WithTimeout(ctx, c.cfg.UDPTimeout)
	defer cancel()

	q := new(dns.Msg)
	q.SetQuestion(".", dns.TypeNS)
	q.RecursionDesired = false
	q.SetEdns0(limits.EDNSBufferSize, false)

	udpClient := &dns.Client{Net: "udp", Timeout: c.cfg.UDPTimeout}
	resp, _, err := udpClient.ExchangeContext(probeCtx, q, c.dialAddr("1.1.1.1", false))
	return err == nil && resp != nil
}

func (c *Client) clearPort53Timeouts() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.activeRoute = RouteDirect
	if len(c.timedOutZones) > 0 {
		c.timedOutZones = make(map[string]struct{})
	}
}

func (c *Client) setActiveRoute(r Route) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.activeRoute = r
}

// TestRoute probes example.com to determine whether direct port 53 or DoH is working.
func (c *Client) TestRoute(ctx context.Context) (Route, error) {
	c.ResetRunState()
	res := c.QueryOwn(ctx, "example.com", TypeNS)
	if res.Outcome == OutcomeTempError {
		return res.Route, errors.New(res.Detail)
	}
	return res.Route, nil
}

// QueryOwn resolves a record by querying ≥2 authoritative nameservers directly on port 53,
// following cross-zone CNAMEs in the same way, and falling back to DoH if port 53 is blocked.
func (c *Client) QueryOwn(ctx context.Context, name string, qtype RecordType) Result {
	return c.queryWithCNAME(ctx, name, qtype, true, 0, nil)
}

// QuerySingle resolves a record using 1 authoritative nameserver (with DoH fallback),
// used for third-party SPF includes.
func (c *Client) QuerySingle(ctx context.Context, name string, qtype RecordType) Result {
	return c.queryWithCNAME(ctx, name, qtype, false, 0, nil)
}

// QueryDoH queries Cloudflare DoH then Google DoH directly (RFC 8484 wire format).
func (c *Client) QueryDoH(ctx context.Context, name string, qtype RecordType) Result {
	return c.queryDoHWithCNAME(ctx, name, qtype, 0, nil)
}

func (c *Client) queryWithCNAME(ctx context.Context, name string, qtype RecordType, requireTwoNS bool, depth int, chain []string) Result {
	if depth > limits.MaxCNAMEHops {
		return Result{Outcome: OutcomeTempError, Route: c.ActiveRoute(), CNAMEs: chain, Detail: "CNAME chain exceeded maximum hops"}
	}

	// F5: If port 53 is already known to be blocked during this run, skip direct lookups and go straight to DoH.
	if c.IsPort53Blocked() {
		fallback := c.queryDoHWithCNAME(ctx, name, qtype, depth, chain)
		if fallback.Outcome != OutcomeTempError {
			fallback.CachedWarning = true
			c.setActiveRoute(fallback.Route)
		}
		return fallback
	}

	nsIPs, zone, dohRoute, err := c.discoverAuthoritativeIPs(ctx, name)
	if err != nil || len(nsIPs) == 0 {
		// Could not discover authoritative NS via DoH; try DoH directly for the target record.
		fallback := c.queryDoHWithCNAME(ctx, name, qtype, depth, chain)
		if fallback.Outcome == OutcomeTempError && err != nil {
			fallback.Detail = err.Error()
		}
		return fallback
	}

	// Query authoritative NS directly (querying the initial pair concurrently so blocked port 53
	// times out in one round-trip rather than waiting sequentially on every nameserver).
	var responses []*dns.Msg
	targetCount := 1
	if requireTwoNS && len(nsIPs) >= 2 {
		targetCount = 2
	}

	type nsAttempt struct {
		msg       *dns.Msg
		err       error
		isTimeout bool
	}

	probeOne := func(ip string) nsAttempt {
		msg, qerr := c.exchangeDirect(ctx, ip, name, uint16(qtype))
		if qerr != nil {
			return nsAttempt{err: qerr, isTimeout: ctx.Err() == nil}
		}
		if msg.Rcode == dns.RcodeServerFailure || msg.Rcode == dns.RcodeRefused {
			return nsAttempt{err: fmt.Errorf("nameserver %s returned %s", ip, dns.RcodeToString[msg.Rcode])}
		}
		return nsAttempt{msg: msg}
	}

	var lastErr error
	timeoutCount := 0
	triedCount := 0

	if targetCount == 2 {
		pair := make([]nsAttempt, 2)
		var wg sync.WaitGroup
		wg.Add(2)
		for i := 0; i < 2; i++ {
			go func(idx int, ip string) {
				defer wg.Done()
				pair[idx] = probeOne(ip)
			}(i, nsIPs[i])
		}
		wg.Wait()
		triedCount = 2
		for _, att := range pair {
			if att.err != nil {
				lastErr = att.err
				if att.isTimeout {
					timeoutCount++
					c.recordPort53Timeout(ctx, zone)
				}
				continue
			}
			responses = append(responses, att.msg)
		}
		// If fewer than 2 answered, try remaining authoritative nameservers (e.g. 3rd/4th NS) unless
		// both of the first two already timed out and no other NS exist (or port 53 is already marked blocked).
		for i := 2; i < len(nsIPs) && len(responses) < targetCount; i++ {
			if c.IsPort53Blocked() || ctx.Err() != nil {
				break
			}
			triedCount++
			att := probeOne(nsIPs[i])
			if att.err != nil {
				lastErr = att.err
				if att.isTimeout {
					timeoutCount++
					c.recordPort53Timeout(ctx, zone)
				}
				continue
			}
			responses = append(responses, att.msg)
		}
	} else {
		for _, ip := range nsIPs {
			if len(responses) >= targetCount || c.IsPort53Blocked() || ctx.Err() != nil {
				break
			}
			triedCount++
			att := probeOne(ip)
			if att.err != nil {
				lastErr = att.err
				if att.isTimeout {
					timeoutCount++
					c.recordPort53Timeout(ctx, zone)
				}
				continue
			}
			responses = append(responses, att.msg)
		}
	}

	if len(responses) == 0 {
		if ctx.Err() != nil {
			return Result{Outcome: OutcomeTempError, Route: RouteDirect, CNAMEs: chain, Detail: friendlyDNSError(ctx.Err())}
		}
		// Before deciding that port 53 is blocked for the rest of the run, probe 1.1.1.1 on port 53 (H2).
		if triedCount > 0 && timeoutCount == triedCount {
			if !c.probePort53Open(ctx) && ctx.Err() == nil {
				c.markPort53Blocked()
			}
		}
		// Distinguish SERVFAIL vs blocked port 53.
		if lastErr != nil && strings.Contains(lastErr.Error(), "SERVFAIL") {
			return Result{Outcome: OutcomeTempError, Route: RouteDirect, CNAMEs: chain, Detail: "Nameserver returned SERVFAIL."}
		}
		// Port 53 blocked or this domain's NS didn't answer -> fall back to DoH for this query with cached warning.
		fallback := c.queryDoHWithCNAME(ctx, name, qtype, depth, chain)
		if fallback.Outcome != OutcomeTempError {
			fallback.CachedWarning = true
			if c.IsPort53Blocked() {
				c.setActiveRoute(fallback.Route)
			}
		} else if dohRoute != "" && lastErr != nil {
			fallback.Detail = fmt.Sprintf("Direct DNS failed (%s) and fallback DNS failed (%s).", friendlyDNSError(lastErr), strings.TrimSuffix(fallback.Detail, "."))
		}
		return fallback
	}

	c.clearPort53Timeouts()

	// Check 2-NS agreement when ≥2 nameservers responded; if only 1 answered out of ≥2, add a note (Smaller Point 4).
	singleNSWarn := false
	var singleNSDetail string
	if requireTwoNS && len(responses) >= 2 {
		if !messagesAgree(responses[0], responses[1], uint16(qtype)) {
			return Result{
				Outcome: OutcomeStillUpdating,
				Route:   RouteDirect,
				CNAMEs:  chain,
				Detail:  "Authoritative nameservers returned different answers (DNS still updating)",
			}
		}
	} else if requireTwoNS && len(nsIPs) >= 2 && len(responses) == 1 {
		singleNSWarn = true
		singleNSDetail = fmt.Sprintf("Only 1 of %d authoritative nameservers answered for %s; answer could not be cross-checked against a second nameserver.", len(nsIPs), zone)
	}

	res, cnameTarget := decodeMessage(responses[0], uint16(qtype), RouteDirect, false, chain)
	res.SingleNSWarning = singleNSWarn
	res.SingleNSDetail = singleNSDetail
	if cnameTarget != "" && qtype != TypeCNAME {
		// Follow cross-zone CNAME unless the authoritative server already included the target answer.
		if len(res.TXTs) == 0 && len(res.MXs) == 0 && len(res.IPs) == 0 && len(res.PTRs) == 0 && len(res.NSs) == 0 {
			for _, seen := range chain {
				if strings.EqualFold(seen, cnameTarget) {
					return Result{Outcome: OutcomeTempError, Route: RouteDirect, CNAMEs: res.CNAMEs, Detail: "CNAME loop detected"}
				}
			}
			next := c.queryWithCNAME(ctx, cnameTarget, qtype, requireTwoNS, depth+1, res.CNAMEs)
			if singleNSWarn && !next.SingleNSWarning {
				next.SingleNSWarning = true
				next.SingleNSDetail = singleNSDetail
			}
			return next
		}
	}
	return res
}

func (c *Client) queryDoHWithCNAME(ctx context.Context, name string, qtype RecordType, depth int, chain []string) Result {
	if depth > limits.MaxCNAMEHops {
		return Result{Outcome: OutcomeTempError, Route: c.ActiveRoute(), CNAMEs: chain, Detail: "CNAME chain exceeded maximum hops"}
	}
	msg, route, err := c.exchangeDoH(ctx, name, uint16(qtype))
	if err != nil {
		return Result{Outcome: OutcomeTempError, Route: route, CachedWarning: true, CNAMEs: chain, Detail: err.Error()}
	}
	if msg.Rcode == dns.RcodeServerFailure || msg.Rcode == dns.RcodeRefused {
		return Result{
			Outcome:       OutcomeTempError,
			Route:         route,
			CachedWarning: true,
			CNAMEs:        chain,
			Detail:        fmt.Sprintf("DNS server returned %s", dns.RcodeToString[msg.Rcode]),
		}
	}
	res, cnameTarget := decodeMessage(msg, uint16(qtype), route, true, chain)
	if cnameTarget != "" && qtype != TypeCNAME &&
		len(res.TXTs) == 0 && len(res.MXs) == 0 && len(res.IPs) == 0 && len(res.PTRs) == 0 && len(res.NSs) == 0 {
		for _, seen := range chain {
			if strings.EqualFold(seen, cnameTarget) {
				return Result{Outcome: OutcomeTempError, Route: route, CachedWarning: true, CNAMEs: res.CNAMEs, Detail: "CNAME loop detected"}
			}
		}
		return c.queryDoHWithCNAME(ctx, cnameTarget, qtype, depth+1, res.CNAMEs)
	}
	return res
}

func (c *Client) discoverAuthoritativeIPs(ctx context.Context, name string) ([]string, string, Route, error) {
	clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	labels := strings.Split(clean, ".")

	// Walk up from name to find the delegating zone's NS records.
	for i := 0; i < len(labels); i++ {
		zone := strings.Join(labels[i:], ".")
		if cached, ok := c.getCachedNS(zone); ok {
			return cached, zone, RouteDoHCloudflare, nil
		}
		msg, route, err := c.exchangeDoH(ctx, zone, dns.TypeNS)
		if err != nil {
			return nil, "", route, err
		}
		var nsHosts []string
		for _, rr := range msg.Answer {
			if ns, ok := rr.(*dns.NS); ok {
				nsHosts = append(nsHosts, strings.ToLower(strings.TrimSuffix(ns.Ns, ".")))
			}
		}
		if len(nsHosts) == 0 {
			continue
		}
		sort.Strings(nsHosts)

		// Resolve A (preferred) and AAAA for up to 4 nameservers via DoH.
		var ips []string
		seen := make(map[string]struct{})
		for _, host := range nsHosts {
			if len(ips) >= 4 {
				break
			}
			aMsg, _, aErr := c.exchangeDoH(ctx, host, dns.TypeA)
			if aErr == nil {
				for _, rr := range aMsg.Answer {
					if a, ok := rr.(*dns.A); ok && a.A != nil {
						ip := a.A.String()
						if _, dup := seen[ip]; !dup {
							seen[ip] = struct{}{}
							ips = append(ips, ip)
							break
						}
					}
				}
			}
		}
		if len(ips) == 0 {
			for _, host := range nsHosts {
				if len(ips) >= 4 {
					break
				}
				aaaaMsg, _, aaaaErr := c.exchangeDoH(ctx, host, dns.TypeAAAA)
				if aaaaErr == nil {
					for _, rr := range aaaaMsg.Answer {
						if aaaa, ok := rr.(*dns.AAAA); ok && aaaa.AAAA != nil {
							ip := aaaa.AAAA.String()
							if _, dup := seen[ip]; !dup {
								seen[ip] = struct{}{}
								ips = append(ips, ip)
								break
							}
						}
					}
				}
			}
		}
		if len(ips) > 0 {
			c.putCachedNS(zone, ips)
			return ips, zone, route, nil
		}
	}
	return nil, "", RouteDoHCloudflare, fmt.Errorf("no authoritative nameserver addresses found for %s", clean)
}

func (c *Client) getCachedNS(zone string) ([]string, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	entry, ok := c.nsCache[zone]
	if !ok || time.Now().After(entry.expiresAt) {
		return nil, false
	}
	return entry.ips, true
}

func (c *Client) putCachedNS(zone string, ips []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.nsCache[zone] = cachedNS{ips: ips, expiresAt: time.Now().Add(5 * time.Minute)}
}

func (c *Client) dialAddr(ip string, isTCP bool) string {
	if c.cfg.DirectAddrMapper != nil {
		return c.cfg.DirectAddrMapper(ip, isTCP)
	}
	return net.JoinHostPort(ip, "53")
}

func (c *Client) exchangeDirect(ctx context.Context, ip, name string, qtype uint16) (*dns.Msg, error) {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), qtype)
	q.RecursionDesired = false
	q.SetEdns0(limits.EDNSBufferSize, false)

	udpClient := &dns.Client{Net: "udp", Timeout: c.cfg.UDPTimeout}
	udpAddr := c.dialAddr(ip, false)

	var resp *dns.Msg
	var err error
	for attempt := 0; attempt <= c.cfg.Retries; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		resp, _, err = udpClient.ExchangeContext(ctx, q, udpAddr)
		if err == nil {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	if resp.Truncated {
		tcpClient := &dns.Client{Net: "tcp", Timeout: c.cfg.TCPDoHTimeout}
		tcpAddr := c.dialAddr(ip, true)
		tcpResp, _, tcpErr := tcpClient.ExchangeContext(ctx, q, tcpAddr)
		if tcpErr != nil {
			return nil, fmt.Errorf("TCP retry after truncation failed: %w", tcpErr)
		}
		return tcpResp, nil
	}
	return resp, nil
}

func (c *Client) exchangeDoH(ctx context.Context, name string, qtype uint16) (*dns.Msg, Route, error) {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), qtype)
	q.RecursionDesired = true
	q.SetEdns0(limits.EDNSBufferSize, false)
	wire, err := q.Pack()
	if err != nil {
		return nil, RouteDoHCloudflare, err
	}

	endpoints := []struct {
		route Route
		url   string
	}{
		{RouteDoHCloudflare, c.cfg.CloudflareDoHURL},
		{RouteDoHGoogle, c.cfg.GoogleDoHURL},
	}

	var lastErr error
	for _, ep := range endpoints {
		for attempt := 0; attempt <= c.cfg.Retries; attempt++ {
			if ctx.Err() != nil {
				return nil, ep.route, ctx.Err()
			}
			req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, ep.url, bytes.NewReader(wire))
			if reqErr != nil {
				lastErr = reqErr
				break
			}
			req.Header.Set("Content-Type", "application/dns-message")
			req.Header.Set("Accept", "application/dns-message")

			httpResp, doErr := c.httpClient.Do(req)
			if doErr != nil {
				lastErr = doErr
				continue
			}
			body, readErr := io.ReadAll(io.LimitReader(httpResp.Body, 1<<20))
			_ = httpResp.Body.Close()
			if readErr != nil {
				lastErr = readErr
				continue
			}
			if httpResp.StatusCode != http.StatusOK {
				lastErr = fmt.Errorf("DoH %s returned HTTP %d", ep.route, httpResp.StatusCode)
				continue
			}
			var msg dns.Msg
			if unpackErr := msg.Unpack(body); unpackErr != nil {
				lastErr = unpackErr
				continue
			}
			return &msg, ep.route, nil
		}
	}
	return nil, RouteDoHGoogle, errors.New(friendlyDNSError(lastErr))
}

func decodeMessage(msg *dns.Msg, qtype uint16, route Route, cached bool, existingCNAMEs []string) (Result, string) {
	res := Result{
		Route:         route,
		CachedWarning: cached,
		CNAMEs:        append([]string(nil), existingCNAMEs...),
	}
	if msg.Rcode == dns.RcodeNameError {
		res.Outcome = OutcomeNXDOMAIN
		return res, ""
	}
	if msg.Rcode != dns.RcodeSuccess {
		res.Outcome = OutcomeTempError
		res.Detail = fmt.Sprintf("DNS error %s", dns.RcodeToString[msg.Rcode])
		return res, ""
	}

	var lastCNAME string
	for _, rr := range msg.Answer {
		switch v := rr.(type) {
		case *dns.CNAME:
			target := strings.ToLower(strings.TrimSuffix(v.Target, "."))
			res.CNAMEs = append(res.CNAMEs, target)
			lastCNAME = target
		case *dns.TXT:
			if qtype == dns.TypeTXT {
				// RFC 1035 / 7208 / 9989: join multi-string TXT with no added spaces.
				res.TXTs = append(res.TXTs, strings.Join(v.Txt, ""))
			}
		case *dns.MX:
			if qtype == dns.TypeMX {
				res.MXs = append(res.MXs, MXRecord{
					Preference: v.Preference,
					Host:       strings.ToLower(strings.TrimSuffix(v.Mx, ".")),
				})
			}
		case *dns.A:
			if qtype == dns.TypeA && v.A != nil {
				res.IPs = append(res.IPs, v.A.String())
			}
		case *dns.AAAA:
			if qtype == dns.TypeAAAA && v.AAAA != nil {
				res.IPs = append(res.IPs, v.AAAA.String())
			}
		case *dns.PTR:
			if qtype == dns.TypePTR {
				res.PTRs = append(res.PTRs, strings.ToLower(strings.TrimSuffix(v.Ptr, ".")))
			}
		case *dns.NS:
			if qtype == dns.TypeNS {
				res.NSs = append(res.NSs, strings.ToLower(strings.TrimSuffix(v.Ns, ".")))
			}
		}
	}

	sort.Slice(res.MXs, func(i, j int) bool {
		if res.MXs[i].Preference != res.MXs[j].Preference {
			return res.MXs[i].Preference < res.MXs[j].Preference
		}
		return res.MXs[i].Host < res.MXs[j].Host
	})

	hasTargetAnswer := len(res.TXTs) > 0 || len(res.MXs) > 0 || len(res.IPs) > 0 || len(res.PTRs) > 0 || len(res.NSs) > 0 || (qtype == dns.TypeCNAME && len(res.CNAMEs) > len(existingCNAMEs))
	if hasTargetAnswer {
		res.Outcome = OutcomeOK
	} else {
		res.Outcome = OutcomeNODATA
	}
	return res, lastCNAME
}

func messagesAgree(a, b *dns.Msg, qtype uint16) bool {
	if a.Rcode != b.Rcode {
		return false
	}
	sa := canonicalAnswerSet(a, qtype)
	sb := canonicalAnswerSet(b, qtype)
	if len(sa) != len(sb) {
		return false
	}
	for i := range sa {
		if sa[i] != sb[i] {
			return false
		}
	}
	return true
}

func canonicalAnswerSet(m *dns.Msg, qtype uint16) []string {
	var set []string
	for _, rr := range m.Answer {
		switch v := rr.(type) {
		case *dns.TXT:
			if qtype == dns.TypeTXT {
				set = append(set, "TXT:"+strings.Join(v.Txt, ""))
			}
		case *dns.CNAME:
			set = append(set, "CNAME:"+strings.ToLower(strings.TrimSuffix(v.Target, ".")))
		case *dns.MX:
			if qtype == dns.TypeMX {
				set = append(set, fmt.Sprintf("MX:%d:%s", v.Preference, strings.ToLower(strings.TrimSuffix(v.Mx, "."))))
			}
		case *dns.A:
			if qtype == dns.TypeA && v.A != nil {
				set = append(set, "A:"+v.A.String())
			}
		case *dns.AAAA:
			if qtype == dns.TypeAAAA && v.AAAA != nil {
				set = append(set, "AAAA:"+v.AAAA.String())
			}
		case *dns.NS:
			if qtype == dns.TypeNS {
				set = append(set, "NS:"+strings.ToLower(strings.TrimSuffix(v.Ns, ".")))
			}
		case *dns.PTR:
			if qtype == dns.TypePTR {
				set = append(set, "PTR:"+strings.ToLower(strings.TrimSuffix(v.Ptr, ".")))
			}
		}
	}
	sort.Strings(set)
	return set
}

func friendlyDNSError(err error) string {
	if err == nil {
		return "DNS lookup failed."
	}
	if errors.Is(err, context.Canceled) {
		return "Check was cancelled."
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "DNS lookup timed out."
	}
	var netErr interface{ Timeout() bool }
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "DNS lookup timed out."
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "context canceled"):
		return "Check was cancelled."
	case strings.Contains(msg, "i/o timeout"), strings.Contains(msg, "deadline exceeded"):
		return "DNS lookup timed out."
	case strings.Contains(msg, "SERVFAIL"):
		return "Nameserver returned SERVFAIL."
	case strings.Contains(msg, "connection refused"), strings.Contains(msg, "no such host"), strings.Contains(msg, "network is unreachable"):
		return "DNS server could not be reached."
	default:
		return "DNS lookup could not complete."
	}
}
