// Package fakedns provides an offline in-process UDP/TCP DNS and RFC 8484 DoH server for tests.
package fakedns

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// QueryKey uniquely identifies a DNS question.
type QueryKey struct {
	Name string // lower-case FQDN with trailing dot
	Type uint16
}

// Response defines how the fake server answers a question.
type Response struct {
	Rcode          int
	Answers        []dns.RR
	TruncateOnUDP  bool          // Sets TC=1 on UDP responses to test TCP retry
	DropPacket     bool          // Simulates timeout / blocked port 53
	Delay          time.Duration // Artificial latency
	HTTPStatusCode int           // Optional non-200 HTTP status for DoH failure tests
}

// Server is an offline authoritative UDP/TCP DNS server and optional DoH endpoint.
type Server struct {
	mu        sync.RWMutex
	responses map[QueryKey]Response
	queries   []QueryKey
	udpAddr   string
	tcpAddr   string
	udpSrv    *dns.Server
	tcpSrv    *dns.Server
	dohSrv    *httptest.Server
	dropAll   bool
	dohStatus int
}

// New creates and starts a fake UDP+TCP DNS server and a fake RFC 8484 DoH server on localhost.
func New() (*Server, error) {
	s := &Server{
		responses: make(map[QueryKey]Response),
	}

	// Bind UDP listener on loopback.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen udp: %w", err)
	}
	s.udpAddr = pc.LocalAddr().String()

	// Bind TCP listener on loopback (same port if possible, else separate loopback port).
	tcpLn, err := net.Listen("tcp", s.udpAddr)
	if err != nil {
		tcpLn, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			_ = pc.Close()
			return nil, fmt.Errorf("listen tcp: %w", err)
		}
	}
	s.tcpAddr = tcpLn.Addr().String()

	udpReady := make(chan struct{})
	s.udpSrv = &dns.Server{
		PacketConn:        pc,
		Handler:           dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) { s.handleDNS(w, r, false) }),
		NotifyStartedFunc: func() { close(udpReady) },
	}
	go func() { _ = s.udpSrv.ActivateAndServe() }()
	<-udpReady

	tcpReady := make(chan struct{})
	s.tcpSrv = &dns.Server{
		Listener:          tcpLn,
		Handler:           dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) { s.handleDNS(w, r, true) }),
		NotifyStartedFunc: func() { close(tcpReady) },
	}
	go func() { _ = s.tcpSrv.ActivateAndServe() }()
	<-tcpReady

	s.dohSrv = httptest.NewServer(http.HandlerFunc(s.handleDoH))
	return s, nil
}

// Close shuts down the UDP, TCP, and DoH listeners cleanly.
func (s *Server) Close() {
	if s.udpSrv != nil {
		_ = s.udpSrv.Shutdown()
	}
	if s.tcpSrv != nil {
		_ = s.tcpSrv.Shutdown()
	}
	if s.dohSrv != nil {
		s.dohSrv.Close()
	}
}

// UDPAddr returns the loopback host:port of the UDP DNS listener.
func (s *Server) UDPAddr() string { return s.udpAddr }

// TCPAddr returns the loopback host:port of the TCP DNS listener.
func (s *Server) TCPAddr() string { return s.tcpAddr }

// DoHURL returns the local RFC 8484 DoH endpoint URL.
func (s *Server) DoHURL() string { return s.dohSrv.URL + "/dns-query" }

// SetDropAll toggles simulating a firewall dropping all UDP/TCP packets.
func (s *Server) SetDropAll(drop bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropAll = drop
}

// SetDoHStatus forces the DoH HTTP endpoint to return a specific non-200 status (0 resets to normal).
func (s *Server) SetDoHStatus(code int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dohStatus = code
}

// Set stores a Response for (name, qtype).
func (s *Server) Set(name string, qtype uint16, resp Response) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.responses[QueryKey{Name: canonName(name), Type: qtype}] = resp
}

// Delete removes any configured response for (name, qtype).
func (s *Server) Delete(name string, qtype uint16) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.responses, QueryKey{Name: canonName(name), Type: qtype})
}

// SetTXT configures one or more TXT records (each element may be split across multiple character strings).
func (s *Server) SetTXT(name string, records ...[]string) {
	fqdn := canonName(name)
	var rrs []dns.RR
	for _, chunks := range records {
		rrs = append(rrs, &dns.TXT{
			Hdr: dns.RR_Header{Name: fqdn, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
			Txt: chunks,
		})
	}
	s.Set(name, dns.TypeTXT, Response{Rcode: dns.RcodeSuccess, Answers: rrs})
}

// SetTXTString is a convenience helper for TXT records, automatically splitting strings >255 bytes
// into RFC 1035 character-string chunks (≤255 octets each).
func (s *Server) SetTXTString(name string, values ...string) {
	chunks := make([][]string, len(values))
	for i, v := range values {
		chunks[i] = splitTXTChunks(v)
	}
	s.SetTXT(name, chunks...)
}

func splitTXTChunks(s string) []string {
	if len(s) <= 255 {
		return []string{s}
	}
	var out []string
	for len(s) > 255 {
		out = append(out, s[:255])
		s = s[255:]
	}
	if len(s) > 0 {
		out = append(out, s)
	}
	return out
}

// SetCNAME configures a CNAME record.
func (s *Server) SetCNAME(name, target string) {
	fqdn := canonName(name)
	s.Set(name, dns.TypeCNAME, Response{
		Rcode: dns.RcodeSuccess,
		Answers: []dns.RR{&dns.CNAME{
			Hdr:    dns.RR_Header{Name: fqdn, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
			Target: canonName(target),
		}},
	})
}

// SetMX configures MX records.
func (s *Server) SetMX(name string, hosts ...string) {
	fqdn := canonName(name)
	var rrs []dns.RR
	for i, h := range hosts {
		rrs = append(rrs, &dns.MX{
			Hdr:        dns.RR_Header{Name: fqdn, Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: 60},
			Preference: uint16((i + 1) * 10),
			Mx:         canonName(h),
		})
	}
	s.Set(name, dns.TypeMX, Response{Rcode: dns.RcodeSuccess, Answers: rrs})
}

// SetNS configures NS records.
func (s *Server) SetNS(name string, hosts ...string) {
	fqdn := canonName(name)
	var rrs []dns.RR
	for _, h := range hosts {
		rrs = append(rrs, &dns.NS{
			Hdr: dns.RR_Header{Name: fqdn, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 60},
			Ns:  canonName(h),
		})
	}
	s.Set(name, dns.TypeNS, Response{Rcode: dns.RcodeSuccess, Answers: rrs})
}

// SetA configures IPv4 A records.
func (s *Server) SetA(name string, ips ...string) {
	fqdn := canonName(name)
	var rrs []dns.RR
	for _, ip := range ips {
		rrs = append(rrs, &dns.A{
			Hdr: dns.RR_Header{Name: fqdn, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP(ip).To4(),
		})
	}
	s.Set(name, dns.TypeA, Response{Rcode: dns.RcodeSuccess, Answers: rrs})
}

// SetAAAA configures IPv6 AAAA records.
func (s *Server) SetAAAA(name string, ips ...string) {
	fqdn := canonName(name)
	var rrs []dns.RR
	for _, ip := range ips {
		rrs = append(rrs, &dns.AAAA{
			Hdr:  dns.RR_Header{Name: fqdn, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
			AAAA: net.ParseIP(ip).To16(),
		})
	}
	s.Set(name, dns.TypeAAAA, Response{Rcode: dns.RcodeSuccess, Answers: rrs})
}

// SetPTR configures PTR records (accepts arpa name like 10.2.0.192.in-addr.arpa).
func (s *Server) SetPTR(arpaName string, hosts ...string) {
	fqdn := canonName(arpaName)
	var rrs []dns.RR
	for _, h := range hosts {
		rrs = append(rrs, &dns.PTR{
			Hdr: dns.RR_Header{Name: fqdn, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 60},
			Ptr: canonName(h),
		})
	}
	s.Set(arpaName, dns.TypePTR, Response{Rcode: dns.RcodeSuccess, Answers: rrs})
}

// Queries returns a copy of all received questions.
func (s *Server) Queries() []QueryKey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]QueryKey, len(s.queries))
	copy(out, s.queries)
	return out
}

// ResetQueries clears the recorded query log.
func (s *Server) ResetQueries() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.queries = nil
}

func (s *Server) handleDNS(w dns.ResponseWriter, r *dns.Msg, isTCP bool) {
	s.mu.RLock()
	dropAll := s.dropAll
	s.mu.RUnlock()
	if dropAll {
		return
	}
	reply, drop, delay := s.buildReply(r, isTCP)
	if delay > 0 {
		time.Sleep(delay)
	}
	if drop {
		return
	}
	_ = w.WriteMsg(reply)
}

func (s *Server) handleDoH(w http.ResponseWriter, req *http.Request) {
	s.mu.RLock()
	forcedStatus := s.dohStatus
	s.mu.RUnlock()
	if forcedStatus > 0 {
		w.WriteHeader(forcedStatus)
		return
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, 65536))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var msg dns.Msg
	if err := msg.Unpack(body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	reply, drop, delay := s.buildReply(&msg, true)
	if delay > 0 {
		time.Sleep(delay)
	}
	if drop {
		w.WriteHeader(http.StatusGatewayTimeout)
		return
	}
	wire, err := reply.Pack()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	_, _ = w.Write(wire)
}

func (s *Server) buildReply(r *dns.Msg, isTCP bool) (*dns.Msg, bool, time.Duration) {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true

	if len(r.Question) == 0 {
		return m, false, 0
	}
	q := r.Question[0]
	key := QueryKey{Name: canonName(q.Name), Type: q.Qtype}

	s.mu.Lock()
	s.queries = append(s.queries, key)
	resp, ok := s.responses[key]
	if !ok {
		// Check if a CNAME exists at this owner name (RFC 1034 §3.6.2).
		if cnResp, hasCN := s.responses[QueryKey{Name: key.Name, Type: dns.TypeCNAME}]; hasCN && q.Qtype != dns.TypeCNAME {
			resp = cnResp
			ok = true
		}
	}
	if !ok {
		// Check whether a wildcard matches, respecting RFC 4592 empty non-terminals!
		resp, ok = s.matchWildcardLocked(key)
	}
	if !ok {
		// Distinguish NODATA (name exists with another RR type or as an empty non-terminal) vs NXDOMAIN.
		if s.nameExistsLocked(key.Name) {
			resp = Response{Rcode: dns.RcodeSuccess}
		} else {
			resp = Response{Rcode: dns.RcodeNameError}
		}
	}
	s.mu.Unlock()

	if resp.DropPacket {
		return m, true, resp.Delay
	}
	m.Rcode = resp.Rcode
	if !isTCP && resp.TruncateOnUDP {
		m.Truncated = true
		return m, false, resp.Delay
	}
	for _, rr := range resp.Answers {
		copied := dns.Copy(rr)
		// Rewrite wildcard owner name to the queried name, as real authoritative servers do.
		if strings.HasPrefix(copied.Header().Name, "*.") {
			copied.Header().Name = q.Name
		}
		m.Answer = append(m.Answer, copied)
	}
	return m, false, resp.Delay
}

func (s *Server) nameExistsLocked(fqdn string) bool {
	for k := range s.responses {
		if k.Name == fqdn || strings.HasSuffix(k.Name, "."+fqdn) {
			return true
		}
	}
	return false
}

// matchWildcardLocked implements RFC 4592 §2.2.1 wildcard matching (including the empty non-terminal trap).
func (s *Server) matchWildcardLocked(key QueryKey) (Response, bool) {
	// Literal '*' query was already checked by direct lookup; do not recurse.
	if strings.HasPrefix(key.Name, "*.") {
		return Response{}, false
	}
	// If the exact name exists with any RR or has children (ENT), wildcard MUST NOT synthesize.
	if s.nameExistsLocked(key.Name) {
		return Response{}, false
	}
	labels := dns.SplitDomainName(key.Name)
	for i := 1; i < len(labels); i++ {
		ancestor := strings.ToLower(strings.Join(labels[i:], ".")) + "."
		// Find closest encloser: the first ancestor that exists in the zone.
		if s.nameExistsLocked(ancestor) {
			wcName := "*." + ancestor
			if r, ok := s.responses[QueryKey{Name: wcName, Type: key.Type}]; ok {
				return r, true
			}
			// Closest encloser exists (e.g. ENT created by a.co.uk._report._dmarc.primary.example),
			// and there is NO wildcard directly under that closest encloser -> RFC 4592 stops here!
			return Response{}, false
		}
	}
	return Response{}, false
}

func canonName(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	if !strings.HasSuffix(n, ".") {
		n += "."
	}
	return n
}
