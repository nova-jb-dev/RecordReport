package ui

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/nova-jb-dev/RecordReport/internal/appinfo"
	"github.com/nova-jb-dev/RecordReport/internal/apppaths"
	"github.com/nova-jb-dev/RecordReport/internal/clock"
	"github.com/nova-jb-dev/RecordReport/internal/dnsx"
	"github.com/nova-jb-dev/RecordReport/internal/logging"
	"github.com/nova-jb-dev/RecordReport/internal/report"
	"github.com/nova-jb-dev/RecordReport/internal/sender"
	"github.com/nova-jb-dev/RecordReport/internal/stage"
	"github.com/nova-jb-dev/RecordReport/internal/store"
	"github.com/nova-jb-dev/RecordReport/internal/testutil/fakedns"
)

type recordedEvent struct {
	name string
	data any
}

type fakeHost struct {
	mu        sync.Mutex
	events    []recordedEvent
	openFile  string
	openFiles []string
	saveFile  string
	rdnsCh    chan struct{}
	dropErrCh chan string
}

func newFakeHost() *fakeHost {
	return &fakeHost{
		rdnsCh:    make(chan struct{}, 4),
		dropErrCh: make(chan string, 4),
	}
}

func (h *fakeHost) EmitEvent(name string, data any) {
	h.mu.Lock()
	h.events = append(h.events, recordedEvent{name: name, data: data})
	h.mu.Unlock()
	if name == "reports:rdns" {
		select {
		case h.rdnsCh <- struct{}{}:
		default:
		}
	}
	if name == "reports:drop-error" {
		if msg, ok := data.(string); ok {
			select {
			case h.dropErrCh <- msg:
			default:
			}
		}
	}
}

func (h *fakeHost) OpenFile(_ FileDialogOpts) (string, error)    { return h.openFile, nil }
func (h *fakeHost) OpenFiles(_ FileDialogOpts) ([]string, error) { return h.openFiles, nil }
func (h *fakeHost) SaveFile(_ FileDialogOpts) (string, error)    { return h.saveFile, nil }

type uiTestEnv struct {
	t       *testing.T
	ctx     context.Context
	clk     *clock.FakeClock
	st      *store.Store
	dnsSrv  *fakedns.Server
	host    *fakeHost
	backend *Backend
	dash    *DashboardService
	chk     *CheckService
	dom     *DomainService
	rep     *ReportService
	set     *SettingsService
	key2048 string
}

func newUITestEnv(t *testing.T) *uiTestEnv {
	t.Helper()
	ctx := context.Background()
	clk := clock.NewFake(time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC), time.UTC)
	root := t.TempDir()
	paths := apppaths.FromRoot(root)
	if err := paths.EnsureDirs(); err != nil {
		t.Fatalf("ensure dirs: %v", err)
	}
	logger, lw, err := logging.NewLogger(paths.LogDir)
	if err != nil {
		t.Fatalf("new logger: %v", err)
	}
	t.Cleanup(func() { _ = lw.Close() })

	st, err := store.Open(ctx, paths.DBPath, paths.BackupDir, clk)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	srv, err := fakedns.New()
	if err != nil {
		t.Fatalf("fakedns: %v", err)
	}
	t.Cleanup(srv.Close)

	res := dnsx.New(dnsx.Config{
		CloudflareDoHURL: srv.DoHURL(),
		GoogleDoHURL:     srv.DoHURL(),
		UDPTimeout:       120 * time.Millisecond,
		TCPDoHTimeout:    300 * time.Millisecond,
		Retries:          0,
		DirectAddrMapper: func(_ string, isTCP bool) string {
			if isTCP {
				return srv.TCPAddr()
			}
			return srv.UDPAddr()
		},
	})

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)

	host := newFakeHost()
	b := NewBackend(ctx, st, res, clk, logger, paths)
	b.SetHost(host)
	t.Cleanup(func() { b.Shutdown(time.Second) })

	return &uiTestEnv{
		t:       t,
		ctx:     ctx,
		clk:     clk,
		st:      st,
		dnsSrv:  srv,
		host:    host,
		backend: b,
		dash:    NewDashboardService(b),
		chk:     NewCheckService(b),
		dom:     NewDomainService(b),
		rep:     NewReportService(b),
		set:     NewSettingsService(b),
		key2048: base64.StdEncoding.EncodeToString(der),
	}
}

func (e *uiTestEnv) seedM365(fqdn, dmarcVal string) {
	e.t.Helper()
	for _, z := range []string{fqdn, "outlook.com", "onmicrosoft.com", "dns.example"} {
		e.dnsSrv.SetNS(z, "ns1.dns.example", "ns2.dns.example")
	}
	e.dnsSrv.SetA("ns1.dns.example", "192.0.2.53")
	e.dnsSrv.SetA("ns2.dns.example", "192.0.2.54")
	e.dnsSrv.SetMX(fqdn, strings.ReplaceAll(fqdn, ".", "-")+"."+"mail.protection.outlook.com")
	e.dnsSrv.SetTXTString(fqdn, "v=spf1 include:spf.protection.outlook.com -all")
	e.dnsSrv.SetTXTString("spf.protection.outlook.com", "v=spf1 ip4:192.0.2.0/24 -all")
	dash := strings.ReplaceAll(fqdn, ".", "-")
	e.dnsSrv.SetCNAME("selector1._domainkey."+fqdn, "selector1-"+dash+"._domainkey.tenant.onmicrosoft.com")
	e.dnsSrv.SetCNAME("selector2._domainkey."+fqdn, "selector2-"+dash+"._domainkey.tenant.onmicrosoft.com")
	e.dnsSrv.SetTXTString("selector1-"+dash+"._domainkey.tenant.onmicrosoft.com", "v=DKIM1; k=rsa; p="+e.key2048)
	e.dnsSrv.SetTXTString("selector2-"+dash+"._domainkey.tenant.onmicrosoft.com", "v=DKIM1; k=rsa; p="+e.key2048)
	if dmarcVal != "" {
		e.dnsSrv.SetTXTString("_dmarc."+fqdn, dmarcVal)
	} else {
		e.dnsSrv.Delete("_dmarc."+fqdn, dns.TypeTXT)
	}
}

func TestUIServices_DashboardCheckDomainReportsAndSettings(t *testing.T) {
	env := newUITestEnv(t)

	// 1. Settings exposes single-source app identity footer and rejects invalid bounds.
	cfg, err := env.set.GetSettings()
	if err != nil || cfg.AppFooter != appinfo.SettingsFooter() || cfg.AppVersion != appinfo.Version {
		t.Fatalf("unexpected settings: %+v err=%v", cfg, err)
	}
	if _, err := env.set.SaveSettings(SettingsUpdateDTO{StageDays: 0}); err == nil {
		t.Fatal("expected invalid StageDays=0 to be rejected in Go")
	}

	// 2. Client CRUD protects built-in Unassigned client.
	unassigned, err := env.st.UnassignedClient(env.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.dash.DeleteClient(unassigned.ID); err == nil {
		t.Fatal("DeleteClient must refuse Unassigned")
	}
	client, err := env.dash.CreateClient("Northgate Motors", "Main client", "")
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}

	// 3. Bulk check northgate.example (no DMARC -> Fix records) & verify H1 + Note 1 saved suggestion.
	env.seedM365("northgate.example", "")
	sum, err := env.chk.StartBulkCheck(StartBulkCheckRequest{
		ClientID: client.ID,
		RawInput: "https://northgate.example/login\nbad domain!",
	})
	if err != nil || sum.Total != 1 || sum.FailCount != 1 {
		t.Fatalf("StartBulkCheck: sum=%+v err=%v", sum, err)
	}
	domID := sum.Results[0].DomainID

	detail, err := env.dom.GetDomain(domID)
	if err != nil || detail.CurrentStage != stage.StageFixRecords || detail.SavedSuggestion == nil {
		t.Fatalf("GetDomain FixRecords: detail=%+v err=%v", detail, err)
	}
	if detail.SavedSuggestion.TargetStage != stage.StageMonitor {
		t.Fatalf("expected saved suggestion for Monitor (p=none), got %s", detail.SavedSuggestion.TargetStage)
	}

	// H1: SuggestNextStage must refuse skipping to Quarantine/Reject from Fix records even with override.
	if _, err := env.dom.SuggestNextStage(SuggestStageRequest{
		DomainID:       domID,
		TargetStage:    stage.StageReject,
		Override:       true,
		OverrideReason: "skipping",
	}); err == nil {
		t.Fatal("SuggestNextStage must refuse Fix records -> Reject")
	}

	// Publish p=none and confirm live DNS (Note 2 resets port-53 memory).
	env.dnsSrv.SetTXTString("_dmarc.northgate.example", detail.SavedSuggestion.Value)
	conf, err := env.dom.ConfirmPublishedRecord(ConfirmPublishedRequest{
		DomainID:      domID,
		TargetStage:   stage.StageMonitor,
		ExpectedValue: detail.SavedSuggestion.Value,
	})
	if err != nil || !conf.Confirmed || conf.Domain.CurrentStage != stage.StageMonitor {
		t.Fatalf("ConfirmPublishedRecord Monitor: conf=%+v err=%v", conf, err)
	}

	// 4. B9 empty Outlook drop message & Note 3 async rDNS + Note 4 M365 non-matching hint.
	env.rep.HandleDroppedFiles(domID, []string{})
	select {
	case msg := <-env.host.dropErrCh:
		if msg != outlookEmptyDropMessage {
			t.Fatalf("unexpected B9 drop message: %q", msg)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for B9 drop error event")
	}

	env.dnsSrv.SetPTR("10.2.0.192.in-addr.arpa", "mail-lon.outbound.protection.outlook.com")
	env.dnsSrv.SetA("mail-lon.outbound.protection.outlook.com", "192.0.2.10")
	xmlPath := filepath.Join(t.TempDir(), "rep.xml")
	xmlBody := `<?xml version="1.0" encoding="UTF-8"?>
<feedback>
  <report_metadata><org_name>receiver.example</org_name><email>rua@receiver.example</email><report_id>ui-1</report_id><date_range><begin>1780272000</begin><end>1780358400</end></date_range></report_metadata>
  <policy_published><domain>northgate.example</domain><adkim>r</adkim><aspf>r</aspf><p>none</p><sp>none</sp></policy_published>
  <record>
    <row><source_ip>192.0.2.10</source_ip><count>100</count><policy_evaluated><disposition>none</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row>
    <identifiers><header_from>northgate.example</header_from><envelope_from>other.example</envelope_from></identifiers>
    <auth_results><spf><domain>other.example</domain><result>pass</result></spf></auth_results>
  </record>
</feedback>`
	if err := os.WriteFile(xmlPath, []byte(xmlBody), 0o600); err != nil {
		t.Fatal(err)
	}
	impSum, err := env.rep.ImportReportFiles(domID, []string{xmlPath})
	if err != nil || impSum.NewReports != 1 || !impSum.RDNSInProgress {
		t.Fatalf("ImportReportFiles: sum=%+v err=%v", impSum, err)
	}

	select {
	case <-env.host.rdnsCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for background reports:rdns event")
	}

	// Verify CSV export & .ics export work cleanly via OS Save dialog host.
	csvPath := filepath.Join(t.TempDir(), "out.csv")
	env.host.saveFile = csvPath
	savedCSV, err := env.set.ExportCSV()
	if err != nil || savedCSV != csvPath {
		t.Fatalf("ExportCSV: path=%q err=%v", savedCSV, err)
	}
	icsPath := filepath.Join(t.TempDir(), "review.ics")
	env.host.saveFile = icsPath
	savedICS, err := env.dom.ExportReviewICS(domID)
	if err != nil || savedICS != icsPath {
		t.Fatalf("ExportReviewICS: path=%q err=%v", savedICS, err)
	}
	// #nosec G304 -- test temporary file path.
	icsRaw, _ := os.ReadFile(icsPath)
	if !strings.Contains(string(icsRaw), "PRODID:-//Brackley Dev//RecordReport "+appinfo.Version) {
		t.Fatalf("ICS missing versioned PRODID:\n%s", string(icsRaw))
	}
}

func TestUIServices_FullInventedReportCycle(t *testing.T) {
	env := newUITestEnv(t)

	// Configure northgate.example cleanly with p=none DMARC and SPF/DKIM aligned.
	dmarcNone := "v=DMARC1; p=none; rua=mailto:dmarc@northgate.example; adkim=r; aspf=r;"
	env.seedM365("northgate.example", dmarcNone)
	env.seedM365("northgate-vans.example", dmarcNone)
	env.dnsSrv.SetPTR("10.2.0.192.in-addr.arpa", "mail-uk1.outbound.protection.outlook.com")
	env.dnsSrv.SetA("mail-uk1.outbound.protection.outlook.com", "192.0.2.10")

	client, err := env.dash.CreateClient("Northgate Fleet", "", "")
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	sum, err := env.chk.StartBulkCheck(StartBulkCheckRequest{
		ClientID: client.ID,
		RawInput: "northgate.example",
	})
	if err != nil || sum.Total != 1 || sum.Results[0].CurrentStage != stage.StageMonitor {
		t.Fatalf("initial Monitor check failed: sum=%+v err=%v", sum, err)
	}
	domID := sum.Results[0].DomainID

	// Build 7 daily invented reports covering all 6 upload formats (.xml, .xml.gz, .gz, .zip with unknown domain, .eml, .msg)
	// plus one extra XML day, dated inside the 30-day window ending 2026-06-01 and after advancing past 14 stage days.
	env.clk.Advance(31 * 24 * time.Hour) // 2026-07-02
	makeXML := func(domName, org, repID string, day time.Time, pol string, withUnmatched bool) []byte {
		extra := ""
		if withUnmatched {
			extra = `
  <record>
    <row><source_ip>198.51.100.77</source_ip><count>5</count><policy_evaluated><disposition>none</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row>
    <identifiers><header_from>` + domName + `</header_from><envelope_from>stray.example</envelope_from></identifiers>
    <auth_results><spf><domain>stray.example</domain><result>pass</result></spf></auth_results>
  </record>`
		}
		return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<feedback xmlns="urn:ietf:params:xml:ns:dmarc-2.0">
  <version>1.0</version>
  <report_metadata><org_name>%s</org_name><email>rua@%s</email><report_id>%s</report_id><date_range><begin>%d</begin><end>%d</end></date_range></report_metadata>
  <policy_published><domain>%s</domain><p>%s</p><sp>%s</sp><adkim>r</adkim><aspf>r</aspf></policy_published>
  <record>
    <row><source_ip>192.0.2.10</source_ip><count>150</count><policy_evaluated><disposition>pass</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row>
    <identifiers><header_from>%s</header_from><envelope_from>%s</envelope_from></identifiers>
    <auth_results>
      <dkim><domain>%s</domain><selector>selector1</selector><result>pass</result></dkim>
      <spf><domain>%s</domain><scope>mfrom</scope><result>pass</result></spf>
    </auth_results>
  </record>%s
</feedback>`, org, org, repID, day.Unix(), day.Add(24*time.Hour-time.Second).Unix(), domName, pol, pol, domName, domName, domName, domName, extra))
	}
	gzipIt := func(b []byte) []byte {
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		_, _ = w.Write(b)
		_ = w.Close()
		return buf.Bytes()
	}

	dir := t.TempDir()
	baseDay := time.Date(2026, 6, 7, 0, 0, 0, 0, time.UTC)

	var files []string
	// Day 1: plain .xml (includes one unmatched third-party row to exercise ClassifySender)
	f1 := filepath.Join(dir, "d1.xml")
	if werr := os.WriteFile(f1, makeXML("northgate.example", "r1.example", "cycle-1", baseDay, "none", true), 0o600); werr != nil {
		t.Fatal(werr)
	}
	files = append(files, f1)

	// Day 2: .xml.gz
	f2 := filepath.Join(dir, "d2.xml.gz")
	if werr := os.WriteFile(f2, gzipIt(makeXML("northgate.example", "r2.example", "cycle-2", baseDay.AddDate(0, 0, 1), "none", false)), 0o600); werr != nil {
		t.Fatal(werr)
	}
	files = append(files, f2)

	// Day 3: .gz
	f3 := filepath.Join(dir, "d3.gz")
	if werr := os.WriteFile(f3, gzipIt(makeXML("northgate.example", "r3.example", "cycle-3", baseDay.AddDate(0, 0, 2), "none", false)), 0o600); werr != nil {
		t.Fatal(werr)
	}
	files = append(files, f3)

	// Day 4: .zip containing both northgate.example and unknown northgate-vans.example
	f4 := filepath.Join(dir, "d4.zip")
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	zw1, _ := zw.Create("northgate.xml")
	_, _ = zw1.Write(makeXML("northgate.example", "r4.example", "cycle-4", baseDay.AddDate(0, 0, 3), "none", false))
	zw2, _ := zw.Create("vans.xml")
	_, _ = zw2.Write(makeXML("northgate-vans.example", "r4.example", "cycle-vans-1", baseDay.AddDate(0, 0, 3), "none", false))
	_ = zw.Close()
	if werr := os.WriteFile(f4, zbuf.Bytes(), 0o600); werr != nil {
		t.Fatal(werr)
	}
	files = append(files, f4)

	// Day 5: .eml
	f5 := filepath.Join(dir, "d5.eml")
	emlAtt := base64.StdEncoding.EncodeToString(gzipIt(makeXML("northgate.example", "r5.example", "cycle-5", baseDay.AddDate(0, 0, 4), "none", false)))
	emlBody := "From: rua@r5.example\r\nTo: dmarc@northgate.example\r\nSubject: DMARC\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n--b1\r\nContent-Type: application/gzip; name=\"d5.xml.gz\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + emlAtt + "\r\n--b1--\r\n"
	if werr := os.WriteFile(f5, []byte(emlBody), 0o600); werr != nil {
		t.Fatal(werr)
	}
	files = append(files, f5)

	// Day 6: synthetic .msg
	f6 := filepath.Join(dir, "d6.msg")
	msgBytes := report.BuildMinimalMSG([]report.MSGAttachment{{
		Filename: "d6.xml.gz",
		Data:     gzipIt(makeXML("northgate.example", "r6.example", "cycle-6", baseDay.AddDate(0, 0, 5), "none", false)),
	}})
	if werr := os.WriteFile(f6, msgBytes, 0o600); werr != nil {
		t.Fatal(werr)
	}
	files = append(files, f6)

	// Days 7..25: .xml so 25 of 30 UTC days are covered under default settings.
	for d := 6; d < 25; d++ {
		f := filepath.Join(dir, fmt.Sprintf("d%d.xml", d+1))
		if werr := os.WriteFile(f, makeXML("northgate.example", "r7.example", fmt.Sprintf("cycle-%d", d+1), baseDay.AddDate(0, 0, d), "none", false), 0o600); werr != nil {
			t.Fatal(werr)
		}
		files = append(files, f)
	}

	imp, err := env.rep.ImportReportFiles(domID, files)
	if err != nil {
		t.Fatalf("ImportReportFiles: %v", err)
	}
	if imp.FilesRead != 25 || imp.NewReports != 25 || imp.FailedCount != 0 {
		t.Fatalf("unexpected import summary across 6 formats: %+v", imp)
	}
	if len(imp.UnknownDomains) != 1 || imp.UnknownDomains[0].PolicyDomain != "northgate-vans.example" {
		t.Fatalf("expected unknown domain northgate-vans.example, got %+v", imp.UnknownDomains)
	}
	select {
	case <-env.host.rdnsCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for rDNS completion")
	}

	// Resolve unknown domain by adding it under client.
	vansID, err := env.rep.ResolveUnknownReportDomain("northgate-vans.example", client.ID, "add")
	if err != nil || vansID <= 0 {
		t.Fatalf("ResolveUnknownReportDomain: id=%d err=%v", vansID, err)
	}

	// Authorise the RUA mailbox and refresh live DNS check today so Rule 5 passes on 2026-07-02.
	if _, err := env.dom.ConfirmReportDestination(domID, "dmarc@northgate.example", "accepted_other"); err != nil {
		t.Fatalf("ConfirmReportDestination: %v", err)
	}

	// Classify unmatched stray sender as not_ours and genuine M365 sender as genuine so gate passes without override.
	dr, err := env.rep.GetDomainReports(domID)
	if err != nil {
		t.Fatalf("GetDomainReports: %v", err)
	}
	if dr.Gate.CanMoveForward {
		t.Fatal("expected gate blocked until stray sender is classified")
	}
	classified := 0
	for _, s := range dr.Senders {
		if s.Classification == "" {
			cls := "not_ours"
			if s.IsMatching {
				cls = "genuine"
			}
			if _, err := env.rep.ClassifySender(domID, s.ID, cls); err != nil {
				t.Fatalf("ClassifySender: %v", err)
			}
			classified++
		}
	}
	if classified != 2 {
		t.Fatalf("expected 2 senders classified, got %d", classified)
	}

	dr, err = env.rep.GetDomainReports(domID)
	if err != nil || !dr.Gate.CanMoveForward {
		t.Fatalf("expected gate ready after classifying stray sender: gate=%+v err=%v", dr.Gate, err)
	}

	// Suggest & confirm Quarantine.
	sugQ, err := env.dom.SuggestNextStage(SuggestStageRequest{
		DomainID:    domID,
		TargetStage: stage.StageQuarantine,
	})
	if err != nil || !strings.Contains(sugQ.Suggestion.Value, "p=quarantine") {
		t.Fatalf("SuggestNextStage Quarantine: sug=%+v err=%v", sugQ, err)
	}
	env.dnsSrv.SetTXTString("_dmarc.northgate.example", sugQ.Suggestion.Value)
	confQ, err := env.dom.ConfirmPublishedRecord(ConfirmPublishedRequest{
		DomainID:      domID,
		TargetStage:   stage.StageQuarantine,
		ExpectedValue: sugQ.Suggestion.Value,
	})
	if err != nil || !confQ.Confirmed || confQ.Domain.CurrentStage != stage.StageQuarantine {
		t.Fatalf("ConfirmPublishedRecord Quarantine: conf=%+v err=%v", confQ, err)
	}

	// Verify open review + Dashboard + backup creation all succeed cleanly.
	if confQ.Domain.OpenReview == nil || confQ.Domain.OpenReview.DueDate == "" {
		t.Fatalf("expected open review after Quarantine move: %+v", confQ.Domain.OpenReview)
	}
	dash, err := env.dash.GetDashboard()
	if err != nil || dash.StageCounts.Quarantine != 1 {
		t.Fatalf("GetDashboard after Quarantine: %+v err=%v", dash, err)
	}
	backupPath := filepath.Join(dir, "backup.db")
	env.host.saveFile = backupPath
	savedBackup, err := env.set.BackupDatabase()
	if err != nil || savedBackup != backupPath {
		t.Fatalf("CreateBackup: path=%q err=%v", savedBackup, err)
	}
}

func TestJ1_RebuildTagsNoOpWhenEqualAndOverrideStays(t *testing.T) {
	e := newUITestEnv(t)
	const dom = "northgate.example"
	e.seedM365(dom, "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@"+dom)
	sum, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: dom})
	if err != nil {
		t.Fatal(err)
	}
	id := sum.Results[0].DomainID
	e.clk.Advance(31 * 24 * time.Hour)

	baseDay := e.clk.NowUTC()
	dir := t.TempDir()
	var repFiles []string
	for i := 1; i <= 30; i++ {
		day := baseDay.AddDate(0, 0, -i)
		b := time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, time.UTC).Unix()
		body := fmt.Sprintf(`<?xml version="1.0"?><feedback>
<report_metadata><org_name>receiver.example</org_name><report_id>j1ui-%d</report_id><date_range><begin>%d</begin><end>%d</end></date_range></report_metadata>
<policy_published><domain>%s</domain><p>none</p><sp>none</sp></policy_published>
<record><row><source_ip>192.0.2.10</source_ip><count>160</count><policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row><identifiers><header_from>%s</header_from></identifiers><auth_results><dkim><domain>%s</domain><selector>selector1</selector><result>pass</result></dkim><spf><domain>%s</domain><result>pass</result></spf></auth_results></record></feedback>`, b, b, b+86399, dom, dom, dom, dom)
		fp := filepath.Join(dir, fmt.Sprintf("rep-%02d.xml", i))
		if err := os.WriteFile(fp, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		repFiles = append(repFiles, fp)
	}
	if _, err := e.rep.ImportReportFiles(id, repFiles); err != nil {
		t.Fatal(err)
	}
	reps, err := e.rep.GetDomainReports(id)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range reps.Senders {
		if _, err := e.rep.ClassifySender(id, s.ID, "genuine"); err != nil {
			t.Fatal(err)
		}
	}
	d, err := e.dom.CheckDomainNow(id)
	if err != nil || d.SavedSuggestion == nil {
		t.Fatalf("setup: err=%v sug=%v", err, d.SavedSuggestion)
	}

	updates := []struct {
		name  string
		rec   string
		check func(DomainDetailDTO) bool
	}{
		{
			name: "ruf",
			rec:  "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@northgate.example; ruf=mailto:forensic@northgate.example; fo=1",
			check: func(d DomainDetailDTO) bool {
				return d.SavedSuggestion != nil && len(d.SavedSuggestion.Expected.RUF) == 1 && d.SavedSuggestion.Expected.RUF[0].Address == "forensic@northgate.example"
			},
		},
		{
			name: "adkim",
			rec:  "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@northgate.example; ruf=mailto:forensic@northgate.example; adkim=s; fo=1",
			check: func(d DomainDetailDTO) bool {
				return d.SavedSuggestion != nil && d.SavedSuggestion.Expected.ADKIM == "s"
			},
		},
		{
			name: "aspf",
			rec:  "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@northgate.example; ruf=mailto:forensic@northgate.example; adkim=s; aspf=s; fo=1",
			check: func(d DomainDetailDTO) bool {
				return d.SavedSuggestion != nil && d.SavedSuggestion.Expected.ASPF == "s"
			},
		},
		{
			name:  "fo",
			rec:   "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@northgate.example; ruf=mailto:forensic@northgate.example; adkim=s; aspf=s; fo=0",
			check: func(d DomainDetailDTO) bool { return d.SavedSuggestion != nil && d.SavedSuggestion.Expected.FO == "0" },
		},
	}
	for _, tc := range updates {
		e.dnsSrv.SetTXTString("_dmarc.northgate.example", tc.rec)
		got, err := e.dom.CheckDomainNow(id)
		if err != nil || !tc.check(got) {
			t.Fatalf("%s did not rebuild: got=%+v err=%v", tc.name, got.SavedSuggestion, err)
		}
	}

	// If the live record already equals the saved one, SuggestionNeedsRebuild stays false and SuggestedAt stays unchanged.
	savedRowBefore, _, err := e.st.GetPendingSuggestion(e.ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	e.clk.Advance(time.Hour)
	if _, err := e.dom.CheckDomainNow(id); err != nil {
		t.Fatal(err)
	}
	savedRowAfter, hasAfter, err := e.st.GetPendingSuggestion(e.ctx, id)
	if err != nil || !hasAfter {
		t.Fatalf("expected saved suggestion retained after unchanged recheck: has=%v err=%v", hasAfter, err)
	}
	if err != nil {
		t.Fatal(err)
	}
	if !savedRowAfter.SuggestedAt.Equal(savedRowBefore.SuggestedAt) {
		t.Fatalf("expected suggestion NOT to rebuild when live equals saved (%v != %v)", savedRowAfter.SuggestedAt, savedRowBefore.SuggestedAt)
	}

	// If report authorisation fails while still at Monitor, the non-overridden suggestion is withdrawn (WithdrawnSuggestion populated).
	e.dnsSrv.SetTXTString("_dmarc.northgate.example", "v=DMARC1; p=none; sp=none; rua=mailto:rua@other.example")
	broken, err := e.dom.CheckDomainNow(id)
	if err != nil {
		t.Fatal(err)
	}
	if broken.SavedSuggestion != nil || broken.WithdrawnSuggestion == nil {
		t.Fatalf("expected withdrawn suggestion when SPF breaks: saved=%v withdrawn=%v", broken.SavedSuggestion, broken.WithdrawnSuggestion)
	}

	// An overridden suggestion stays visible even when checks fail.
	if _, err := e.dom.SuggestNextStage(SuggestStageRequest{
		DomainID:       id,
		TargetStage:    stage.StageQuarantine,
		Override:       true,
		OverrideReason: "Emergency migration",
	}); err != nil {
		t.Fatal(err)
	}
	overridden, err := e.dom.GetDomain(id)
	if err != nil || overridden.SavedSuggestion == nil || overridden.WithdrawnSuggestion != nil {
		t.Fatalf("expected overridden suggestion to stay active: saved=%v withdrawn=%v err=%v", overridden.SavedSuggestion, overridden.WithdrawnSuggestion, err)
	}
}

func TestJ3_CancelStopsActiveAndQueuedAndReportsUnread(t *testing.T) {
	e := newUITestEnv(t)
	const dom = "northgate.example"
	e.seedM365(dom, "v=DMARC1; p=none; rua=mailto:quarantine@"+dom)
	sum, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: dom})
	if err != nil {
		t.Fatal(err)
	}
	id := sum.Results[0].DomainID

	makeBatch := func(tag string, count int) []string {
		dir := t.TempDir()
		out := make([]string, 0, count)
		for i := 1; i <= count; i++ {
			b := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC).AddDate(0, 0, i).Unix()
			xml := fmt.Sprintf(`<?xml version="1.0"?><feedback><report_metadata><org_name>r.example</org_name><report_id>%s-%d</report_id><date_range><begin>%d</begin><end>%d</end></date_range></report_metadata><policy_published><domain>%s</domain><p>none</p><sp>none</sp></policy_published><record><row><source_ip>192.0.2.10</source_ip><count>10</count><policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row><identifiers><header_from>%s</header_from></identifiers><auth_results><dkim><domain>%s</domain><selector>selector1</selector><result>pass</result></dkim></auth_results></record></feedback>`, tag, i, b, b+86399, dom, dom, dom)
			p := filepath.Join(dir, fmt.Sprintf("%s-%03d.xml", tag, i))
			if werr := os.WriteFile(p, []byte(xml), 0o600); werr != nil {
				t.Fatal(werr)
			}
			out = append(out, p)
		}
		return out
	}

	b1 := makeBatch("first", 120)
	b2 := makeBatch("second", 15)

	var (
		wg         sync.WaitGroup
		s1, s2     ImportSummaryDTO
		err1, err2 error
	)
	wg.Add(2)
	go func() { defer wg.Done(); s1, err1 = e.rep.ImportReportFiles(id, b1) }()
	time.Sleep(15 * time.Millisecond)
	go func() { defer wg.Done(); s2, err2 = e.rep.ImportReportFiles(id, b2) }()
	time.Sleep(10 * time.Millisecond)
	if !e.rep.CancelImport() {
		t.Fatal("expected CancelImport to report active/queued upload")
	}
	wg.Wait()

	if err1 != nil || err2 != nil {
		t.Fatalf("unexpected errors: err1=%v err2=%v", err1, err2)
	}
	if !s1.Cancelled || s1.UnreadFiles == 0 {
		t.Errorf("expected first upload cancelled with unread files > 0, got %+v", s1)
	}
	if !s2.Cancelled || s2.UnreadFiles != len(b2) {
		t.Errorf("expected queued upload cancelled with all %d unread, got %+v", len(b2), s2)
	}
}

func TestJ4_SingleCheckSyncAndRestoreClearsSessionState(t *testing.T) {
	e := newUITestEnv(t)
	bk := filepath.Join(t.TempDir(), "empty.db")
	if err := e.st.Backup(e.ctx, bk); err != nil {
		t.Fatal(err)
	}

	e.seedM365("northgate.example", "")
	sum, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: "northgate.example"})
	if err != nil || sum.FailCount != 1 {
		t.Fatalf("initial bulk fail: sum=%+v err=%v", sum, err)
	}
	id := sum.Results[0].DomainID

	// Fix DMARC and recheck via Domain screen -> Check screen summary updates from Fail to Pass.
	e.dnsSrv.SetTXTString("_dmarc.northgate.example", "v=DMARC1; p=none; rua=mailto:dmarc@northgate.example")
	if _, err := e.dom.CheckDomainNow(id); err != nil {
		t.Fatal(err)
	}
	latest, err := e.chk.GetLatestCheckSummary()
	if err != nil || latest.FailCount != 0 || (latest.PassCount+latest.NotesCount) != 1 || latest.Results[0].OverallStatus == "fail" {
		t.Fatalf("expected Check summary synced after Domain recheck, got %+v err=%v", latest, err)
	}

	// Stage pendingUnknown, pendingIPs, and activeDomainID, then restore empty backup -> all cleared.
	e.bSetTestSessionState(id)
	e.host.openFile = bk
	if ok, err := e.set.RestoreDatabase(); err != nil || !ok {
		t.Fatalf("restore: %v %v", ok, err)
	}
	if e.bHasPendingUnknown("stray.example") {
		t.Fatal("pendingUnknown not cleared after restore")
	}
	e.backend.rdnsMu.Lock()
	ipsLen := len(e.backend.pendingIPs)
	e.backend.rdnsMu.Unlock()
	if ipsLen != 0 || e.backend.ActiveReportDomain() != 0 {
		t.Fatalf("expected pendingIPs=0 and activeDomainID=0, got ips=%d active=%d", ipsLen, e.backend.ActiveReportDomain())
	}
}

func (e *uiTestEnv) bSetTestSessionState(domID int64) {
	e.backend.SetActiveReportDomain(domID)
	e.backend.rdnsMu.Lock()
	e.backend.pendingIPs = []string{"192.0.2.50"}
	e.backend.rdnsMu.Unlock()
	e.backend.importMu.Lock()
	e.backend.pendingUnknown["stray.example"] = []report.ParsedReport{{PolicyDomain: "stray.example"}}
	e.backend.importMu.Unlock()
}

func (e *uiTestEnv) bHasPendingUnknown(pd string) bool {
	e.backend.importMu.Lock()
	defer e.backend.importMu.Unlock()
	return len(e.backend.pendingUnknown[pd]) > 0
}

func TestJ8_GetThirdPartyNoticesReturnsFullTexts(t *testing.T) {
	e := newUITestEnv(t)
	txt, err := e.set.GetThirdPartyNotices()
	if err != nil {
		t.Fatalf("GetThirdPartyNotices: %v", err)
	}
	for _, sub := range []string{"MIT License", "Apache License", "SIL OPEN FONT LICENSE Version 1.1", "SQLite Is Public Domain"} {
		if !strings.Contains(txt, sub) {
			t.Errorf("GetThirdPartyNotices missing %q", sub)
		}
	}
}

func TestJ10_PendingUnknownSurvivesNavigationAndSecondUpload(t *testing.T) {
	e := newUITestEnv(t)
	e.seedM365("northgate.example", "v=DMARC1; p=none; rua=mailto:dmarc@northgate.example")
	sum, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: "northgate.example"})
	if err != nil {
		t.Fatal(err)
	}
	id := sum.Results[0].DomainID

	dir := t.TempDir()
	writeUnknown := func(name, domName, repID string) string {
		xml := fmt.Sprintf(`<?xml version="1.0"?><feedback><report_metadata><org_name>r.example</org_name><report_id>%s</report_id><date_range><begin>1780272000</begin><end>1780358399</end></date_range></report_metadata><policy_published><domain>%s</domain><p>none</p><sp>none</sp></policy_published><record><row><source_ip>192.0.2.10</source_ip><count>10</count><policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row><identifiers><header_from>%s</header_from></identifiers><auth_results><dkim><domain>%s</domain><selector>selector1</selector><result>pass</result></dkim></auth_results></record></feedback>`, repID, domName, domName, domName)
		p := filepath.Join(dir, name)
		if werr := os.WriteFile(p, []byte(xml), 0o600); werr != nil {
			t.Fatal(werr)
		}
		return p
	}

	if _, err := e.rep.ImportReportFiles(id, []string{writeUnknown("u1.xml", "unknown-one.example", "u1")}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.rep.ImportReportFiles(id, []string{writeUnknown("u2.xml", "unknown-two.example", "u2")}); err != nil {
		t.Fatal(err)
	}

	// Re-fetching reports (simulating returning from another screen) keeps both pending unknown domains.
	dr, err := e.rep.GetDomainReports(id)
	if err != nil || len(dr.PendingUnknownDomains) != 2 {
		t.Fatalf("expected 2 pending unknown domains on GetDomainReports, got %+v err=%v", dr.PendingUnknownDomains, err)
	}
	list, err := e.rep.GetPendingUnknownDomains()
	if err != nil || len(list) != 2 {
		t.Fatalf("expected 2 from GetPendingUnknownDomains, got %+v err=%v", list, err)
	}

	if _, err := e.rep.ResolveUnknownReportDomain("unknown-one.example", 0, "ignore"); err != nil {
		t.Fatal(err)
	}
	after, err := e.rep.GetPendingUnknownDomains()
	if err != nil || len(after) != 1 || after[0].PolicyDomain != "unknown-two.example" {
		t.Fatalf("expected only unknown-two.example left, got %+v err=%v", after, err)
	}
}

func TestSmaller6_OverlappingRDNSCombinesProgressAndPending(t *testing.T) {
	e := newUITestEnv(t)
	// Seed one successful PTR and one NXDOMAIN/unresolved IP across two overlapping runs.
	e.dnsSrv.SetPTR("10.2.0.192.in-addr.arpa", "mail-uk1.outbound.protection.outlook.com")
	e.dnsSrv.SetA("mail-uk1.outbound.protection.outlook.com", "192.0.2.10")

	e.backend.beginRDNSBatch([]string{"192.0.2.10"})
	e.backend.beginRDNSBatch([]string{"203.0.113.55"})

	// First run finishes while second run is still active -> rdnsRunning must stay true and pendingIPs still track the active run!
	if _, done := e.backend.finishRDNSBatch([]string{"192.0.2.10"}, sender.RDNSStats{LookedUp: 1, Confirmed: 1}); done {
		t.Fatal("expected rDNS to remain in progress while second overlapping batch is still running")
	}
	e.backend.rdnsMu.Lock()
	runningMid := e.backend.rdnsRunning
	pendingMid := append([]string(nil), e.backend.pendingIPs...)
	e.backend.rdnsMu.Unlock()
	if !runningMid || len(pendingMid) != 1 || pendingMid[0] != "203.0.113.55" {
		t.Fatalf("unexpected mid-overlap state: running=%v pending=%v", runningMid, pendingMid)
	}

	// Second run finishes with pending IP -> combined stats and pendingIPs reported.
	combined, done := e.backend.finishRDNSBatch([]string{"203.0.113.55"}, sender.RDNSStats{LookedUp: 1, Failed: 1, PendingIPs: []string{"203.0.113.55"}})
	if !done {
		t.Fatal("expected second finish to complete combined batch")
	}
	if combined.LookedUp != 2 || combined.Confirmed != 1 || combined.Failed != 1 || len(combined.PendingIPs) != 1 || combined.PendingIPs[0] != "203.0.113.55" {
		t.Fatalf("unexpected combined rDNS stats: %+v", combined)
	}
}

func TestSmaller2_DisplayDatesUseDayMonthYearFormat(t *testing.T) {
	e := newUITestEnv(t) // 2026-06-01 -> +1 month review = 2026-07-01 -> "1 Jul 2026"
	e.seedM365("northgate.example", "v=DMARC1; p=none; rua=mailto:dmarc@northgate.example")
	sum, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: "northgate.example"})
	if err != nil {
		t.Fatal(err)
	}
	id := sum.Results[0].DomainID

	// Next day -> Rule 5 check fails "today" check and cites "1 Jun 2026" & "2 Jun 2026".
	e.clk.Advance(24 * time.Hour)
	det, err := e.dom.GetDomain(id)
	if err != nil {
		t.Fatal(err)
	}
	if det.StageSince != "1 Jun 2026" {
		t.Errorf("StageSince = %q, want %q", det.StageSince, "1 Jun 2026")
	}
	if len(det.Gate.Rules) >= 5 {
		r5 := det.Gate.Rules[4].Summary
		if !strings.Contains(r5, "1 Jun 2026") || !strings.Contains(r5, "2 Jun 2026") {
			t.Errorf("Rule 5 summary did not use '2 Jan 2006' date format: %q", r5)
		}
	}

	// Stay one month -> review due 2 Jul 2026 shown as "2 Jul 2026".
	det, err = e.dom.StayAtStageOneMonth(id, "Wait a bit")
	if err != nil || det.OpenReview == nil {
		t.Fatalf("StayAtStageOneMonth: det=%+v err=%v", det, err)
	}
	if det.OpenReview.DueDate != "2 Jul 2026" {
		t.Errorf("OpenReview.DueDate = %q, want %q", det.OpenReview.DueDate, "2 Jul 2026")
	}
}

func TestK3_OverriddenSuggestionWithFailedRebuildWithdrawnUntilRecheck(t *testing.T) {
	e := newUITestEnv(t)
	const dom = "northgate.example"
	e.seedM365(dom, "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@"+dom)
	sum, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: dom})
	if err != nil {
		t.Fatal(err)
	}
	id := sum.Results[0].DomainID

	// With 0 reports, Rule 3 is Waiting and LowVolumeWarning is hidden (M2).
	preGate, err := e.rep.GetDomainReports(id)
	if err != nil {
		t.Fatal(err)
	}
	if !preGate.Gate.Rules[2].Waiting || preGate.Gate.Rules[2].Passed {
		t.Fatalf("expected Rule 3 waiting with 0 reports, got %+v", preGate.Gate.Rules[2])
	}
	if preGate.Gate.LowVolumeWarning {
		t.Fatalf("expected LowVolumeWarning=false with 0 reports, got true: %q", preGate.Gate.LowVolumeMessage)
	}

	// Import 1 low-volume report (5 emails < 100) so LowVolumeWarning applies realistically.
	xmlPath := filepath.Join(t.TempDir(), "lowvol.xml")
	xmlBody := `<?xml version="1.0" encoding="UTF-8"?>
<feedback>
  <report_metadata><org_name>receiver.example</org_name><email>rua@receiver.example</email><report_id>k3-low</report_id><date_range><begin>1780272000</begin><end>1780358400</end></date_range></report_metadata>
  <policy_published><domain>northgate.example</domain><adkim>r</adkim><aspf>r</aspf><p>none</p><sp>none</sp></policy_published>
  <record>
    <row><source_ip>192.0.2.10</source_ip><count>5</count><policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row>
    <identifiers><header_from>northgate.example</header_from></identifiers>
    <auth_results><dkim><domain>northgate.example</domain><result>pass</result><selector>selector1</selector></dkim><spf><domain>northgate.example</domain><result>pass</result></spf></auth_results>
  </record>
</feedback>`
	if err := os.WriteFile(xmlPath, []byte(xmlBody), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := e.rep.ImportReportFiles(id, []string{xmlPath}); err != nil {
		t.Fatal(err)
	}

	// Create an overridden suggestion for Quarantine while volume is low (with LowVolumeAck).
	_, err = e.dom.SuggestNextStage(SuggestStageRequest{
		DomainID:       id,
		TargetStage:    stage.StageQuarantine,
		Override:       true,
		OverrideReason: "Approved early rollout",
		LowVolumeAck:   true,
	})
	if err != nil {
		t.Fatalf("SuggestNextStage override: %v", err)
	}
	// Clear LowVolumeAck so Gate's LowVolumeWarning triggers rebuild error when live RUA changes next day.
	ps, ok, err := e.st.GetPendingSuggestion(e.ctx, id)
	if err != nil || !ok {
		t.Fatalf("GetPendingSuggestion: ok=%v err=%v", ok, err)
	}
	ps.LowVolumeAck = false
	if err := e.st.SavePendingSuggestion(e.ctx, ps); err != nil {
		t.Fatalf("SavePendingSuggestion: %v", err)
	}

	e.dnsSrv.SetTXTString("_dmarc."+dom, "v=DMARC1; p=none; sp=none; rua=mailto:dmarcreports@"+dom)
	if _, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: dom}); err != nil {
		t.Fatal(err)
	}
	e.clk.Advance(24 * time.Hour)

	det, err := e.dom.GetDomain(id)
	if err != nil {
		t.Fatal(err)
	}
	if det.SavedSuggestion != nil {
		t.Fatalf("expected failed rebuild on overridden suggestion to withdraw SavedSuggestion, got %+v", det.SavedSuggestion)
	}
	if det.WithdrawnSuggestion == nil || !det.WithdrawnNeedsRecheck {
		t.Fatalf("expected WithdrawnSuggestion and WithdrawnNeedsRecheck=true, got withdrawn=%+v flag=%v", det.WithdrawnSuggestion, det.WithdrawnNeedsRecheck)
	}
}

func TestK7_DashboardReportsAndOneMonthReview(t *testing.T) {
	e := newUITestEnv(t)
	e.seedM365("northgate.example", "v=DMARC1; p=quarantine;")
	e.seedM365("alt.example", "v=DMARC1; p=none; rua=mailto:dmarc@thirdparty.example")
	e.dnsSrv.SetNS("thirdparty.example", "ns1.northgate.example", "ns2.northgate.example")

	sum, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: "northgate.example\nalt.example"})
	if err != nil {
		t.Fatal(err)
	}
	var ngID int64
	for _, r := range sum.Results {
		if r.FQDN == "northgate.example" {
			ngID = r.DomainID
		}
	}

	dash, err := e.dash.GetDashboard()
	if err != nil {
		t.Fatal(err)
	}
	actions := map[string]string{}
	for _, d := range dash.Domains {
		actions[d.FQDN] = d.NextAction
	}
	if actions["northgate.example"] != "Add a report address" {
		t.Errorf("northgate NextAction = %q, want %q", actions["northgate.example"], "Add a report address")
	}
	if actions["alt.example"] != "Authorise its reports" {
		t.Errorf("alt NextAction = %q, want %q", actions["alt.example"], "Authorise its reports")
	}

	repDTO, err := e.rep.GetDomainReports(ngID)
	if err != nil {
		t.Fatal(err)
	}
	if !repDTO.NeedsReportAddress {
		t.Errorf("expected NeedsReportAddress=true on DomainReportsDTO")
	}

	det, err := e.dom.GetDomain(ngID)
	if err != nil {
		t.Fatal(err)
	}
	if !det.NeedsReportAddress || det.SavedSuggestion == nil {
		t.Fatalf("expected NeedsReportAddress and SavedSuggestion, got %+v", det.SavedSuggestion)
	}

	e.dnsSrv.SetTXTString("_dmarc.northgate.example", det.SavedSuggestion.Value)
	c, err := e.dom.ConfirmPublishedRecord(ConfirmPublishedRequest{
		DomainID:      ngID,
		TargetStage:   det.SavedSuggestion.TargetStage,
		ExpectedValue: det.SavedSuggestion.Value,
	})
	if err != nil || !c.Confirmed {
		t.Fatalf("ConfirmPublishedRecord: %+v err=%v", c, err)
	}
	if len(c.Domain.History) == 0 || !strings.Contains(c.Domain.History[0].Summary, "report address") {
		t.Errorf("expected report address recorded in history, got %+v", c.Domain.History)
	}
	if c.Domain.OpenReview == nil || c.Domain.OpenReview.DueDate != "1 Jul 2026" {
		t.Errorf("expected 1 month review (1 Jul 2026), got %+v", c.Domain.OpenReview)
	}
}

func TestK4_UploadSummariesPersistUntilDismissedAndClearOnRestore(t *testing.T) {
	e := newUITestEnv(t)
	e.seedM365("northgate.example", "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@northgate.example")
	if _, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: "northgate.example"}); err != nil {
		t.Fatal(err)
	}

	// Backup clean DB before uploading bad report.
	bk := filepath.Join(t.TempDir(), "clean-backup.db")
	if err := e.backend.st.Backup(e.ctx, bk); err != nil {
		t.Fatalf("backup: %v", err)
	}

	badFile := filepath.Join(t.TempDir(), "broken.xml")
	if err := os.WriteFile(badFile, []byte("<not-valid-dmarc-xml"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum, err := e.rep.ImportReportFiles(0, []string{badFile})
	if err != nil {
		t.Fatal(err)
	}
	if sum.FailedCount != 1 || sum.UploadID <= 0 {
		t.Fatalf("expected 1 failed file and positive UploadID, got %+v", sum)
	}

	// Persists across GetUploadState queries (screen switch).
	state, err := e.rep.GetUploadState()
	if err != nil {
		t.Fatal(err)
	}
	if state.InProgress || len(state.Summaries) != 1 || state.Summaries[0].UploadID != sum.UploadID || len(state.Summaries[0].Failures) != 1 {
		t.Fatalf("unexpected GetUploadState: %+v", state)
	}

	// Dismissing removes it.
	if err := e.rep.DismissUploadSummary(sum.UploadID); err != nil {
		t.Fatal(err)
	}
	stateAfterDismiss, err := e.rep.GetUploadState()
	if err != nil || len(stateAfterDismiss.Summaries) != 0 {
		t.Fatalf("expected 0 summaries after dismiss, got %+v err=%v", stateAfterDismiss, err)
	}

	// Re-import and restore DB -> cleared on restore.
	sum2, err := e.rep.ImportReportFiles(0, []string{badFile})
	if err != nil || sum2.UploadID <= 0 {
		t.Fatalf("second import failed: %+v err=%v", sum2, err)
	}
	e.host.openFile = bk
	if ok, err := e.set.RestoreDatabase(); err != nil || !ok {
		t.Fatalf("restore: %v %v", ok, err)
	}
	stateAfterRestore, err := e.rep.GetUploadState()
	if err != nil || len(stateAfterRestore.Summaries) != 0 {
		t.Fatalf("expected summaries cleared after restore, got %+v err=%v", stateAfterRestore, err)
	}
}

func TestM3_ConfirmReportAddressWhileFixingRecordsKeepsStageAndHistory(t *testing.T) {
	e := newUITestEnv(t)
	const dom = "northgate.example"
	e.seedM365(dom, "v=DMARC1; p=quarantine")
	for _, sel := range []string{"selector1", "selector2"} {
		e.dnsSrv.Delete(sel+"._domainkey."+dom, dns.TypeCNAME)
	}
	sum, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: dom})
	if err != nil {
		t.Fatal(err)
	}
	id := sum.Results[0].DomainID

	dash, err := e.dash.GetDashboard()
	if err != nil {
		t.Fatal(err)
	}
	if dash.Domains[0].NextAction != "Publish DKIM" {
		t.Fatalf("Dashboard NextAction=%q, want %q (failing record first)", dash.Domains[0].NextAction, "Publish DKIM")
	}

	d := e.mustDomain(t, id)
	if !d.NeedsReportAddress || d.SavedSuggestion == nil {
		t.Fatalf("expected NeedsReportAddress and SavedSuggestion, got %+v", d.SavedSuggestion)
	}
	if !strings.Contains(d.SavedSuggestion.Value, "p=quarantine") {
		t.Fatalf("expected p=quarantine preserved, got %q", d.SavedSuggestion.Value)
	}

	e.dnsSrv.SetTXTString("_dmarc."+dom, d.SavedSuggestion.Value)
	conf, err := e.dom.ConfirmPublishedRecord(ConfirmPublishedRequest{
		DomainID:      id,
		TargetStage:   d.SavedSuggestion.TargetStage,
		ExpectedValue: d.SavedSuggestion.Value,
	})
	if err != nil || !conf.Confirmed {
		t.Fatalf("ConfirmPublishedRecord: %+v err=%v", conf, err)
	}
	if conf.Domain.CurrentStage != stage.StageFixRecords {
		t.Fatalf("CurrentStage=%s want fix_records", conf.Domain.CurrentStage)
	}
	if conf.Domain.OpenReview != nil {
		t.Fatalf("expected no review/stage clock scheduled at fix_records, got %+v", conf.Domain.OpenReview)
	}
	if len(conf.Domain.History) == 0 || !strings.Contains(conf.Domain.History[0].Summary, "report address") {
		t.Fatalf("expected History entry for report address confirmation, got %+v", conf.Domain.History)
	}
}

func TestM8_ImportPartialAttachedEmailsSkippedNotFailed(t *testing.T) {
	e := newUITestEnv(t)
	dom := "northgate.example"
	e.seedM365(dom, "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@"+dom)
	sum, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: dom})
	if err != nil {
		t.Fatal(err)
	}
	id := sum.Results[0].DomainID

	rep := finalReport(dom, "none", e.clk.NowUTC().AddDate(0, 0, -1), "")
	innerRep := fmt.Sprintf("From: noreply@receiver.example\r\nSubject: DMARC\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"IN\"\r\n\r\n--IN\r\nContent-Type: text/xml; name=\"r.xml\"\r\nContent-Disposition: attachment; filename=\"r.xml\"\r\n\r\n%s\r\n--IN--\r\n", rep)
	innerPlain := "From: help@msp.example\r\nSubject: Quick note\r\nContent-Type: text/plain\r\n\r\nNot a report.\r\n"
	outer := fmt.Sprintf("From: forward@msp.example\r\nSubject: Combined\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"OUT\"\r\n\r\n--OUT\r\nContent-Type: message/rfc822; name=\"rep.eml\"\r\n\r\n%s\r\n--OUT\r\nContent-Type: message/rfc822; name=\"chat.eml\"\r\n\r\n%s\r\n--OUT--\r\n", innerRep, innerPlain)

	p := filepath.Join(t.TempDir(), "partial.eml")
	if err := os.WriteFile(p, []byte(outer), 0o600); err != nil {
		t.Fatal(err)
	}
	imp, err := e.rep.ImportReportFiles(id, []string{p})
	if err != nil {
		t.Fatal(err)
	}
	if imp.NewReports != 1 || imp.FailedCount != 0 || imp.SkippedCount != 1 || len(imp.Skipped) != 1 {
		t.Fatalf("expected 1 new report, 0 failed, 1 skipped; got %+v", imp)
	}
}

func TestN7AndEstateBackend_NotesEstateClientCheckAndMove(t *testing.T) {
	e := newUITestEnv(t)

	// N7: multiline notes up to 500 chars preserved and plain text kept intact.
	longNote := "Line one\r\nLine two <script>alert(1)</script>\n" + strings.Repeat("x", 500)
	c1, err := e.dash.CreateClient("Beta Ltd", "First line\nSecond line", "")
	if err != nil {
		t.Fatal(err)
	}
	if c1.Notes != "First line\nSecond line" {
		t.Fatalf("CreateClient notes = %q", c1.Notes)
	}
	c2, err := e.dash.CreateClient("Alpha Co <b>", longNote, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(c2.Notes, "\n") || len([]rune(c2.Notes)) > 500 {
		t.Fatalf("CreateClient multiline clamp failed: len=%d notes=%q", len([]rune(c2.Notes)), c2.Notes)
	}

	e.seedM365("northgate.example", "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@northgate.example")
	e.seedM365("fernhill.example", "v=DMARC1; p=none")
	if _, err := e.chk.StartBulkCheck(StartBulkCheckRequest{ClientID: c1.ID, RawInput: "northgate.example"}); err != nil {
		t.Fatal(err)
	}
	// Adding an already-assigned domain under another client leaves it in c1 and flags AlreadyInOtherClient.
	chk2, err := e.chk.StartBulkCheck(StartBulkCheckRequest{ClientID: c2.ID, RawInput: "northgate.example\nfernhill.example"})
	if err != nil {
		t.Fatal(err)
	}
	foundOther := false
	var ngID int64
	for _, r := range chk2.Results {
		if r.FQDN == "northgate.example" {
			foundOther = r.AlreadyInOtherClient && r.ClientID == c1.ID && r.ClientName == "Beta Ltd"
			ngID = r.DomainID
		}
	}
	if !foundOther || ngID == 0 {
		t.Fatalf("expected northgate.example left under Beta Ltd with AlreadyInOtherClient, got %+v", chk2.Results)
	}

	// Estate hides empty Unassigned and orders Alpha Co before Beta Ltd.
	est, err := e.dash.GetEstate()
	if err != nil {
		t.Fatal(err)
	}
	if len(est.Groups) != 2 || est.Groups[0].Name != "Alpha Co <b>" || est.Groups[1].Name != "Beta Ltd" {
		t.Fatalf("unexpected estate groups: %+v", est.Groups)
	}

	// MoveDomainsToClient reassigns cleanly, and CheckClientDomains checks only that client.
	if err := e.chk.MoveDomainsToClient(c2.ID, []int64{ngID}); err != nil {
		t.Fatal(err)
	}
	cd, err := e.dash.GetClient(c2.ID)
	if err != nil || cd.DomainCount != 2 {
		t.Fatalf("GetClient after move: %+v err=%v", cd, err)
	}
	cc, err := e.chk.CheckClientDomains(c2.ID)
	if err != nil || cc.Total != 2 {
		t.Fatalf("CheckClientDomains: %+v err=%v", cc, err)
	}
}

func TestN6_DeferredManageSelectorsAndCloseGuard(t *testing.T) {
	e := newUITestEnv(t)
	e.seedM365("northgate.example", "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@northgate.example")
	sum, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: "northgate.example"})
	if err != nil {
		t.Fatal(err)
	}
	id := sum.Results[0].DomainID

	if _, err := e.dom.UpdateDomainSettings(UpdateDomainSettingsRequest{
		DomainID:            id,
		TargetPolicy:        "reject",
		CustomSelectors:     []string{"selector1"},
		SyncCustomSelectors: true,
	}); err == nil {
		t.Fatal("expected selector1 custom selector to be rejected")
	}

	e.dnsSrv.SetTXTString("s1._domainkey.northgate.example.", `"v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0"`)
	upd, err := e.dom.UpdateDomainSettings(UpdateDomainSettingsRequest{
		DomainID:            id,
		TargetPolicy:        "reject",
		CustomSelectors:     []string{"s1", "s2"},
		SyncCustomSelectors: true,
	})
	if err != nil {
		t.Fatalf("UpdateDomainSettings batch selectors: %v", err)
	}
	if len(upd.CustomSelectors) != 2 {
		t.Fatalf("expected 2 custom selectors, got %+v", upd.CustomSelectors)
	}
	upd2, err := e.dom.UpdateDomainSettings(UpdateDomainSettingsRequest{
		DomainID:            id,
		TargetPolicy:        "reject",
		CustomSelectors:     []string{"s1"},
		SyncCustomSelectors: true,
	})
	if err != nil || len(upd2.CustomSelectors) != 1 || upd2.CustomSelectors[0].Selector != "s1" {
		t.Fatalf("expected selector removal on Save changes, got %+v err=%v", upd2.CustomSelectors, err)
	}

	e.set.SetHasUnsavedChanges(true)
	if !e.backend.HasUnsavedChanges() {
		t.Fatal("expected HasUnsavedChanges true")
	}
	e.set.ConfirmCloseApp()
	if e.backend.HasUnsavedChanges() {
		t.Fatal("expected ConfirmCloseApp to clear HasUnsavedChanges")
	}
}

func TestN8_AppearancePersistence(t *testing.T) {
	e := newUITestEnv(t)
	s, err := e.set.GetSettings()
	if err != nil {
		t.Fatal(err)
	}
	if s.Appearance != "system" {
		t.Fatalf("default Appearance = %q, want system", s.Appearance)
	}
	for _, mode := range []string{"dark", "light", "system"} {
		upd, err := e.set.SetAppearance(mode)
		if err != nil || upd.Appearance != mode {
			t.Fatalf("SetAppearance(%q): %+v err=%v", mode, upd, err)
		}
	}
	if _, err := e.set.SetAppearance("neon"); err == nil {
		t.Fatal("expected invalid appearance mode to fail")
	}
}

func TestN9_UndoRemovedConfirmedDestination(t *testing.T) {
	e := newUITestEnv(t)
	e.dnsSrv.SetTXTString("_dmarc.northgate-vans.example", "v=DMARC1; p=none; rua=mailto:quarantine@northgate.example")
	e.dnsSrv.SetTXTString("northgate-vans.example._report._dmarc.northgate.example", "v=DMARC1")
	sum, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: "northgate-vans.example"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.dom.ConfirmReportDestination(sum.Results[0].DomainID, "quarantine@northgate.example", "shared_client"); err != nil {
		t.Fatal(err)
	}
	before, err := e.set.GetSettings()
	if err != nil || len(before.ConfirmedDestinations) != 1 {
		t.Fatalf("expected 1 confirmed destination, got %+v err=%v", before.ConfirmedDestinations, err)
	}
	removed := before.ConfirmedDestinations[0]

	afterDel, err := e.set.RemoveConfirmedDestination(removed.ID)
	if err != nil || len(afterDel.ConfirmedDestinations) != 0 {
		t.Fatalf("expected 0 confirmed destinations after remove, got %+v err=%v", afterDel.ConfirmedDestinations, err)
	}

	restored, err := e.set.RestoreConfirmedDestination(removed)
	if err != nil || len(restored.ConfirmedDestinations) != 1 {
		t.Fatalf("expected 1 confirmed destination after undo restore, got %+v err=%v", restored.ConfirmedDestinations, err)
	}
	got := restored.ConfirmedDestinations[0]
	if got.SourceOrgDomain != removed.SourceOrgDomain || got.ReceivingAddress != removed.ReceivingAddress ||
		got.Kind != removed.Kind || !got.ConfirmedAt.Equal(removed.ConfirmedAt) {
		t.Fatalf("restored destination mismatch: got %+v want %+v", got, removed)
	}
}

func TestChecks_Scale200Clients2000DomainsHTMLAndEmptyClient(t *testing.T) {
	e := newUITestEnv(t)

	// 1. HTML-containing client name and note + zero-domain client.
	htmlClient, err := e.dash.CreateClient(`Acme <script>alert("xss")</script> Ltd`, "Line 1 <img src=x onerror=alert(1)>\nLine 2 & Co", "")
	if err != nil {
		t.Fatalf("CreateClient HTML: %v", err)
	}
	emptyClient, err := e.dash.CreateClient("Zero Domains Client", "No domains assigned yet.", "")
	if err != nil {
		t.Fatalf("CreateClient empty: %v", err)
	}

	clientIDs := []int64{htmlClient.ID}
	for i := 2; i < 200; i++ {
		c, cerr := e.dash.CreateClient(fmt.Sprintf("Client %03d", i), fmt.Sprintf("Note line 1 for client %d\nChange window: Friday", i), "")
		if cerr != nil {
			t.Fatalf("CreateClient %d: %v", i, cerr)
		}
		if i != 199 || c.ID != emptyClient.ID {
			clientIDs = append(clientIDs, c.ID)
		}
	}

	// Create 2,000 domains across the 199 non-empty clients (keeping emptyClient at 0 domains).
	for d := 0; d < 2000; d++ {
		cid := clientIDs[d%len(clientIDs)]
		fqdn := fmt.Sprintf("d%04d.example", d)
		if _, err := e.st.CreateDomain(e.ctx, cid, fqdn, fqdn); err != nil {
			t.Fatalf("CreateDomain %s: %v", fqdn, err)
		}
	}

	t0 := time.Now()
	est, err := e.dash.GetEstate()
	estElapsed := time.Since(t0)
	if err != nil {
		t.Fatalf("GetEstate at 200c/2000d: %v", err)
	}
	if est.TotalClients != 200 || est.TotalDomains != 2000 {
		t.Fatalf("GetEstate totals = (%d clients, %d domains), want (200, 2000)", est.TotalClients, est.TotalDomains)
	}
	if estElapsed > 2*time.Second {
		t.Fatalf("GetEstate took too long for 200 clients / 2,000 domains: %v", estElapsed)
	}

	t1 := time.Now()
	dash, err := e.dash.GetDashboard()
	dashElapsed := time.Since(t1)
	if err != nil {
		t.Fatalf("GetDashboard at 200c/2000d: %v", err)
	}
	if len(dash.Domains) != 2000 {
		t.Fatalf("GetDashboard len=%d, want 2000", len(dash.Domains))
	}
	if dashElapsed > 2*time.Second {
		t.Fatalf("GetDashboard took too long for 200 clients / 2,000 domains: %v", dashElapsed)
	}

	var foundHTML, foundEmpty bool
	for _, g := range est.Groups {
		if g.ID == htmlClient.ID {
			foundHTML = strings.Contains(g.Name, "<script>") && strings.Contains(g.Notes, "<img src=x onerror=alert(1)>")
		}
		if g.ID == emptyClient.ID {
			foundEmpty = g.DomainCount == 0 && len(g.Domains) == 0
		}
	}
	if !foundHTML {
		t.Fatal("HTML client name/note not preserved as plain text in GetEstate")
	}
	if !foundEmpty {
		t.Fatal("empty 0-domain client missing or non-empty in GetEstate")
	}
	ec, err := e.dash.GetClient(emptyClient.ID)
	if err != nil || ec.DomainCount != 0 || len(ec.Domains) != 0 {
		t.Fatalf("GetClient(empty): %+v err=%v", ec, err)
	}
}
