package report

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/unicode"
	"golang.org/x/text/transform"
)

func sampleXML9990(repID, dom string) []byte {
	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<feedback xmlns="urn:ietf:params:xml:ns:dmarc-2.0">
  <version>1.0</version>
  <report_metadata>
    <org_name>receiver.example</org_name>
    <email>dmarc@receiver.example</email>
    <report_id>%s</report_id>
    <date_range>
      <begin>1766534400</begin>
      <end>1766620799</end>
    </date_range>
    <generator>FakeMTA/2.0</generator>
  </report_metadata>
  <policy_published>
    <domain>%s</domain>
    <discovery_method>treewalk</discovery_method>
    <p>none</p>
    <sp>none</sp>
    <np>reject</np>
    <testing>n</testing>
  </policy_published>
  <record>
    <row>
      <source_ip>192.0.2.10</source_ip>
      <count>15</count>
      <policy_evaluated>
        <disposition>pass</disposition>
        <dkim>pass</dkim>
        <spf>pass</spf>
      </policy_evaluated>
    </row>
    <identifiers>
      <header_from>%s</header_from>
      <envelope_from>%s</envelope_from>
    </identifiers>
    <auth_results>
      <dkim>
        <domain>%s</domain>
        <selector>selector1</selector>
        <result>pass</result>
      </dkim>
      <spf>
        <domain>%s</domain>
        <scope>mfrom</scope>
        <result>pass</result>
      </spf>
    </auth_results>
  </record>
</feedback>`, repID, dom, dom, dom, dom, dom))
}

func sampleXML7489(repID, dom string) []byte {
	return []byte(fmt.Sprintf(`<?xml version="1.0"?>
<feedback>
  <report_metadata>
    <org_name>legacy.example</org_name>
    <email>dmarc@legacy.example</email>
    <report_id>%s</report_id>
    <date_range>
      <begin>1766534400</begin>
      <end>1766620800</end>
    </date_range>
  </report_metadata>
  <policy_published>
    <domain>%s</domain>
    <adkim>r</adkim>
    <aspf>r</aspf>
    <p>quarantine</p>
    <sp>quarantine</sp>
    <pct>100</pct>
  </policy_published>
  <record>
    <row>
      <source_ip>2001:db8::10</source_ip>
      <count>7</count>
      <policy_evaluated>
        <disposition>none</disposition>
        <dkim>pass</dkim>
        <spf>fail</spf>
        <reason><type>forwarded</type></reason>
      </policy_evaluated>
    </row>
    <identifiers>
      <header_from>%s</header_from>
    </identifiers>
    <auth_results>
      <dkim>
        <domain>%s</domain>
        <result>pass</result>
      </dkim>
      <spf>
        <domain>forwarder.example</domain>
        <result>pass</result>
      </spf>
    </auth_results>
  </record>
</feedback>`, repID, dom, dom, dom))
}

func makeGzip(b []byte) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	_, _ = gz.Write(b)
	_ = gz.Close()
	return buf.Bytes()
}

func makeZip(entries map[string][]byte) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for k, v := range entries {
		w, _ := zw.Create(k)
		_, _ = w.Write(v)
	}
	_ = zw.Close()
	return buf.Bytes()
}

func TestAllSixFormatsAndOldAndNewSchemas(t *testing.T) {
	xml9990 := sampleXML9990("r-9990", "northgate.example")
	xml7489 := sampleXML7489("r-7489", "northgate.example")

	// 1. .xml (RFC 9990)
	o1 := ExtractBytes(xml9990, "a.xml")
	if len(o1.Reports) != 1 || o1.Reports[0].SchemaFormat != "rfc9990" || o1.Reports[0].Rows[0].Disposition != "pass" {
		t.Fatalf(".xml RFC 9990 failed: %+v", o1)
	}

	// 2. .xml.gz (RFC 7489)
	o2 := ExtractBytes(makeGzip(xml7489), "b.xml.gz")
	if len(o2.Reports) != 1 || o2.Reports[0].SchemaFormat != "rfc7489" || o2.Reports[0].PublishedPct == nil || *o2.Reports[0].PublishedPct != 100 {
		t.Fatalf(".xml.gz RFC 7489 failed: %+v", o2)
	}

	// 3. .gz
	o3 := ExtractBytes(makeGzip(xml9990), "c.gz")
	if len(o3.Reports) != 1 {
		t.Fatalf(".gz failed: %+v", o3)
	}

	// 4. .zip
	o4 := ExtractBytes(makeZip(map[string][]byte{"rep1.xml": xml9990, "rep2.xml.gz": makeGzip(xml7489)}), "d.zip")
	if len(o4.Reports) != 2 {
		t.Fatalf(".zip expected 2 reports, got %+v", o4)
	}

	// 5. .eml
	gzB64 := base64.StdEncoding.EncodeToString(makeGzip(xml9990))
	eml := []byte("From: a@receiver.example\r\nTo: quarantine@northgate.example\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"B\"\r\n\r\n--B\r\nContent-Type: application/gzip; name=\"r.xml.gz\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + gzB64 + "\r\n--B--\r\n")
	o5 := ExtractBytes(eml, "e.eml")
	if len(o5.Reports) != 1 {
		t.Fatalf(".eml failed: %+v", o5)
	}

	// 6. .msg (real MS-CFB OLE2 parsed by richardlehane/mscfb)
	msgBytes := BuildMinimalMSG([]MSGAttachment{
		{Filename: "r-small.xml.gz", Data: makeGzip(xml9990)},
		{Filename: "r-large.xml", Data: append(xml7489, bytes.Repeat([]byte(" "), 5000)...)}, // exercises >4096 regular sectors + <4096 mini sectors!
	})
	o6 := ExtractBytes(msgBytes, "f.msg")
	if len(o6.Reports) != 2 || len(o6.Failures) != 0 {
		t.Fatalf(".msg expected 2 reports with 0 failures, got reports=%d failures=%+v", len(o6.Reports), o6.Failures)
	}
}

func TestHostileXMLDoctypeZipBombUnsafeNamesAndCharsets(t *testing.T) {
	// 1. DOCTYPE / XXE rejected.
	xxe := []byte(`<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><feedback></feedback>`)
	if _, err := ParseXML(xxe, "xxe.xml"); !errors.Is(err, ErrDoctypeRejected) {
		t.Fatalf("expected ErrDoctypeRejected, got %v", err)
	}

	// 2. Gzip bomb (2 MiB of zeros compresses to ~2 KiB -> ratio > 100:1) rejected.
	bombPayload := bytes.Repeat([]byte("A"), 2<<20)
	oBomb := ExtractBytes(makeGzip(bombPayload), "bomb.xml.gz")
	if len(oBomb.Reports) != 0 || len(oBomb.Failures) == 0 || !strings.Contains(oBomb.Failures[0].Reason, "compression ratio") {
		t.Fatalf("expected gzip bomb rejection, got %+v", oBomb)
	}

	// 3. Unsafe zip traversal filename rejected without stopping sibling valid file!
	zipBytes := makeZip(map[string][]byte{
		"../../evil.xml": sampleXML9990("bad", "northgate.example"),
		"good.xml":       sampleXML9990("good", "northgate.example"),
	})
	oZip := ExtractBytes(zipBytes, "mixed.zip")
	if len(oZip.Reports) != 1 || oZip.Reports[0].ReportID != "good" || len(oZip.Failures) != 1 {
		t.Fatalf("expected unsafe zip entry rejected and good entry kept, got %+v", oZip)
	}

	// 4. Non-UTF-8 charsets: ISO-8859-1 and UTF-16LE with BOM.
	latinStr := strings.Replace(string(sampleXML9990("iso-1", "northgate.example")),
		`encoding="UTF-8"`, `encoding="ISO-8859-1"`, 1)
	latinStr = strings.Replace(latinStr, "receiver.example", "Café Mail.example", 1)
	latinBytes, _, err := transform.Bytes(charmap.ISO8859_1.NewEncoder(), []byte(latinStr))
	if err != nil {
		t.Fatalf("encode ISO-8859-1: %v", err)
	}
	repISO, err := ParseXML(latinBytes, "iso.xml")
	if err != nil || repISO.OrgName != "Café Mail.example" {
		t.Fatalf("ISO-8859-1 parse failed: rep=%+v err=%v", repISO, err)
	}

	utf16Bytes, _, err := transform.Bytes(unicode.UTF16(unicode.LittleEndian, unicode.UseBOM).NewEncoder(), sampleXML9990("utf16-1", "northgate.example"))
	if err != nil {
		t.Fatalf("encode UTF-16LE: %v", err)
	}
	repU16, err := ParseXML(utf16Bytes, "utf16.xml")
	if err != nil || repU16.ReportID != "utf16-1" {
		t.Fatalf("UTF-16LE parse failed: rep=%+v err=%v", repU16, err)
	}
}

func TestB6_CoveredUTCDaysLongReportsAndEndTimes(t *testing.T) {
	day1 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

	// 1. Single day ending 23:59:59 -> covers that 1 day.
	d1 := CoveredUTCDays(day1.Unix(), day1.Add(24*time.Hour-time.Second).Unix())
	if len(d1) != 1 || d1[0] != "2026-12-01" {
		t.Fatalf("23:59:59 single day = %v, want [2026-12-01]", d1)
	}

	// 2. Single day ending next midnight 00:00:00 -> covers that 1 day (not day 2!).
	d2 := CoveredUTCDays(day1.Unix(), day1.Add(24*time.Hour).Unix())
	if len(d2) != 1 || d2[0] != "2026-12-01" {
		t.Fatalf("next-midnight single day = %v, want [2026-12-01]", d2)
	}

	// 3. Multi-day report spanning 1 Dec 00:00 .. 3 Dec 23:59:59 -> covers 3 days.
	d3 := CoveredUTCDays(day1.Unix(), day1.Add(72*time.Hour-time.Second).Unix())
	if len(d3) != 3 || d3[0] != "2026-12-01" || d3[1] != "2026-12-02" || d3[2] != "2026-12-03" {
		t.Fatalf("3-day report = %v, want [2026-12-01 2026-12-02 2026-12-03]", d3)
	}

	// 4. Offset window: 1 Dec 13:00 .. 2 Dec 13:00 -> 11h on Dec 1 (<12h, NOT covered), 13h on Dec 2 (>=12h, covered).
	d4 := CoveredUTCDays(day1.Add(13*time.Hour).Unix(), day1.Add(37*time.Hour).Unix())
	if len(d4) != 1 || d4[0] != "2026-12-02" {
		t.Fatalf("11h/13h split = %v, want [2026-12-02]", d4)
	}
}

func TestB8_StreamingOneFileAtATimeAndCancelKeepsStored(t *testing.T) {
	dir := t.TempDir()
	f1 := filepath.Join(dir, "1.xml")
	f2 := filepath.Join(dir, "2-broken.xml")
	f3 := filepath.Join(dir, "3.xml")
	_ = os.WriteFile(f1, sampleXML9990("r1", "northgate.example"), 0o600)
	_ = os.WriteFile(f2, []byte("<broken"), 0o600)
	_ = os.WriteFile(f3, sampleXML9990("r3", "northgate.example"), 0o600)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var stored []string
	var failures int
	err := ProcessFiles(ctx, []string{f1, f2, f3}, func(out ExtractOutcome) error {
		for _, r := range out.Reports {
			stored = append(stored, r.ReportID)
		}
		failures += len(out.Failures)
		// Cancel after processing file 2; file 1 must already be stored and file 3 skipped.
		if out.FileName == "2-broken.xml" {
			cancel()
		}
		return nil
	}, nil)

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if len(stored) != 1 || stored[0] != "r1" || failures != 1 {
		t.Fatalf("expected r1 stored and 1 failure before cancel, got stored=%v failures=%d", stored, failures)
	}
}

func makeEMLWithParts(boundary string, parts ...string) []byte {
	var b bytes.Buffer
	b.WriteString("From: forwarder@msp.example\r\nSubject: Bundled\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"" + boundary + "\"\r\n\r\n")
	for _, p := range parts {
		b.WriteString("--" + boundary + "\r\n")
		b.WriteString(p)
		if !strings.HasSuffix(p, "\r\n") {
			b.WriteString("\r\n")
		}
	}
	b.WriteString("--" + boundary + "--\r\n")
	return b.Bytes()
}

func rfc822Part(filename string, rawEML []byte) string {
	return fmt.Sprintf(
		"Content-Type: message/rfc822; name=%q\r\nContent-Disposition: attachment; filename=%q\r\n\r\n%s\r\n",
		filename, filename, string(rawEML),
	)
}

func octetAttachmentPart(filename, contentType string, raw []byte) string {
	b64 := base64.StdEncoding.EncodeToString(raw)
	return fmt.Sprintf(
		"Content-Type: %s; name=%q\r\nContent-Disposition: attachment; filename=%q\r\nContent-Transfer-Encoding: base64\r\n\r\n%s\r\n",
		contentType, filename, filename, b64,
	)
}

func TestM8_AttachedEmailContainersAndLimits(t *testing.T) {
	xml1 := sampleXML9990("att-1", "northgate.example")
	xml2 := sampleXML9990("att-2", "northgate-vans.example")

	// 1. Both attached .eml (octet-stream) and .msg (octet-stream) and message/rfc822 work inside an email.
	innerEML := makeEMLWithParts("IN1", octetAttachmentPart("r1.xml.gz", "application/gzip", makeGzip(xml1)))
	innerMSG := BuildMinimalMSG([]MSGAttachment{{Filename: "r2.xml", Data: xml2}})
	outerMixed := makeEMLWithParts("OUT1",
		octetAttachmentPart("nested.eml", "application/octet-stream", innerEML),
		octetAttachmentPart("nested.msg", "application/octet-stream", innerMSG),
	)
	outMixed := ExtractBytes(outerMixed, "mixed.eml")
	if len(outMixed.Reports) != 2 || len(outMixed.Failures) != 0 {
		t.Fatalf("expected 2 reports with 0 failures from .eml+.msg attachments, got reports=%d failures=%+v", len(outMixed.Reports), outMixed.Failures)
	}

	// 2. Attachment limit: 500 attachments succeed, 501 fail.
	makeMany := func(n int) []byte {
		parts := make([]string, 0, n+1)
		parts = append(parts, "Content-Type: text/plain\r\n\r\nIntro\r\n")
		for i := 0; i < n; i++ {
			rep := sampleXML9990(fmt.Sprintf("rep-%d", i), "northgate.example")
			child := makeEMLWithParts("CI", octetAttachmentPart("r.xml", "text/xml", rep))
			parts = append(parts, rfc822Part(fmt.Sprintf("r-%d.eml", i), child))
		}
		return makeEMLWithParts("MANY", parts...)
	}
	out500 := ExtractBytes(makeMany(500), "500.eml")
	if len(out500.Reports) != 500 || len(out500.Failures) != 0 {
		t.Fatalf("500 attachments expected 500 reports and 0 failures, got reports=%d failures=%+v", len(out500.Reports), out500.Failures)
	}
	out501 := ExtractBytes(makeMany(501), "501.eml")
	if len(out501.Reports) != 500 || len(out501.Failures) == 0 || !strings.Contains(out501.Failures[0].Reason, "maximum 500 attachments") {
		t.Fatalf("501 attachments expected 500 reports + limit error, got reports=%d failures=%+v", len(out501.Reports), out501.Failures)
	}

	// 3. Four levels of nesting pass (zip -> eml -> attached eml -> zip or gz -> xml), five levels fail.
	innerZipEML := makeEMLWithParts("I4Z", octetAttachmentPart("r.zip", "application/zip", makeZip(map[string][]byte{"r.xml": xml1})))
	innerGzEML := makeEMLWithParts("I4G", octetAttachmentPart("r.xml.gz", "application/gzip", makeGzip(xml2)))
	outerForZip := makeEMLWithParts("O4",
		rfc822Part("one.eml", innerZipEML),
		rfc822Part("two.eml", innerGzEML),
	)
	fourLevelZip := makeZip(map[string][]byte{"outer.eml": outerForZip})
	out4 := ExtractBytes(fourLevelZip, "four.zip")
	if len(out4.Reports) != 2 || len(out4.Failures) != 0 {
		t.Fatalf("4-level nesting expected 2 reports and 0 failures, got reports=%d failures=%+v", len(out4.Reports), out4.Failures)
	}

	tooDeepInner := makeEMLWithParts("I5", octetAttachmentPart("deep.zip", "application/zip", makeZip(map[string][]byte{"r.xml.gz": makeGzip(xml1)})))
	tooDeepOuter := makeEMLWithParts("O5", rfc822Part("deep.eml", tooDeepInner))
	out5Level := ExtractBytes(makeZip(map[string][]byte{"outer.eml": tooDeepOuter}), "five.zip")
	if len(out5Level.Reports) != 0 || len(out5Level.Failures) == 0 || !strings.Contains(out5Level.Failures[0].Reason, "archive nesting exceeded") {
		t.Fatalf("5-level nesting expected archive nesting failure, got reports=%d failures=%+v", len(out5Level.Reports), out5Level.Failures)
	}

	// 4. Partial non-report attached emails are listed as skipped, not failed; all-empty fails.
	plainEML := []byte("From: a@msp.example\r\nSubject: Hi\r\nContent-Type: text/plain\r\n\r\nPlease see attached.\r\n")
	noHeaderEML := []byte("From: a@msp.example\r\nSubject: Plain\r\n\r\nNo Content-Type.\r\n")
	emptyMSG := BuildMinimalMSG(nil)
	partialOuter := makeEMLWithParts("PART",
		rfc822Part("has-report.eml", innerEML),
		rfc822Part("just-chat.eml", plainEML),
		rfc822Part("no-ct.eml", noHeaderEML),
		octetAttachmentPart("empty.msg", "application/octet-stream", emptyMSG),
	)
	outPartial := ExtractBytes(partialOuter, "partial.eml")
	if len(outPartial.Reports) != 1 || len(outPartial.Failures) != 0 || len(outPartial.Skipped) != 3 {
		t.Fatalf("partial outer email expected 1 report, 0 failures, 3 skipped; got reports=%d skipped=%+v failures=%+v",
			len(outPartial.Reports), outPartial.Skipped, outPartial.Failures)
	}
	allEmptyOuter := makeEMLWithParts("ALLEMPTY",
		rfc822Part("just-chat.eml", plainEML),
		rfc822Part("no-ct.eml", noHeaderEML),
	)
	outAllEmpty := ExtractBytes(allEmptyOuter, "all-empty.eml")
	if len(outAllEmpty.Reports) != 0 || len(outAllEmpty.Failures) == 0 {
		t.Fatalf("all-empty attached emails should report failure, got reports=%d failures=%+v", len(outAllEmpty.Reports), outAllEmpty.Failures)
	}
}

func TestM8_DamagedFilesInsideAttachedEmails(t *testing.T) {
	goodXML := sampleXML9990("good-att", "northgate.example")
	goodChild := makeEMLWithParts("GOOD", octetAttachmentPart("good.xml", "text/xml", goodXML))

	// 1. DOCTYPE / XXE rejected inside attached email while sibling succeeds.
	xxeChild := makeEMLWithParts("XXE", octetAttachmentPart("xxe.xml", "text/xml",
		[]byte(`<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><feedback></feedback>`)))
	o1 := ExtractBytes(makeEMLWithParts("O1", rfc822Part("xxe.eml", xxeChild), rfc822Part("good.eml", goodChild)), "xxe-bundle.eml")
	if len(o1.Reports) != 1 || len(o1.Failures) != 1 || !strings.Contains(o1.Failures[0].Reason, "DOCTYPE") {
		t.Fatalf("attached XXE expected 1 report + 1 DOCTYPE failure, got reports=%d failures=%+v", len(o1.Reports), o1.Failures)
	}

	// 2. Gzip bomb rejected inside attached email while sibling succeeds.
	bombChild := makeEMLWithParts("BOMB", octetAttachmentPart("bomb.xml.gz", "application/gzip", makeGzip(bytes.Repeat([]byte("A"), 2<<20))))
	o2 := ExtractBytes(makeEMLWithParts("O2", rfc822Part("bomb.eml", bombChild), rfc822Part("good.eml", goodChild)), "bomb-bundle.eml")
	if len(o2.Reports) != 1 || len(o2.Failures) != 1 || !strings.Contains(o2.Failures[0].Reason, "compression ratio") {
		t.Fatalf("attached gzip bomb expected 1 report + compression ratio failure, got reports=%d failures=%+v", len(o2.Reports), o2.Failures)
	}

	// 3. Unsafe zip traversal inside attached email rejected while sibling succeeds.
	unsafeChild := makeEMLWithParts("UNSAFE", octetAttachmentPart("unsafe.zip", "application/zip", makeZip(map[string][]byte{
		"../../evil.xml": sampleXML9990("bad", "northgate.example"),
		"inner-good.xml": sampleXML9990("inner-good", "northgate.example"),
	})))
	o3 := ExtractBytes(makeEMLWithParts("O3", rfc822Part("unsafe.eml", unsafeChild)), "unsafe-bundle.eml")
	if len(o3.Reports) != 1 || o3.Reports[0].ReportID != "inner-good" || len(o3.Failures) != 1 {
		t.Fatalf("attached unsafe zip expected 1 good report + 1 unsafe failure, got reports=%+v failures=%+v", o3.Reports, o3.Failures)
	}

	// 4. Corrupt zip and damaged MIME part inside attached emails fail (never skipped).
	corruptZipChild := makeEMLWithParts("CZ", octetAttachmentPart("corrupt.zip", "application/zip", []byte("PK\x03\x04not-a-valid-zip")))
	damagedMIME := []byte("From: a@msp.example\r\nSubject: Broken\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"BRK\"\r\n\r\n--BRK\r\nMalformedHeaderWithoutColon\r\n\r\nbody\r\n--BRK--\r\n")
	o4 := ExtractBytes(makeEMLWithParts("O4",
		rfc822Part("corrupt.eml", corruptZipChild),
		rfc822Part("damaged.eml", damagedMIME),
		rfc822Part("good.eml", goodChild),
	), "damaged-bundle.eml")
	if len(o4.Reports) != 1 || len(o4.Failures) < 2 || len(o4.Skipped) != 0 {
		t.Fatalf("damaged attached emails expected 1 report, >=2 failures, 0 skipped; got reports=%d failures=%+v skipped=%+v",
			len(o4.Reports), o4.Failures, o4.Skipped)
	}
}
