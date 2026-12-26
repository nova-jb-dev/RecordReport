// Command genfixtures generates invented RFC 7489 and RFC 9990 DMARC aggregate report fixtures
// across all supported formats (.xml, .xml.gz, .gz, .zip, .eml, .msg) using only RFC 2606 domains
// and RFC 5737 / RFC 3849 IP ranges.
package main

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/nova-jb-dev/RecordReport/internal/report"
)

func main() {
	outDir := flag.String("out", "internal/report/testdata/generated", "output directory for invented DMARC fixtures")
	flag.Parse()

	if err := os.MkdirAll(*outDir, 0o750); err != nil {
		log.Fatalf("mkdir %s: %v", *outDir, err)
	}

	baseDay := time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC)

	// 1. Plain RFC 9990 XML (with urn:ietf:params:xml:ns:dmarc-2.0 namespace and <disposition>pass</disposition>).
	xml9990 := buildRFC9990XML("northgate.example", "receiver-a.example", "rep-9990-01", baseDay, "none")
	mustWrite(filepath.Join(*outDir, "receiver-a.example!northgate.example!01.xml"), xml9990)

	// 2. Legacy RFC 7489 XML inside .xml.gz (no namespace, <pct>100</pct>).
	xml7489 := buildRFC7489XML("northgate.example", "receiver-b.example", "rep-7489-02", baseDay.AddDate(0, 0, 1), "none")
	mustWrite(filepath.Join(*outDir, "receiver-b.example!northgate.example!02.xml.gz"), gzipBytes(xml7489))

	// 3. Plain .gz extension.
	xml03 := buildRFC9990XML("northgate.example", "receiver-c.example", "rep-9990-03", baseDay.AddDate(0, 0, 2), "none")
	mustWrite(filepath.Join(*outDir, "receiver-c.example!northgate.example!03.gz"), gzipBytes(xml03))

	// 4. .zip containing two reports (northgate.example and northgate-vans.example).
	xml04 := buildRFC9990XML("northgate-vans.example", "receiver-a.example", "rep-9990-04", baseDay.AddDate(0, 0, 3), "none")
	mustWrite(filepath.Join(*outDir, "bundle.zip"), zipFiles(map[string][]byte{
		"r3.xml": xml03,
		"r4.xml": xml04,
	}))

	// 5. .eml email with base64-encoded .xml.gz attachment.
	xml05 := buildRFC9990XML("northgate.example", "receiver-d.example", "rep-9990-05", baseDay.AddDate(0, 0, 4), "none")
	eml := buildEML("receiver-d.example!northgate.example!05.xml.gz", gzipBytes(xml05))
	mustWrite(filepath.Join(*outDir, "report-05.eml"), eml)

	// 6. Classic Outlook .msg (OLE2/MS-CFB) with .xml.gz attachment.
	xml06 := buildRFC9990XML("northgate.example", "receiver-e.example", "rep-9990-06", baseDay.AddDate(0, 0, 5), "none")
	msg := report.BuildMinimalMSG([]report.MSGAttachment{{
		Filename: "receiver-e.example!northgate.example!06.xml.gz",
		Data:     gzipBytes(xml06),
	}})
	mustWrite(filepath.Join(*outDir, "report-06.msg"), msg)

	fmt.Printf("Generated 6 invented DMARC fixtures in %s\n", *outDir)
}

func buildRFC9990XML(domain, org, repID string, day time.Time, pol string) []byte {
	begin := day.Unix()
	end := day.Add(24*time.Hour - time.Second).Unix()
	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<feedback xmlns="urn:ietf:params:xml:ns:dmarc-2.0">
  <version>1.0</version>
  <report_metadata>
    <org_name>%s</org_name>
    <email>dmarc-noreply@%s</email>
    <report_id>%s</report_id>
    <date_range>
      <begin>%d</begin>
      <end>%d</end>
    </date_range>
    <generator>RecordReport-GenFixtures/1.0</generator>
  </report_metadata>
  <policy_published>
    <domain>%s</domain>
    <discovery_method>treewalk</discovery_method>
    <p>%s</p>
    <sp>%s</sp>
    <adkim>r</adkim>
    <aspf>r</aspf>
    <testing>n</testing>
  </policy_published>
  <record>
    <row>
      <source_ip>192.0.2.10</source_ip>
      <count>120</count>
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
</feedback>`, org, org, repID, begin, end, domain, pol, pol, domain, domain, domain, domain))
}

func buildRFC7489XML(domain, org, repID string, day time.Time, pol string) []byte {
	begin := day.Unix()
	end := day.Add(24 * time.Hour).Unix()
	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<feedback>
  <report_metadata>
    <org_name>%s</org_name>
    <email>reports@%s</email>
    <report_id>%s</report_id>
    <date_range>
      <begin>%d</begin>
      <end>%d</end>
    </date_range>
  </report_metadata>
  <policy_published>
    <domain>%s</domain>
    <adkim>r</adkim>
    <aspf>r</aspf>
    <p>%s</p>
    <sp>%s</sp>
    <pct>100</pct>
  </policy_published>
  <record>
    <row>
      <source_ip>203.0.113.40</source_ip>
      <count>45</count>
      <policy_evaluated>
        <disposition>none</disposition>
        <dkim>pass</dkim>
        <spf>fail</spf>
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
      <dkim>
        <domain>postwing.example</domain>
        <selector>pw1</selector>
        <result>pass</result>
      </dkim>
      <spf>
        <domain>bounce.postwing.example</domain>
        <result>pass</result>
      </spf>
    </auth_results>
  </record>
</feedback>`, org, org, repID, begin, end, domain, pol, pol, domain, domain))
}

func gzipBytes(b []byte) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	_, _ = gz.Write(b)
	_ = gz.Close()
	return buf.Bytes()
}

func zipFiles(files map[string][]byte) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range files {
		w, _ := zw.Create(name)
		_, _ = w.Write(data)
	}
	_ = zw.Close()
	return buf.Bytes()
}

func buildEML(filename string, attach []byte) []byte {
	b64 := base64.StdEncoding.EncodeToString(attach)
	return []byte(fmt.Sprintf(
		"From: dmarc@receiver-d.example\r\nTo: quarantine@northgate.example\r\nSubject: Report Domain: northgate.example Submitter: receiver-d.example\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"bnd-rr\"\r\n\r\n--bnd-rr\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nDMARC aggregate report attached.\r\n--bnd-rr\r\nContent-Type: application/gzip; name=\"%s\"\r\nContent-Disposition: attachment; filename=\"%s\"\r\nContent-Transfer-Encoding: base64\r\n\r\n%s\r\n--bnd-rr--\r\n",
		filename, filename, b64,
	))
}

func mustWrite(p string, data []byte) {
	if err := os.WriteFile(p, data, 0o600); err != nil {
		log.Fatalf("write %s: %v", p, err)
	}
}
