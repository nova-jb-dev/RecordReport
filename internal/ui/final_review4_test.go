package ui

// M8: one email with many report emails attached, as made by selecting them in Outlook and
// forwarding them together. Put this file in internal/ui. All names are reserved for documentation.

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestFinal4_M8_EmailHoldingManyReportEmails(t *testing.T) {
	const emails = 60 // more than the present limit of 50 attachments
	zipOf := func(name string, data []byte) []byte {
		var o bytes.Buffer
		w := zip.NewWriter(&o)
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return o.Bytes()
	}
	for _, zipped := range []bool{false, true} {
		t.Run(fmt.Sprintf("zipped=%v", zipped), func(t *testing.T) {
			e := newUITestEnv(t)
			doms := []string{"northgate.example", "northgate-vans.example"}
			for _, d := range doms {
				e.seedM365(d, "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@"+d)
			}
			sum, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: doms[0] + "\n" + doms[1]})
			if err != nil {
				t.Fatal(err)
			}

			var b bytes.Buffer
			b.WriteString("From: helpdesk@msp.example\r\nSubject: Reports\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"outer\"\r\n\r\n--outer\r\nContent-Type: text/plain\r\n\r\nReports attached.\r\n")
			for i := 0; i < emails; i++ {
				report := finalReport(doms[i%2], "none", e.clk.NowUTC().AddDate(0, 0, -1-i/2), "")
				att := base64.StdEncoding.EncodeToString(zipOf("report.xml", []byte(report)))
				fmt.Fprintf(&b, "--outer\r\nContent-Type: message/rfc822; name=\"Report %d.eml\"\r\nContent-Disposition: attachment; filename=\"Report %d.eml\"\r\n\r\n", i, i)
				fmt.Fprintf(&b, "From: noreply@receiver.example\r\nSubject: Report Domain: %s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"inner\"\r\n\r\n--inner\r\nContent-Type: application/zip; name=\"r.zip\"\r\nContent-Disposition: attachment; filename=\"r.zip\"\r\nContent-Transfer-Encoding: base64\r\n\r\n%s\r\n--inner--\r\n", doms[i%2], att)
			}
			b.WriteString("--outer--\r\n")

			name, data := "bundle.eml", b.Bytes()
			if zipped {
				name, data = "bundle.zip", zipOf("bundle.eml", b.Bytes())
			}
			p := filepath.Join(t.TempDir(), name)
			if err := os.WriteFile(p, data, 0o600); err != nil {
				t.Fatal(err)
			}
			r, err := e.rep.ImportReportFiles(sum.Results[0].DomainID, []string{p})
			if err != nil {
				t.Fatal(err)
			}
			if r.NewReports != emails || r.FailedCount != 0 {
				t.Errorf("read %d of %d reports, %d failed: %+v", r.NewReports, emails, r.FailedCount, r.Failures)
			}
		})
	}
}
