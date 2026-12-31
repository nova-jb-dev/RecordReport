package export

import (
	"bytes"
	"fmt"
	"io"
	"strings"
)

// pdfRGB represents an RGB colour with 0..1 components.
type pdfRGB struct {
	r, g, b float64
}

// pdfColumn defines one column in the landscape A4 estate table.
type pdfColumn struct {
	header string
	width  float64
	align  string // "L" or "C"
}

// pdfCell holds text and optional accent styling for one table cell.
type pdfCell struct {
	text string
	fg   *pdfRGB
	bg   *pdfRGB
	bold bool
}

// pdfTableReport renders a clean, multi-page landscape A4 PDF 1.4 document using only
// standard PDF Type1 fonts (Helvetica / Helvetica-Bold), with zero CGo or external deps.
type pdfTableReport struct {
	title     string
	subtitle  string
	metaLine  string
	columns   []pdfColumn
	rows      [][]pdfCell
	pageW     float64
	pageH     float64
	marginX   float64
	marginTop float64
	marginBot float64
}

func newLandscapePDFReport(title, subtitle, metaLine string, cols []pdfColumn) *pdfTableReport {
	return &pdfTableReport{
		title:     title,
		subtitle:  subtitle,
		metaLine:  metaLine,
		columns:   cols,
		pageW:     841.89, // A4 landscape width in points
		pageH:     595.28, // A4 landscape height in points
		marginX:   32,
		marginTop: 34,
		marginBot: 34,
	}
}

func (p *pdfTableReport) addRow(cells []pdfCell) {
	p.rows = append(p.rows, cells)
}

func (p *pdfTableReport) writeTo(w io.Writer) error {
	pages := p.paginate()
	if len(pages) == 0 {
		pages = [][]string{{}}
	}

	// Build content streams for each page (with total page count known).
	totalPages := len(pages)
	streams := make([]string, totalPages)
	for idx, pageRows := range p.paginateRows() {
		streams[idx] = p.renderPageStream(idx+1, totalPages, pageRows)
	}
	if len(streams) == 0 {
		streams = []string{p.renderPageStream(1, 1, nil)}
	}

	// Assemble PDF 1.4 objects:
	// 1: Catalog
	// 2: Pages
	// 3: Font F1 (Helvetica)
	// 4: Font F2 (Helvetica-Bold)
	// Then per page i: (5 + 2*i) Page object, (6 + 2*i) Content stream object.
	var objects []string
	pageObjIDs := make([]int, len(streams))
	for i := range streams {
		pageObjIDs[i] = 5 + 2*i
	}

	var kids strings.Builder
	for i, id := range pageObjIDs {
		if i > 0 {
			kids.WriteByte(' ')
		}
		fmt.Fprintf(&kids, "%d 0 R", id)
	}

	objects = append(objects,
		"<< /Type /Catalog /Pages 2 0 R >>",
		fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", kids.String(), len(streams)),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>",
	)

	for i, stream := range streams {
		contentObjID := 6 + 2*i
		pageDict := fmt.Sprintf(
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents %d 0 R >>",
			p.pageW, p.pageH, contentObjID,
		)
		contentObj := fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(stream), stream)
		objects = append(objects, pageDict, contentObj)
	}

	var buf bytes.Buffer
	buf.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")

	offsets := make([]int, len(objects)+1)
	for i, obj := range objects {
		objNum := i + 1
		offsets[objNum] = buf.Len()
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", objNum, obj)
	}

	xrefOffset := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 %d\n", len(objects)+1)
	buf.WriteString("0000000000 65535 f \n")
	for i := 1; i <= len(objects); i++ {
		fmt.Fprintf(&buf, "%010d 00000 n \n", offsets[i])
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objects)+1, xrefOffset)

	_, err := w.Write(buf.Bytes())
	return err
}

func (p *pdfTableReport) paginate() [][]string {
	chunks := p.paginateRows()
	out := make([][]string, len(chunks))
	return out
}

func (p *pdfTableReport) paginateRows() [][][]pdfCell {
	const (
		rowH        = 19.0
		firstHeadH  = 78.0
		repeatHeadH = 38.0
		tableHeadH  = 22.0
		footerH     = 18.0
	)
	usableFirst := p.pageH - p.marginTop - p.marginBot - firstHeadH - tableHeadH - footerH
	usableNext := p.pageH - p.marginTop - p.marginBot - repeatHeadH - tableHeadH - footerH
	firstCap := int(usableFirst / rowH)
	nextCap := int(usableNext / rowH)
	if firstCap < 1 {
		firstCap = 1
	}
	if nextCap < 1 {
		nextCap = 1
	}
	if len(p.rows) == 0 {
		return [][][]pdfCell{{}}
	}

	var pages [][][]pdfCell
	idx := 0
	for idx < len(p.rows) {
		capNow := nextCap
		if len(pages) == 0 {
			capNow = firstCap
		}
		end := idx + capNow
		if end > len(p.rows) {
			end = len(p.rows)
		}
		pages = append(pages, p.rows[idx:end])
		idx = end
	}
	return pages
}

func (p *pdfTableReport) renderPageStream(pageNum, totalPages int, rows [][]pdfCell) string {
	var b strings.Builder
	const (
		rowH       = 19.0
		tableHeadH = 22.0
	)
	tableW := 0.0
	for _, c := range p.columns {
		tableW += c.width
	}

	y := p.pageH - p.marginTop
	if pageNum == 1 {
		// Title
		pdfDrawText(&b, "F2", 16, p.marginX, y-14, pdfRGB{0.07, 0.08, 0.12}, p.title)
		y -= 24
		// Subtitle (exported date & scope / filters)
		pdfDrawText(&b, "F1", 9.5, p.marginX, y-10, pdfRGB{0.33, 0.35, 0.44}, pdfTruncate(p.subtitle, tableW, 9.5))
		y -= 16
		// Meta summary bar
		pdfFillRect(&b, p.marginX, y-22, tableW, 20, pdfRGB{0.95, 0.96, 0.99})
		pdfStrokeRect(&b, p.marginX, y-22, tableW, 20, pdfRGB{0.85, 0.86, 0.91}, 0.6)
		pdfDrawText(&b, "F2", 8.8, p.marginX+8, y-15, pdfRGB{0.18, 0.20, 0.28}, pdfTruncate(p.metaLine, tableW-16, 8.8))
		y -= 32
	} else {
		pdfDrawText(&b, "F2", 11, p.marginX, y-11, pdfRGB{0.07, 0.08, 0.12}, p.title)
		pdfDrawText(&b, "F1", 8.5, p.marginX, y-23, pdfRGB{0.33, 0.35, 0.44}, pdfTruncate(p.subtitle, tableW, 8.5))
		y -= 32
	}

	// Table header row
	pdfFillRect(&b, p.marginX, y-tableHeadH, tableW, tableHeadH, pdfRGB{0.14, 0.16, 0.24})
	x := p.marginX
	for _, col := range p.columns {
		tx := x + 6
		if col.align == "C" {
			tw := pdfApproxTextWidth(col.header, 8.5)
			if tw < col.width-8 {
				tx = x + (col.width-tw)/2
			}
		}
		pdfDrawText(&b, "F2", 8.5, tx, y-14.5, pdfRGB{1, 1, 1}, pdfTruncate(col.header, col.width-10, 8.5))
		x += col.width
	}
	y -= tableHeadH

	if len(rows) == 0 {
		pdfStrokeRect(&b, p.marginX, y-28, tableW, 28, pdfRGB{0.85, 0.86, 0.91}, 0.5)
		pdfDrawText(&b, "F1", 9, p.marginX+10, y-17, pdfRGB{0.40, 0.42, 0.50}, "No domains match the selected filters.")
	} else {
		for rIdx, row := range rows {
			rowBottom := y - rowH
			if rIdx%2 == 1 {
				pdfFillRect(&b, p.marginX, rowBottom, tableW, rowH, pdfRGB{0.975, 0.978, 0.992})
			}
			// Bottom divider line
			pdfLine(&b, p.marginX, rowBottom, p.marginX+tableW, rowBottom, pdfRGB{0.87, 0.88, 0.92}, 0.45)

			cx := p.marginX
			for cIdx, col := range p.columns {
				if cIdx < len(row) {
					cell := row[cIdx]
					if cell.bg != nil {
						pdfFillRect(&b, cx+3, rowBottom+2.5, col.width-6, rowH-5, *cell.bg)
					}
					font := "F1"
					if cell.bold {
						font = "F2"
					}
					fg := pdfRGB{0.10, 0.11, 0.16}
					if cell.fg != nil {
						fg = *cell.fg
					}
					text := pdfTruncate(cell.text, col.width-10, 8.2)
					tx := cx + 6
					if col.align == "C" {
						tw := pdfApproxTextWidth(text, 8.2)
						if tw < col.width-6 {
							tx = cx + (col.width-tw)/2
						}
					}
					pdfDrawText(&b, font, 8.2, tx, rowBottom+6.2, fg, text)
				}
				cx += col.width
			}
			y = rowBottom
		}
		// Outer left/right border around table body
		pdfLine(&b, p.marginX, y, p.marginX+tableW, y, pdfRGB{0.78, 0.80, 0.86}, 0.6)
	}

	// Footer
	footY := p.marginBot - 10
	pdfLine(&b, p.marginX, footY+12, p.marginX+tableW, footY+12, pdfRGB{0.87, 0.88, 0.92}, 0.5)
	pdfDrawText(&b, "F1", 8, p.marginX, footY, pdfRGB{0.45, 0.47, 0.55}, "Generated locally by RecordReport")
	pageLabel := fmt.Sprintf("Page %d of %d", pageNum, totalPages)
	pw := pdfApproxTextWidth(pageLabel, 8)
	pdfDrawText(&b, "F1", 8, p.marginX+tableW-pw, footY, pdfRGB{0.45, 0.47, 0.55}, pageLabel)

	return b.String()
}

func pdfFillRect(b *strings.Builder, x, y, w, h float64, c pdfRGB) {
	fmt.Fprintf(b, "%.3f %.3f %.3f rg %.2f %.2f %.2f %.2f re f\n", c.r, c.g, c.b, x, y, w, h)
}

func pdfStrokeRect(b *strings.Builder, x, y, w, h float64, c pdfRGB, lw float64) {
	fmt.Fprintf(b, "%.2f w %.3f %.3f %.3f RG %.2f %.2f %.2f %.2f re S\n", lw, c.r, c.g, c.b, x, y, w, h)
}

func pdfLine(b *strings.Builder, x1, y1, x2, y2 float64, c pdfRGB, lw float64) {
	fmt.Fprintf(b, "%.2f w %.3f %.3f %.3f RG %.2f %.2f m %.2f %.2f l S\n", lw, c.r, c.g, c.b, x1, y1, x2, y2)
}

func pdfDrawText(b *strings.Builder, font string, size, x, y float64, c pdfRGB, text string) {
	fmt.Fprintf(b, "BT /%s %.2f Tf %.3f %.3f %.3f rg %.2f %.2f Td (%s) Tj ET\n",
		font, size, c.r, c.g, c.b, x, y, pdfEscape(text))
}

func pdfApproxTextWidth(s string, fontSize float64) float64 {
	return float64(len([]rune(s))) * fontSize * 0.53
}

func pdfTruncate(s string, maxWidth, fontSize float64) string {
	clean := cleanSingleLine(s)
	if pdfApproxTextWidth(clean, fontSize) <= maxWidth {
		return clean
	}
	runes := []rune(clean)
	maxChars := int(maxWidth/(fontSize*0.53)) - 3
	if maxChars < 1 {
		return "..."
	}
	if maxChars >= len(runes) {
		return clean
	}
	return string(runes[:maxChars]) + "..."
}

func pdfEscape(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 8)
	for _, r := range s {
		// Map common Unicode punctuation cleanly into WinAnsi / ASCII.
		switch r {
		case '·', '•':
			b.WriteString(" - ")
			continue
		case '—', '–':
			b.WriteByte('-')
			continue
		case '‘', '’':
			b.WriteByte('\'')
			continue
		case '“', '”':
			b.WriteByte('"')
			continue
		case '\\':
			b.WriteString(`\\`)
			continue
		case '(':
			b.WriteString(`\(`)
			continue
		case ')':
			b.WriteString(`\)`)
			continue
		}
		if r >= 0x20 && r <= 0x7e {
			b.WriteByte(byte(r))
		} else if r >= 0xa0 && r <= 0xff {
			fmt.Fprintf(&b, "\\%03o", byte(r))
		} else {
			b.WriteByte('?')
		}
	}
	return b.String()
}
