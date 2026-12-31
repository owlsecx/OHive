package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

// ---- Common finding / report types ----
type Finding struct {
	ID          string            `json:"id"`
	Severity    string            `json:"severity"`
	Title       string            `json:"title"`
	Description string            `json:"description"`
	Evidence    string            `json:"evidence"`
	Mitre       []string          `json:"mitre_attack"`
	Category    string            `json:"category"`
	Score       float64           `json:"score"`
	Tags        []string          `json:"tags"`
	Location    string            `json:"location"`
	Timestamp   string            `json:"timestamp"`
	Extra       map[string]string `json:"extra,omitempty"`
}

type Report struct {
	Tool        string            `json:"tool"`
	Version     string            `json:"version"`
	GeneratedAt string            `json:"generated_at"`
	Subject     string            `json:"subject"`
	Grade       string            `json:"grade"`
	Score       float64           `json:"score"`
	Summary     string            `json:"summary"`
	Findings    []Finding         `json:"findings"`
	Stats       map[string]int    `json:"stats"`
	Meta        map[string]string `json:"meta"`
	Table       *ReportTable      `json:"table,omitempty"`
	Unknown     bool              `json:"not_recognised,omitempty"` // no grade: the input is not what the tool reads
}

// ReportTable is a list that belongs to the report and is no finding.
type ReportTable struct {
	Title   string     `json:"title"`
	Headers []string   `json:"headers"`
	Rows    [][]string `json:"rows"`
}

func newReport(subject string) *Report {
	return &Report{
		Tool: APPNAME, Version: VERSION,
		GeneratedAt: time.Now().Format(time.RFC3339),
		Subject:     subject, Grade: "N/A", Score: 0,
		Findings: []Finding{}, Stats: map[string]int{}, Meta: map[string]string{},
	}
}

func (r *Report) add(f Finding) {
	if f.ID == "" {
		f.ID = fmt.Sprintf("F-%04d", len(r.Findings)+1)
	}
	if f.Timestamp == "" {
		f.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	if f.Extra == nil {
		f.Extra = map[string]string{}
	}
	r.Findings = append(r.Findings, f)
	r.Stats[f.Severity]++
	r.Stats["total"]++
}

func gradeFromScore(score float64) string {
	switch {
	case score >= 97:
		return "A+"
	case score >= 93:
		return "A"
	case score >= 90:
		return "A-"
	case score >= 87:
		return "B+"
	case score >= 83:
		return "B"
	case score >= 80:
		return "B-"
	case score >= 77:
		return "C+"
	case score >= 73:
		return "C"
	case score >= 70:
		return "C-"
	case score >= 67:
		return "D+"
	case score >= 63:
		return "D"
	case score >= 60:
		return "D-"
	default:
		return "F"
	}
}

func severityWeight(s string) float64 {
	switch strings.ToLower(s) {
	case "critical":
		return 25
	case "high":
		return 15
	case "medium":
		return 8
	case "low":
		return 3
	case "info":
		return 0
	default:
		return 1
	}
}

func (r *Report) finalize() {
	penalty := 0.0
	for _, f := range r.Findings {
		penalty += severityWeight(f.Severity)
	}
	score := 100.0 - penalty
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	if r.Unknown {
		r.Score, r.Grade = 0, "N/A"
		r.Summary = "not recognised, no grade"
		return
	}
	r.Score = score
	r.Grade = gradeFromScore(score)
	r.Summary = fmt.Sprintf("%d findings, %d of them notes · grade %s (%.1f/100)", len(r.Findings), r.Stats["info"], r.Grade, r.Score)
}

func exportTXT(r *Report) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("=== %s v%s Report ===\n", r.Tool, r.Version))
	b.WriteString(fmt.Sprintf("Generated : %s\n", r.GeneratedAt))
	b.WriteString(fmt.Sprintf("Subject   : %s\n", r.Subject))
	b.WriteString(fmt.Sprintf("Grade     : %s (%.1f)\n", r.Grade, r.Score))
	b.WriteString(fmt.Sprintf("Summary   : %s\n", r.Summary))
	b.WriteString(strings.Repeat("=", 64) + "\n\n")
	for _, f := range sortedFindings(r) {
		b.WriteString(fmt.Sprintf("[%s] %s — %s\n", f.Severity, f.ID, f.Title))
		b.WriteString(fmt.Sprintf("  Category : %s\n", f.Category))
		b.WriteString(fmt.Sprintf("  Location : %s\n", f.Location))
		b.WriteString(fmt.Sprintf("  Evidence : %s\n", f.Evidence))
		b.WriteString(fmt.Sprintf("  Detail   : %s\n", f.Description))
		if len(f.Mitre) > 0 {
			b.WriteString(fmt.Sprintf("  MITRE    : %s\n", strings.Join(f.Mitre, ", ")))
		}
		if len(f.Tags) > 0 {
			b.WriteString(fmt.Sprintf("  Tags     : %s\n", strings.Join(f.Tags, ", ")))
		}
		b.WriteString("\n")
	}
	if r.Table != nil {
		b.WriteString(r.Table.Title + "\n" + strings.Join(r.Table.Headers, " | ") + "\n")
		for _, row := range r.Table.Rows {
			b.WriteString(strings.Join(row, " | ") + "\n")
		}
	}
	b.WriteString(fmt.Sprintf("\nStats: %v\n", r.Stats))
	return b.String()
}

func exportMD(r *Report) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("# %s Report\n\n", r.Tool))
	b.WriteString("| Field | Value |\n|---|---|\n")
	b.WriteString(fmt.Sprintf("| Version | %s |\n", r.Version))
	b.WriteString(fmt.Sprintf("| Generated | %s |\n", r.GeneratedAt))
	b.WriteString(fmt.Sprintf("| Subject | `%s` |\n", r.Subject))
	b.WriteString(fmt.Sprintf("| Grade | **%s** (%.1f) |\n", r.Grade, r.Score))
	b.WriteString(fmt.Sprintf("| Summary | %s |\n\n", r.Summary))
	b.WriteString("## Findings\n\n")
	for _, f := range sortedFindings(r) {
		b.WriteString(fmt.Sprintf("### %s — %s (%s)\n\n", f.ID, f.Title, f.Severity))
		b.WriteString(fmt.Sprintf("- **Category:** %s\n", f.Category))
		b.WriteString(fmt.Sprintf("- **Location:** `%s`\n", f.Location))
		b.WriteString(fmt.Sprintf("- **Evidence:** %s\n", f.Evidence))
		b.WriteString(fmt.Sprintf("- **Description:** %s\n", f.Description))
		if len(f.Mitre) > 0 {
			b.WriteString(fmt.Sprintf("- **MITRE ATT&CK:** %s\n", strings.Join(f.Mitre, ", ")))
		}
		b.WriteString("\n")
	}
	return b.String()
}

func exportJSON(r *Report) string {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return fmt.Sprintf(`{"error":%q}`, err.Error())
	}
	return string(data)
}

func exportCSV(r *Report) string {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if r.Table != nil {
		_ = w.Write(r.Table.Headers)
		_ = w.WriteAll(r.Table.Rows)
		return buf.String()
	}
	_ = w.Write([]string{"id", "severity", "title", "category", "location", "evidence", "mitre", "score", "tags"})
	for _, f := range r.Findings {
		_ = w.Write([]string{f.ID, f.Severity, f.Title, f.Category, f.Location, f.Evidence,
			strings.Join(f.Mitre, ";"), fmt.Sprintf("%.2f", f.Score), strings.Join(f.Tags, ";")})
	}
	w.Flush()
	return buf.String()
}

func exportSARIF(r *Report) string {
	type sarifMsg struct {
		Text string `json:"text"`
	}
	type artLoc struct {
		URI string `json:"uri"`
	}
	type physLoc struct {
		ArtifactLocation artLoc `json:"artifactLocation"`
	}
	type sarifLoc struct {
		PhysicalLocation physLoc `json:"physicalLocation"`
	}
	type sarifResult struct {
		RuleID     string                 `json:"ruleId"`
		Level      string                 `json:"level"`
		Message    sarifMsg               `json:"message"`
		Locations  []sarifLoc             `json:"locations"`
		Properties map[string]interface{} `json:"properties,omitempty"`
	}
	type sarifRule struct {
		ID               string                 `json:"id"`
		Name             string                 `json:"name"`
		ShortDescription sarifMsg               `json:"shortDescription"`
		FullDescription  sarifMsg               `json:"fullDescription"`
		HelpURI          string                 `json:"helpUri,omitempty"`
		Properties       map[string]interface{} `json:"properties,omitempty"`
	}
	type sarifDriver struct {
		Name           string      `json:"name"`
		Version        string      `json:"version"`
		InformationURI string      `json:"informationUri"`
		Rules          []sarifRule `json:"rules"`
	}
	type sarifTool struct {
		Driver sarifDriver `json:"driver"`
	}
	type sarifRun struct {
		Tool    sarifTool     `json:"tool"`
		Results []sarifResult `json:"results"`
	}
	type sarifDoc struct {
		Schema  string     `json:"$schema"`
		Version string     `json:"version"`
		Runs    []sarifRun `json:"runs"`
	}
	levelMap := map[string]string{"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
	rules := []sarifRule{}
	results := []sarifResult{}
	seen := map[string]bool{}
	for _, f := range r.Findings {
		rid := f.Category
		if rid == "" {
			rid = "generic"
		}
		if !seen[rid] {
			seen[rid] = true
			rules = append(rules, sarifRule{
				ID: rid, Name: rid,
				ShortDescription: sarifMsg{Text: rid},
				FullDescription:  sarifMsg{Text: f.Description},
				HelpURI:          "https://owlsec.org",
				Properties:       map[string]interface{}{"tags": f.Mitre},
			})
		}
		uri := f.Location
		if uri == "" {
			uri = r.Subject
		}
		lvl := levelMap[strings.ToLower(f.Severity)]
		if lvl == "" {
			lvl = "warning"
		}
		results = append(results, sarifResult{
			RuleID: rid, Level: lvl,
			Message:   sarifMsg{Text: fmt.Sprintf("%s: %s", f.Title, f.Evidence)},
			Locations: []sarifLoc{{PhysicalLocation: physLoc{ArtifactLocation: artLoc{URI: uri}}}},
			Properties: map[string]interface{}{
				"mitre": f.Mitre, "grade_score": f.Score, "tags": f.Tags,
			},
		})
	}
	doc := sarifDoc{
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name: APPNAME, Version: VERSION, InformationURI: "https://owlsec.org", Rules: rules,
			}},
			Results: results,
		}},
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Sprintf(`{"error":%q}`, err.Error())
	}
	return string(data)
}

func exportReport(r *Report, format, outPath string) error {
	r.finalize()
	var body string
	switch strings.ToLower(format) {
	case "txt", "text":
		body = exportTXT(r)
	case "md", "markdown":
		body = exportMD(r)
	case "json":
		body = exportJSON(r)
	case "csv":
		body = exportCSV(r)
	case "sarif":
		body = exportSARIF(r)
	case "html":
		body = exportHTML(r)
	default:
		return fmt.Errorf("unsupported format: %s", format)
	}
	if outPath == "" || outPath == "-" {
		fmt.Print(body)
		return nil
	}
	return os.WriteFile(outPath, []byte(body), 0644)
}

func printReportSummary(r *Report) {
	r.finalize()
	if r.Unknown {
		warnMsg("Not recognised — no grade")
	} else {
		okMsg(r.Summary)
	}
	rows := [][]string{}
	for _, f := range sortedFindings(r) {
		mitre := ""
		if len(f.Mitre) > 0 {
			mitre = f.Mitre[0]
		}
		rows = append(rows, []string{f.ID, f.Severity, truncate(f.Title, 40), truncate(f.Evidence, 60), mitre})
		if len(rows) >= 25 {
			break
		}
	}
	if len(rows) > 0 {
		table([]string{"ID", "Sev", "Title", "Evidence", "MITRE"}, rows)
		if n := len(r.Findings) - len(rows); n > 0 {
			info(fmt.Sprintf("%d more, most serious first — save the report for all of them", n))
		}
	}
}
