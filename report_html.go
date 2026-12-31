package main

import (
	"bufio"
	"html"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// ============================================================
//  HTML report
// ============================================================

// sortedFindings puts the most serious findings first.
func sortedFindings(r *Report) []Finding {
	rank := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
	out := append([]Finding{}, r.Findings...)
	sort.SliceStable(out, func(i, j int) bool { return rank[out[i].Severity] < rank[out[j].Severity] })
	return out
}

// exportHTML renders one self-contained page; every text of the evidence is escaped.
func exportHTML(r *Report) string {
	e := html.EscapeString
	tiles := [][3]string{{"Grade", r.Grade, r.Summary}}
	for _, s := range []string{"critical", "high", "medium", "low"} {
		tiles = append(tiles, [3]string{strings.ToUpper(s[:1]) + s[1:], strconv.Itoa(r.Stats[s]), "findings"})
	}
	body := htmlTiles(tiles)
	if len(r.Findings) > 0 {
		rows := [][]string{}
		for _, f := range sortedFindings(r) {
			text := f.Evidence
			if f.Description != "" {
				text = strings.TrimSpace(text + "  " + f.Description)
			}
			rows = append(rows, []string{htmlChip(f.Severity, f.Severity), e(f.Title), e(text), e(f.Location), e(strings.Join(f.Mitre, ", "))})
		}
		body += "<h2>Findings</h2>" + htmlSearch("Filter by severity, name, text…") +
			htmlTable([]string{"Severity", "Finding", "Evidence", "Where", "ATT&CK"}, rows, true)
	}
	if r.Table != nil && len(r.Table.Rows) > 0 {
		rows := [][]string{}
		for _, row := range r.Table.Rows {
			cells := []string{}
			for _, c := range row {
				cells = append(cells, e(c))
			}
			rows = append(rows, cells)
		}
		body += "<h2>" + e(r.Table.Title) + "</h2>" + htmlTable(r.Table.Headers, rows, true)
	}
	meta := [][2]string{{"Subject", r.Subject}, {"Generated", r.GeneratedAt}}
	keys := []string{}
	for k := range r.Meta {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		meta = append(meta, [2]string{strings.ReplaceAll(k, "_", " "), r.Meta[k]})
	}
	return htmlPage(APPNAME, VERSION, AUTHOR+" · "+WEBSITE, TAGLINE, meta, body, "")
}

// reportFormat: --format, else the ending of the output file, else text.
func reportFormat(format, output string) string {
	if format != "" {
		return strings.ToLower(format)
	}
	ext := strings.ToLower(strings.TrimPrefix(filepath.Ext(output), "."))
	switch ext {
	case "htm":
		return "html"
	case "md", "json", "csv", "sarif", "html":
		return ext
	}
	return "txt"
}

// deliver writes the report and, on a screen or beside a file, its summary.
func deliver(r *Report, format, output string) int {
	f := reportFormat(format, output)
	if err := exportReport(r, f, output); err != nil {
		errMsg(err.Error())
		return 1
	}
	if output != "" && output != "-" {
		printReportSummary(r)
		okMsg("Report: " + output)
	} else if f == "txt" {
		printReportSummary(r)
	}
	return 0
}

// inputEnded is set when the keyboard or pipe is closed.
var inputEnded bool

var stdin = bufio.NewReader(os.Stdin)

func readLine() string {
	s, err := stdin.ReadString('\n')
	if err != nil {
		inputEnded = true
	}
	return strings.TrimSpace(s)
}
