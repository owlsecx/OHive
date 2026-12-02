package main

import (
	"fmt"
	"strconv"
	"strings"
)

func cond(c bool, a, b string) string {
	if c {
		return a
	}
	return b
}

// ============================================================
//  Analysis — persistence / ATT&CK detections over real keys
// ============================================================

type hiveDetector struct {
	keyMatch string // case-insensitive substring of the full key path
	valMatch string // optional value-name match
	sev      string
	mitre    string
	title    string
}

var hiveDetectors = []hiveDetector{
	{"\\Run", "", "medium", "T1547.001", "Run key autostart entry"},
	{"\\RunOnce", "", "medium", "T1547.001", "RunOnce autostart entry"},
	{"\\RunServices", "", "high", "T1547.001", "RunServices autostart entry"},
	{"Image File Execution Options", "Debugger", "high", "T1546.012", "IFEO Debugger hijack"},
	{"Windows\\CurrentVersion\\Winlogon", "Userinit", "high", "T1547.004", "Winlogon Userinit persistence"},
	{"Windows\\CurrentVersion\\Winlogon", "Shell", "high", "T1547.004", "Winlogon Shell persistence"},
	{"Windows NT\\CurrentVersion\\Windows", "AppInit_DLLs", "high", "T1546.010", "AppInit_DLLs injection"},
	{"\\Services\\", "ImagePath", "info", "T1543.003", "Service ImagePath"},
}

func analyzeHive(r *Report, hv *Hive) {
	h := hv.header
	r.add(Finding{Severity: "info", Title: "Hive header",
		Evidence: fmt.Sprintf("sig=%s file=%q ver=%d.%d root=0x%x bins=%d bytes",
			h.Signature, h.FileName, h.Major, h.Minor, h.RootOffset, h.HbinsSize),
		Category: "header", Mitre: []string{"T1112"}, Location: "hive"})
	r.Meta["keys"] = strconv.Itoa(len(hv.Keys))
	r.Meta["values"] = strconv.Itoa(hv.valueCount)
	r.Meta["hive_name"] = h.FileName
	r.Stats["keys"] = len(hv.Keys)
	r.Stats["values"] = hv.valueCount

	r.add(Finding{Severity: "info", Title: "Hive parsed",
		Evidence: fmt.Sprintf("%d keys, %d values", len(hv.Keys), hv.valueCount),
		Category: "structure", Mitre: []string{"T1112"}, Location: "hive"})
	if hv.truncated {
		r.add(Finding{Severity: "low", Title: "Key tree truncated", Evidence: "hit the 500k-key safety cap", Category: "structure", Location: "hive"})
	}
	if hv.header.Seq1 != hv.header.Seq2 {
		r.add(Finding{Severity: "medium", Title: "Dirty hive (sequence mismatch)",
			Evidence: fmt.Sprintf("%d != %d — pending transaction log replay", hv.header.Seq1, hv.header.Seq2),
			Category: "integrity", Mitre: []string{"T1112"}, Location: "hive"})
	}

	for _, k := range hv.Keys {
		for _, det := range hiveDetectors {
			if !containsFold(k.Path, det.keyMatch) {
				continue
			}
			if det.valMatch == "" {
				ev := k.Path
				if len(k.Values) > 0 {
					ev += fmt.Sprintf("  (%d values)", len(k.Values))
				}
				r.add(Finding{Severity: det.sev, Title: det.title, Evidence: ev,
					Category: "persistence", Mitre: []string{det.mitre}, Location: k.Path})
				for _, v := range k.Values {
					if looksExecutable(renderValueData(v)) {
						r.add(Finding{Severity: raise(det.sev), Title: det.title + " → executable",
							Evidence: fmt.Sprintf("%s = %s", valName(v.Name), renderValueData(v)),
							Category: "persistence", Mitre: []string{det.mitre}, Location: k.Path})
					}
				}
			} else {
				for _, v := range k.Values {
					if strings.EqualFold(v.Name, det.valMatch) {
						r.add(Finding{Severity: det.sev, Title: det.title,
							Evidence: fmt.Sprintf("%s\\%s = %s", k.Path, v.Name, renderValueData(v)),
							Category: "persistence", Mitre: []string{det.mitre}, Location: k.Path})
					}
				}
			}
		}
	}
}

func valName(n string) string {
	if n == "" {
		return "(Default)"
	}
	return n
}

func looksExecutable(s string) bool {
	l := strings.ToLower(s)
	for _, e := range []string{".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".scr", "powershell", "rundll32", "mshta", "cmd.exe", "wscript", "cscript"} {
		if strings.Contains(l, e) {
			return true
		}
	}
	return false
}

func raise(sev string) string {
	switch sev {
	case "info":
		return "medium"
	case "low":
		return "medium"
	case "medium":
		return "high"
	case "high":
		return "critical"
	}
	return sev
}

// keyTreeRows returns up to `limit` rows of (path, subkeys, values, modified).
func keyTreeRows(hv *Hive, limit int) [][]string {
	rows := [][]string{}
	for i, k := range hv.Keys {
		if limit > 0 && i >= limit {
			break
		}
		mod := ""
		if !k.Modified.IsZero() {
			mod = k.Modified.UTC().Format("2006-01-02 15:04:05")
		}
		rows = append(rows, []string{truncPath(k.Path, 48), strconv.Itoa(int(k.NumSub)), strconv.Itoa(len(k.Values)), mod})
	}
	return rows
}

func truncPath(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return "…" + string(r[len(r)-n+1:])
}
