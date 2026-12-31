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

// commandRisk judges a command line that Windows starts by itself. Ordinary
// programs are notes; what malware typically uses is a finding.
func commandRisk(cmd string) (severity, why string) {
	l := strings.ToLower(cmd)
	for _, h := range []string{"powershell", "pwsh", "mshta", "wscript", "cscript", "regsvr32", "certutil", "bitsadmin",
		"cmd /c", "cmd.exe /c", "javascript:", "vbscript:", "http://", "https://"} {
		if strings.Contains(l, h) {
			return "high", "uses " + strings.TrimSuffix(h, ":")
		}
	}
	for _, d := range []string{"\\temp\\", "%temp%", "%tmp%", "\\users\\public\\", "\\downloads\\", "\\$recycle.bin\\", "\\perflogs\\"} {
		if strings.Contains(l, d) {
			return "high", "starts from " + strings.Trim(d, "\\")
		}
	}
	for _, x := range []string{".vbs", ".js", ".ps1", ".bat", ".cmd", ".scr", ".hta"} {
		if strings.HasSuffix(strings.Trim(l, "\" "), x) {
			return "medium", "starts a script (" + x + ")"
		}
	}
	if strings.Contains(l, "\\appdata\\") || strings.Contains(l, "%appdata%") || strings.Contains(l, "%localappdata%") {
		return "low", "starts from the user's own folder"
	}
	return "info", ""
}

var runKeys = map[string]string{"run": "Run key", "runonce": "RunOnce", "runonceex": "RunOnceEx",
	"runservices": "RunServices", "runservicesonce": "RunServicesOnce"}

// normalWinlogon: what an untouched Windows has in these values.
var normalWinlogon = map[string][]string{
	"userinit": {"c:\\windows\\system32\\userinit.exe", "userinit.exe", "%systemroot%\\system32\\userinit.exe"},
	"shell":    {"explorer.exe", "c:\\windows\\explorer.exe", "%windir%\\explorer.exe"},
}

// checkKey reports what one key means for persistence.
func checkKey(r *Report, k *RegKey) {
	part := strings.Split(strings.ToLower(k.Path), "\\")
	last, parent := part[len(part)-1], ""
	if len(part) > 1 {
		parent = part[len(part)-2]
	}
	put := func(sev, title, technique, evidence string) {
		r.add(Finding{Severity: sev, Title: title, Evidence: evidence, Category: "persistence", Mitre: []string{technique}, Location: k.Path})
	}
	shown := func(v RegValue) string { return valName(v.Name) + " = " + renderValueData(v) }
	if name := runKeys[last]; name != "" && (parent == "currentversion" || parent == "explorer" || len(part) == 2) {
		for _, v := range k.Values {
			if v.Type != 1 && v.Type != 2 {
				continue
			}
			sev, why := commandRisk(renderValueData(v))
			title := name + " autostart entry"
			if why != "" {
				title += ": " + why
			}
			put(sev, title, "T1547.001", shown(v))
		}
	}
	for _, v := range k.Values {
		data := strings.ToLower(strings.Trim(strings.TrimSpace(renderValueData(v)), ","))
		switch name := strings.ToLower(v.Name); {
		case name == "debugger" && parent == "image file execution options":
			put("high", "IFEO Debugger hijack", "T1546.012", shown(v))
		case last == "winlogon" && parent == "currentversion" && normalWinlogon[name] != nil:
			sev, title := "high", "Winlogon "+v.Name+" changed"
			for _, n := range normalWinlogon[name] {
				if data == n {
					sev, title = "info", "Winlogon "+v.Name+" is the normal one"
				}
			}
			put(sev, title, "T1547.004", shown(v))
		case last == "windows" && parent == "currentversion" && name == "appinit_dlls" && data != "":
			put("high", "AppInit_DLLs injection", "T1546.010", shown(v))
		case parent == "services" && name == "imagepath":
			sev, why := commandRisk(renderValueData(v))
			title := "Service ImagePath"
			if why != "" {
				title += ": " + why
			}
			put(sev, title, "T1543.003", shown(v))
		}
	}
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
		r.add(Finding{Severity: "low", Title: "Dirty hive (sequence mismatch)",
			Evidence: fmt.Sprintf("%d != %d — pending transaction log replay", hv.header.Seq1, hv.header.Seq2),
			Category: "integrity", Mitre: []string{"T1112"}, Location: "hive"})
	}

	for _, k := range hv.Keys {
		checkKey(r, k)
	}
}

func valName(n string) string {
	if n == "" {
		return "(Default)"
	}
	return n
}

// keyTreeRows returns up to `limit` rows (0: all) of (path, subkeys, values, modified).
func keyTreeRows(hv *Hive, limit, width int) [][]string {
	rows := [][]string{}
	for i, k := range hv.Keys {
		if limit > 0 && i >= limit {
			break
		}
		mod := ""
		if !k.Modified.IsZero() {
			mod = k.Modified.UTC().Format("2006-01-02 15:04:05")
		}
		rows = append(rows, []string{truncPath(k.Path, width), strconv.Itoa(int(k.NumSub)), strconv.Itoa(len(k.Values)), mod})
	}
	return rows
}

func truncPath(s string, n int) string {
	r := []rune(s)
	if n <= 0 || len(r) <= n {
		return s
	}
	return "…" + string(r[len(r)-n+1:])
}
