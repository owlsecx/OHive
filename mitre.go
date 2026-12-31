package main

// ---- Shared depth: MITRE ATT&CK technique database (subset) ----
type AttckTech struct {
	ID, Tactic, Name, Description string
}

var attckDB = []AttckTech{
	{"T1001", "Command and Control", "Data Obfuscation", "Obfuscate C2 traffic"},
	{"T1003", "Credential Access", "OS Credential Dumping", "Dump credentials from OS"},
	{"T1005", "Collection", "Data from Local System", "Collect local data"},
	{"T1027", "Defense Evasion", "Obfuscated Files or Information", "Obfuscate files/info"},
	{"T1036", "Defense Evasion", "Masquerading", "Masquerade as legitimate"},
	{"T1041", "Exfiltration", "Exfiltration Over C2 Channel", "Exfil over C2"},
	{"T1046", "Discovery", "Network Service Discovery", "Scan network services"},
	{"T1048", "Exfiltration", "Exfiltration Over Alternative Protocol", "Alt protocol exfil"},
	{"T1055", "Defense Evasion", "Process Injection", "Inject into processes"},
	{"T1059", "Execution", "Command and Scripting Interpreter", "Script interpreters"},
	{"T1059.001", "Execution", "PowerShell", "PowerShell execution"},
	{"T1059.003", "Execution", "Windows Command Shell", "cmd.exe"},
	{"T1059.005", "Execution", "Visual Basic", "VBScript/VBA"},
	{"T1059.007", "Execution", "JavaScript", "JS execution"},
	{"T1068", "Privilege Escalation", "Exploitation for Privilege Escalation", "PrivEsc exploit"},
	{"T1070", "Defense Evasion", "Indicator Removal", "Remove indicators"},
	{"T1070.004", "Defense Evasion", "File Deletion", "Delete files"},
	{"T1071", "Command and Control", "Application Layer Protocol", "App-layer C2"},
	{"T1082", "Discovery", "System Information Discovery", "System info discovery"},
	{"T1083", "Discovery", "File and Directory Discovery", "File discovery"},
	{"T1105", "Command and Control", "Ingress Tool Transfer", "Transfer tools in"},
	{"T1112", "Defense Evasion", "Modify Registry", "Registry modification"},
	{"T1129", "Execution", "Shared Modules", "Load shared modules"},
	{"T1140", "Defense Evasion", "Deobfuscate/Decode Files or Information", "Decode files"},
	{"T1204", "Execution", "User Execution", "User opens malicious file"},
	{"T1204.002", "Execution", "Malicious File", "User opens malicious file"},
	{"T1218", "Defense Evasion", "System Binary Proxy Execution", "Lolbins"},
	{"T1486", "Impact", "Data Encrypted for Impact", "Ransomware encryption"},
	{"T1543", "Persistence", "Create or Modify System Process", "Service/daemon persist"},
	{"T1547", "Persistence", "Boot or Logon Autostart Execution", "Autostart"},
	{"T1547.001", "Persistence", "Registry Run Keys / Startup Folder", "Run keys"},
	{"T1552", "Credential Access", "Unsecured Credentials", "Find credentials"},
	{"T1553", "Defense Evasion", "Subvert Trust Controls", "Trust subversion"},
	{"T1564", "Defense Evasion", "Hide Artifacts", "Hide artifacts"},
	{"T1566", "Initial Access", "Phishing", "Phishing"},
	{"T1566.001", "Initial Access", "Spearphishing Attachment", "Malicious attachment"},
	{"T1574", "Persistence", "Hijack Execution Flow", "Hijack flow"},
	{"T1070.006", "Defense Evasion", "Timestomp", "Change file times"},
	{"T1530", "Collection", "Data from Cloud Storage", "Read cloud storage"},
	{"T1543.003", "Persistence", "Windows Service", "Service persistence"},
	{"T1546.010", "Persistence", "AppInit DLLs", "DLL loaded into every program"},
	{"T1546.012", "Persistence", "Image File Execution Options Injection", "Debugger set for a program"},
	{"T1547.004", "Persistence", "Winlogon Helper DLL", "Winlogon values"},
}

var usedTechniques = []string{"T1112", "T1543.003", "T1546.010", "T1546.012", "T1547.001", "T1547.004"}

func attckLookup(id string) *AttckTech {
	for i := range attckDB {
		if attckDB[i].ID == id {
			return &attckDB[i]
		}
	}
	return nil
}

// attckRows lists the techniques this tool can report.
func attckRows() [][]string {
	rows := [][]string{}
	for _, id := range usedTechniques {
		if t := attckLookup(id); t != nil {
			rows = append(rows, []string{t.ID, t.Tactic, t.Name})
		}
	}
	return rows
}
