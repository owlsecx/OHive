package main

import (
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
// Help & Usage  (interactive menu [H])
// Page 1: in-app guide (what the tool does, every menu option, tips).
// Page 2: the full command-line reference (same text as --help).
// ---------------------------------------------------------------------------

type owlHelpItem struct{ key, text string }

func owlHelpWrap(s string, width int) []string {
	var out []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		cur := ""
		for _, w := range words {
			if cur != "" && len([]rune(cur))+1+len([]rune(w)) > width {
				out = append(out, cur)
				cur = w
			} else if cur == "" {
				cur = w
			} else {
				cur += " " + w
			}
		}
		out = append(out, cur)
	}
	return out
}

func owlHelpTitle(t string) {
	fmt.Println()
	fmt.Println("  " + col("▸ "+t, B+CY))
}

func owlHelpPara(lines []string) {
	for _, l := range lines {
		for _, w := range owlHelpWrap(l, 60) {
			fmt.Println("    " + col(w, W))
		}
	}
}

func owlHelpRows(items []owlHelpItem) {
	kw := 0
	for _, it := range items {
		if n := len([]rune(it.key)); n > kw {
			kw = n
		}
	}
	for _, it := range items {
		k := "[" + it.key + "]" + strings.Repeat(" ", kw-len([]rune(it.key)))
		for i, w := range owlHelpWrap(it.text, 56-kw) {
			if i == 0 {
				fmt.Println("    " + col(k, YLW+B) + "  " + col(w, W))
			} else {
				fmt.Println("    " + strings.Repeat(" ", kw+2) + "  " + col(w, W))
			}
		}
	}
}

func owlHelpRule() { fmt.Println(col(strings.Repeat("─", 66), CY)) }

func tuiHelp() {
	clear()
	banner()
	owlHelpRule()
	fmt.Println("  " + col("⬡  Help & Usage — "+APPNAME, B+CY))
	owlHelpRule()
	owlHelpTitle("WHAT IT DOES")
	owlHelpPara(owlHelpAbout)
	owlHelpTitle("HOW TO USE THE MENU")
	owlHelpPara(owlHelpFlow)
	owlHelpTitle("MENU OPTIONS")
	owlHelpRows(owlHelpMenu)
	owlHelpTitle("TIPS")
	owlHelpRows(owlHelpTips)
	fmt.Println()
	owlHelpRule()
	fmt.Println("  " + col("Next page: command-line flags & copy-paste examples", DIM))
	pause()
	clear()
	owlHelpCLI()
	fmt.Println()
	fmt.Println("  " + col("Tip: the same reference is printed by  "+APPNAME+" --help", DIM))
	pause()
}

var owlHelpAbout = []string{
	"OHive parses Windows registry hive files offline with its own regf reader (no Windows and no external library). It reads SYSTEM, SOFTWARE, SECURITY, SAM and NTUSER.DAT files copied from a disk image or a live triage, walks the key tree and looks for programs that start by themselves.",
	"It flags persistence (Run / RunOnce keys, services, Winlogon, AppInit_DLLs and debugger hooks), maps findings to MITRE ATT&CK and grades the hive. Entries that every Windows has are listed as notes and do not lower the grade.",
}

var owlHelpFlow = []string{
	"Type the number of an option and press Enter. Use [1] to analyze a hive you copied, or [4] to see a full example with no file. [H] opens this help, [0] or q quits.",
	"Hives live under C:\\Windows\\System32\\config (SYSTEM, SOFTWARE, SECURITY, SAM) and in each user profile (NTUSER.DAT). Copy them out of a mounted image or triage package; this tool never touches a live registry.",
}

var owlHelpMenu = []owlHelpItem{
	{"1", "Analyze hive: enter the path of a hive file. Shows the findings (persistence, artefacts ...), ATT&CK tags and a grade."},
	{"2", "Key tree: enter a hive path to print its key tree with subkey / value counts and last-modified times."},
	{"3", "ATT&CK techniques: the MITRE techniques this tool can detect."},
	{"4", "Run demo: parses a built-in synthetic hive so you can see every finding type."},
}

var owlHelpTips = []owlHelpItem{
	{"*", "Different hives hold different evidence: SYSTEM has the services, SOFTWARE has the Run keys and Winlogon of the machine, NTUSER.DAT has the Run keys of one user. Analyze the one that fits your question."},
	{"*", "On the command line, --tree prints the key tree and --format json / sarif feeds the findings into other tools."},
	{"*", "Copy hives from an image or triage set; never analyze a running system's live hive files directly."},
}

func owlHelpCLI() { printHelp() }
