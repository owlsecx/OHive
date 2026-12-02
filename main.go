// ============================================================
//
//	OHive — Windows Registry Hive Parser
//	Author  : khaled.s.haddad
//	Website : owlsec.org
//	Language: Go (stdlib only) — OWL suite
//
// ============================================================
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
)

const APPNAME = "OHive"

const SUITE = "Owl Forensics Suite"

const TAGLINE = "Windows Registry Hive Parser"

const SUBLINE = "regf cells · nk/vk/lf/lh/li/ri · key tree · value decode · ATT&CK persistence"

const AUTHOR = "khaled.s.haddad"

const WEBSITE = "owlsec.org"

const VERSION = "1.0"

func writeUsageHeader(w io.Writer, extra string) {
	fmt.Fprintf(w, "%s — %s\n", APPNAME, TAGLINE)
	fmt.Fprintf(w, "Author: khaled.s.haddad  |  https://owlsec.org  |  v%s\n\n", VERSION)
	fmt.Fprintf(w, "USAGE:\n  %s [options]\n  %s --demo\n  %s  (no args → interactive TUI)\n\n", APPNAME, APPNAME, APPNAME)
	fmt.Fprintf(w, "COMMON OPTIONS:\n")
	fmt.Fprintf(w, "  -h, --help            Show this help\n")
	fmt.Fprintf(w, "  --version             Print version\n")
	fmt.Fprintf(w, "  --demo                Run self-contained demo with synthetic data\n")
	fmt.Fprintf(w, "  --format FMT          Output format: txt|md|json|csv|sarif (default txt)\n")
	fmt.Fprintf(w, "  --output FILE         Write report to FILE (default stdout)\n")
	fmt.Fprintf(w, "  --no-color            Disable ANSI colors\n")
	if extra != "" {
		fmt.Fprintf(w, "\nTOOL OPTIONS:\n%s\n", extra)
	}
	fmt.Fprintf(w, "\nEXAMPLES:\n")
	fmt.Fprintf(w, "  %s --input SYSTEM\n", APPNAME)
	fmt.Fprintf(w, "  %s --input NTUSER.DAT --tree\n", APPNAME)
	fmt.Fprintf(w, "  %s --input SOFTWARE --format json --output hive.json\n", APPNAME)
	fmt.Fprintf(w, "  %s --input SYSTEM --format sarif --output hive.sarif\n", APPNAME)
	fmt.Fprintf(w, "  %s --demo\n\n", APPNAME)
	fmt.Fprintf(w, "EXPORTS: TXT, Markdown, JSON, CSV, SARIF 2.1.0\n")
	fmt.Fprintf(w, "MITRE ATT&CK tags included on findings where applicable.\n")
	fmt.Fprintf(w, "Grading scale: A+ … F based on finding severity weights.\n")
}

func runDemo() *Report {
	r := newReport("demo")
	data := buildSyntheticHive()
	hv, err := parseHive(data)
	if err != nil {
		r.add(Finding{Severity: "high", Title: "Demo hive parse failed", Evidence: err.Error(), Category: "format", Location: "demo"})
		r.finalize()
		return r
	}
	analyzeHive(r, hv)
	r.finalize()
	return r
}

func runAnalyze(path, format, output string) int {
	data, err := readFileLimited(path, 1<<30)
	if err != nil {
		errMsg(err.Error())
		return 1
	}
	r := newReport(path)
	hv, err := parseHive(data)
	if err != nil {
		// Still surface the header + a raw string scan so a damaged hive is useful.
		h, hf := parseHiveHeader(data)
		for _, f := range hf {
			r.add(f)
		}
		r.add(Finding{Severity: "high", Title: "Hive parse failed", Evidence: err.Error(), Category: "format", Mitre: []string{"T1112"}, Location: path})
		for _, f := range scanHiveCells(data) {
			r.add(f)
		}
		_ = h
		r.finalize()
		_ = exportReport(r, format, output)
		if output != "" || format == "txt" {
			printReportSummary(r)
		}
		return 1
	}
	analyzeHive(r, hv)
	r.finalize()
	_ = exportReport(r, format, output)
	if output != "" || format == "txt" {
		printReportSummary(r)
	}
	return 0
}

func printHelp() {
	extra := `  --input PATH          Registry hive to parse (SYSTEM, SOFTWARE, NTUSER.DAT, ...)
  --path PATH           Alias for --input
  --tree                Print the parsed key tree and exit
  --list-attck          Show ATT&CK techniques
  --selftest            Run internal self-tests

`
	writeUsageHeader(os.Stdout, extra)
}

func runCLI(args []string) int {
	fs := flag.NewFlagSet(APPNAME, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var showHelp, showVersion, demo, noColorFlag, listAttck, selfTest, treeFlag bool
	var format, output, input, dumpHivePath string
	fs.BoolVar(&showHelp, "help", false, "")
	fs.BoolVar(&showHelp, "h", false, "")
	fs.BoolVar(&showVersion, "version", false, "")
	fs.BoolVar(&demo, "demo", false, "")
	fs.BoolVar(&noColorFlag, "no-color", false, "")
	fs.StringVar(&format, "format", "txt", "")
	fs.StringVar(&output, "output", "", "")
	fs.StringVar(&input, "input", "", "")
	fs.StringVar(&input, "path", "", "")
	fs.BoolVar(&listAttck, "list-attck", false, "")
	fs.BoolVar(&selfTest, "selftest", false, "")
	fs.BoolVar(&treeFlag, "tree", false, "")
	fs.StringVar(&dumpHivePath, "dump-hive", "", "")
	if err := fs.Parse(args); err != nil {
		errMsg(err.Error())
		printHelp()
		return 2
	}
	if noColorFlag {
		noColor = true
	}
	if showHelp {
		printHelp()
		return 0
	}
	if showVersion {
		fmt.Printf("%s %s\n", APPNAME, VERSION)
		return 0
	}
	if listAttck {
		table([]string{"ID", "Tactic", "Name"}, attckRows())
		return 0
	}
	if selfTest {
		return runSelfTest()
	}
	if dumpHivePath != "" {
		if err := os.WriteFile(dumpHivePath, buildSyntheticHive(), 0o644); err != nil {
			errMsg(err.Error())
			return 1
		}
		okMsg("wrote synthetic hive to " + dumpHivePath)
		return 0
	}
	if treeFlag {
		if input == "" {
			errMsg("--tree needs --input")
			return 2
		}
		data, err := readFileLimited(input, 1<<30)
		if err != nil {
			errMsg(err.Error())
			return 1
		}
		hv, err := parseHive(data)
		if err != nil {
			errMsg(err.Error())
			return 1
		}
		table([]string{"Key path", "Subkeys", "Values", "Modified (UTC)"}, keyTreeRows(hv, 200))
		okMsg(fmt.Sprintf("%d keys, %d values", len(hv.Keys), hv.valueCount))
		return 0
	}
	if demo {
		r := runDemo()
		_ = exportReport(r, format, output)
		if output != "" || format == "txt" {
			printReportSummary(r)
		}
		return 0
	}
	if input == "" {
		printHelp()
		return 2
	}
	return runAnalyze(input, format, output)
}

func runTUI() {
	for {
		choice := menu("Main Menu", [][2]string{
			{"Analyze hive", "parse a hive: persistence & artefacts"},
			{"Key tree", "print the key tree of a hive"},
			{"ATT&CK techniques", "techniques this tool detects"},
			{"Run demo", "synthetic hive, no file needed"},
		})
		switch choice {
		case "0", "00", "q", "Q", "":
			okMsg("Goodbye.")
			return
		case "h", "H", "help", "?":
			tuiHelp()
		case "1":
			p := prompt("hive path")
			runAnalyze(p, "txt", "")
			pause()
		case "2":
			p := prompt("hive path")
			data, err := readFileLimited(p, 1<<30)
			if err != nil {
				errMsg(err.Error())
				pause()
				continue
			}
			hv, err := parseHive(data)
			if err != nil {
				errMsg(err.Error())
				pause()
				continue
			}
			table([]string{"Key path", "Subkeys", "Values", "Modified (UTC)"}, keyTreeRows(hv, 100))
			okMsg(fmt.Sprintf("%d keys, %d values", len(hv.Keys), hv.valueCount))
			pause()
		case "3":
			table([]string{"ID", "Tactic", "Name"}, attckRows())
			pause()
		case "4":
			printReportSummary(runDemo())
			pause()
		default:
			warnMsg("Invalid selection")
			pause()
		}
	}
}

func main() {
	if len(os.Args) <= 1 {
		runTUI()
		return
	}
	for _, a := range os.Args[1:] {
		if a == "--no-color" {
			noColor = true
		}
	}
	os.Exit(runCLI(os.Args[1:]))
}
