package main

import (
	"encoding/binary"
	"fmt"
	"strconv"
)

// ============================================================
//  Self-test — builds a valid synthetic hive and asserts the
//  real cell parser reconstructs the key tree and value data.
// ============================================================

func runSelfTest() int {
	pass, fail := 0, 0
	check := func(name string, cond bool, detail string) {
		if cond {
			pass++
			okMsg(name)
		} else {
			fail++
			errMsg(name + " — " + detail)
		}
	}
	fmt.Println()
	line(66)
	fmt.Println("  " + col("⬡  OHive self-test", B+CY))
	line(66)
	fmt.Println()

	data := buildSyntheticHive()
	h, _ := parseHiveHeader(data)
	check("synthetic hive signature regf", h.Signature == "regf", h.Signature)
	check("header file name SYNTH", h.FileName == "SYNTH", h.FileName)
	check("root offset populated", h.RootOffset != 0 && h.RootOffset != 0xffffffff, fmt.Sprintf("0x%x", h.RootOffset))

	hv, err := parseHive(data)
	check("hive parses", err == nil && hv != nil, errStr(err))
	if hv != nil {
		check("two keys parsed (ROOT, Run)", len(hv.Keys) == 2, strconv.Itoa(len(hv.Keys)))
		var runKey *RegKey
		for _, k := range hv.Keys {
			if k.Name == "Run" {
				runKey = k
			}
		}
		check("Run subkey found", runKey != nil, "")
		if runKey != nil {
			check("Run path is ROOT\\Run", runKey.Path == "ROOT\\Run", runKey.Path)
			check("Run has 2 values", len(runKey.Values) == 2, strconv.Itoa(len(runKey.Values)))
			var sz, dw *RegValue
			for i := range runKey.Values {
				switch runKey.Values[i].Name {
				case "Backdoor":
					sz = &runKey.Values[i]
				case "Count":
					dw = &runKey.Values[i]
				}
			}
			check("REG_SZ value decodes", sz != nil && renderValueData(*sz) == "powershell.exe", condPtr(sz))
			check("REG_SZ type name", sz != nil && sz.TypeName == "REG_SZ", "")
			check("REG_DWORD inline = 5", dw != nil && len(dw.Data) >= 4 && binary.LittleEndian.Uint32(dw.Data) == 5, "")
			check("key modified time parsed", !runKey.Modified.IsZero(), runKey.Modified.String())
		}
	}

	// Detection pipeline fires on the Run key + executable value.
	r := runDemo()
	titles := map[string]bool{}
	for _, f := range r.Findings {
		titles[f.Title] = true
	}
	check("no finding for a plain number", !titles["Run key autostart entry"], "")
	check("script host in Run finding", titles["Run key autostart entry: uses powershell"], "")

	// Big-data / value type map sanity.
	check("REG_MULTI_SZ type name", regValueTypes[7] == "REG_MULTI_SZ", regValueTypes[7])
	check("DWORD render", renderValueData(RegValue{Type: 4, Data: []byte{0x2a, 0, 0, 0}}) == "0x0000002a (42)", renderValueData(RegValue{Type: 4, Data: []byte{0x2a, 0, 0, 0}}))

	fmt.Println()
	if fail == 0 {
		okMsg(fmt.Sprintf("All %d checks passed.", pass))
		return 0
	}
	errMsg(fmt.Sprintf("%d passed, %d failed.", pass, fail))
	return 1
}

func errStr(e error) string {
	if e == nil {
		return "nil"
	}
	return e.Error()
}

func condPtr(v *RegValue) string {
	if v == nil {
		return "nil"
	}
	return renderValueData(*v)
}
