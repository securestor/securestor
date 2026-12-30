package scanner

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/klauspost/compress/zstd"
	"github.com/pierrec/lz4/v4"
	"github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

// evil_p4, compressed by CPython's bz2 (Go has no bzip2 writer).
const evilBzip2 = "425a68393141592653592b240c5c00000cf3e05f000002000110000622cc6042040e002000314000d03264114f5184c08f47a89faa4178d28e5094f076185c6da125c5119533f68927f1772453850902b240c5c0"

func compressed(t *testing.T, format string, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	var w io.WriteCloser
	var err error
	switch format {
	case formatGzip:
		w = gzip.NewWriter(&buf)
	case formatZlib:
		w, err = zlib.NewWriterLevel(&buf, 3)
	case formatXZ:
		w, err = xz.NewWriter(&buf)
	case formatLZMA:
		w, err = lzma.NewWriter(&buf)
	case formatLZ4:
		w = lz4.NewWriter(&buf)
	case formatZstd:
		w, err = zstd.NewWriter(&buf)
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// unexpectedFindings leaves out the Low note every pickle gets.
func unexpectedFindings(res *ScanResult) []Vulnerability {
	var out []Vulnerability
	for _, v := range res.Vulnerabilities {
		if v.ID != "PICKLE-WARN-001" {
			out = append(out, v)
		}
	}
	return out
}

func TestLicensesDeclaredByOCIModels(t *testing.T) {
	for config, want := range map[string]string{
		`{"descriptor":{"licenses":["MIT","cc-by-nc-4.0"]}}`: "LICENSE-NC-001",  // ModelPack
		`{"package":{"license":"AGPL-3.0"}}`:                 "LICENSE-GPL-001", // KitOps
	} {
		got := findingIDs(scanModel(t, zipBytes(t, map[string][]byte{"oci-config.json": []byte(config)}), "m.zip").Vulnerabilities)
		if got[want].ID == "" || got["LICENSE-UNKNOWN-001"].ID != "" {
			t.Errorf("%s: %v", config, keys(got))
		}
	}
}

func TestCompressedModelsAreAnalysed(t *testing.T) {
	evil, safe := pickleBytes(t, "evil_p4"), pickleBytes(t, "safe_p4")
	bz, err := hex.DecodeString(evilBzip2)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{"bzip2": bz}
	for _, f := range []string{formatGzip, formatZlib, formatXZ, formatLZMA, formatLZ4, formatZstd} {
		cases[f] = compressed(t, f, evil)
		if got := unexpectedFindings(scanModel(t, compressed(t, f, safe), "m.joblib")); len(got) != 0 {
			t.Errorf("%s: a safe model has findings: %+v", f, got)
		}
	}
	for f, data := range cases {
		if got := findingIDs(scanModel(t, data, "m.joblib").Vulnerabilities); got["PICKLE-RCE-001"].ID == "" {
			t.Errorf("%s: payload missed: %v", f, keys(got))
		}
		inZip := zipBytes(t, map[string][]byte{"repo/m.joblib": data})
		if got := findingIDs(scanModel(t, inZip, "repo.zip").Vulnerabilities); got["PICKLE-RCE-001"].ID == "" {
			t.Errorf("%s in a zip: payload missed: %v", f, keys(got))
		}
	}
	// A damaged file is reported, not passed
	x := compressed(t, formatXZ, bytes.Repeat(safe, 50))
	if got := scanModel(t, x[:20], "m.joblib").Vulnerabilities; len(got) == 0 {
		t.Error("a truncated xz model has no finding")
	}
	// Nesting ends
	deep := evil
	for i := 0; i < 30; i++ {
		deep = compressed(t, formatGzip, deep)
	}
	if got := findingIDs(scanModel(t, deep, "m.joblib").Vulnerabilities); got["MODEL-ARCHIVE-003"].ID == "" {
		t.Errorf("deep nesting not reported: %v", keys(got))
	}
}

func TestStackedPickles(t *testing.T) {
	evil, safe := pickleBytes(t, "evil_p2"), pickleBytes(t, "safe_p2")
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	// PyTorch before 1.6: magic, protocol, system info, model, storage keys, raw tensors.
	// Each tensor starts with its element count; 640 is 80 02, the PROTO opcode's bytes.
	tensors := append(binary.LittleEndian.AppendUint64(nil, 640), make([]byte, 2560)...)
	if got := findingIDs(scanModel(t, join(safe, safe, safe, evil, safe, tensors), "old.pt").Vulnerabilities); got["PICKLE-RCE-001"].ID == "" {
		t.Errorf("payload in the fourth pickle missed: %v", keys(got))
	}
	for _, count := range []uint64{1, 46, 128, 384, 640, 896, 1152, 99} {
		raw := append(binary.LittleEndian.AppendUint64(nil, count), bytes.Repeat([]byte{0xcd, 0xcc, 0x8c, 0x3f}, 500)...)
		if got := unexpectedFindings(scanModel(t, join(safe, safe, safe, safe, safe, raw), "old.pt")); len(got) != 0 {
			t.Errorf("clean legacy checkpoint with %d elements has findings: %+v", count, got)
		}
	}
	// Payload runs before the stream breaks
	if got := findingIDs(scanModel(t, join(safe, evil[:len(evil)-1]), "m.pkl").Vulnerabilities); got["PICKLE-RCE-001"].ID == "" {
		t.Errorf("payload in an unterminated second pickle missed: %v", keys(got))
	}
}

func utf16Bytes(s string, order binary.AppendByteOrder, bom bool) []byte {
	var out []byte
	if bom {
		out = order.AppendUint16(out, 0xfeff)
	}
	for _, u := range utf16.Encode([]rune(s)) {
		out = order.AppendUint16(out, u)
	}
	return out
}

func TestDatasetContainersAndEncodings(t *testing.T) {
	const pii = "id,ssn\n1,123-45-6789\n2,234-56-7890\n3,345-67-8901\n"
	plain := findingIDs(scanDataset(t, []byte(pii), "d.csv").Vulnerabilities)
	piiID := ""
	for id := range plain {
		if strings.Contains(id, "PII") {
			piiID = id
		}
	}
	if piiID == "" {
		t.Fatalf("baseline has no PII finding: %v", keys(plain))
	}
	inner := zipBytes(t, map[string][]byte{"part.csv": []byte(pii)})
	evil := pickleBytes(t, "evil_p4")
	cases := map[string]struct {
		data       []byte
		name, want string
	}{
		"gzip":             {compressed(t, formatGzip, []byte(pii)), "d.csv.gz", piiID},
		"xz":               {compressed(t, formatXZ, []byte(pii)), "d.csv.xz", piiID},
		"utf-16le bom":     {utf16Bytes(pii, binary.LittleEndian, true), "d.csv", piiID},
		"utf-16be bom":     {utf16Bytes(pii, binary.BigEndian, true), "d.csv", piiID},
		"utf-16le no bom":  {utf16Bytes(pii, binary.LittleEndian, false), "d.csv", piiID},
		"nested zip":       {zipBytes(t, map[string][]byte{"a/inner.zip": inner}), "d.zip", piiID},
		"gzip in tar.gz":   {tgzBytes(t, map[string][]byte{"a/d.csv.gz": compressed(t, formatGzip, []byte(pii))}), "d.tar.gz", piiID},
		"tsv formula":      {[]byte("id\tnote\n1\t=cmd|' /C calc'!A0\n2\tok\n"), "d.tsv", "CSV-INJECTION-001"},
		"pickle":           {evil, "d.pkl", "PICKLE-RCE-001"},
		"pickle in zip":    {zipBytes(t, map[string][]byte{"d/x.pkl": evil}), "d.zip", "PICKLE-RCE-001"},
		"pickle in csv.gz": {compressed(t, formatGzip, evil), "d.pkl.gz", "PICKLE-RCE-001"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if got := findingIDs(scanDataset(t, c.data, c.name).Vulnerabilities); got[c.want].ID == "" {
				t.Fatalf("want %s, got %v", c.want, keys(got))
			}
		})
	}
	for name, data := range map[string][]byte{
		"d.tsv":    []byte("id\tdelta\n1\t-1.5\n2\t+3\n"),
		"d.csv.gz": compressed(t, formatGzip, []byte("id,v\n1,a\n2,b\n")),
		"d.csv":    utf16Bytes("id,v\n1,a\n2,b\n", binary.LittleEndian, true),
	} {
		for _, v := range scanDataset(t, data, name).Vulnerabilities {
			if v.Severity == "CRITICAL" || v.Severity == "HIGH" {
				t.Errorf("clean %s: %+v", name, v)
			}
		}
	}
	bomb := inner
	for i := 0; i < 10; i++ {
		bomb = zipBytes(t, map[string][]byte{"n.zip": bomb})
	}
	if got := findingIDs(scanDataset(t, bomb, "d.zip").Vulnerabilities); got["DATASET-SAMPLED-001"].ID == "" {
		t.Errorf("deep nesting not reported: %v", keys(got))
	}
}

func TestIsFormulaCell(t *testing.T) {
	for cell, want := range map[string]bool{
		"=1+1": true, "=HYPERLINK(\"http://x\")": true, "@SUM(1+1)*cmd|' /C calc'!A0": true, "-2+3+cmd|' /C calc'!A0": true,
		"+SUM(A1:A2)": true, " =cmd|'/C calc'!A0": true,
		"-1.5": false, "+3": false, "+49 170 1234567": false, "@alice": false, "- item (one)": false, "": false, "=": false, "=> next": false, "a=b": false, "-": false,
	} {
		if got := isFormulaCell(cell); got != want {
			t.Errorf("isFormulaCell(%q) = %v", cell, got)
		}
	}
}

func purls(cs []packageComponent) string {
	var out []string
	for _, c := range cs {
		out = append(out, c.PURL)
	}
	return strings.Join(out, " ")
}

func TestManifestComponents(t *testing.T) {
	npm := `{"name":"@acme/app","version":"1.2.3","license":{"type":"MIT"},"dependencies":{"lodash":"4.17.4","minimist":"^1.2.0","alias":"npm:left-pad@1.3.0","git":"github:a/b"},"devDependencies":{"mocha":"1.0.0"}}`
	meta := "Metadata-Version: 2.1\nName: My_Pkg\nVersion: 1.0\nRequires-Dist: Django (==2.0)\nRequires-Dist: requests>=2.0\nRequires-Dist: six==1.10.*\nRequires-Dist: PyYAML[x]==5.1 ; python_version > \"3\"\nRequires-Dist: pytest==3.0 ; extra == 'test'\n\nName: not-this\n"
	const py = "pkg:pypi/my-pkg@1.0 pkg:pypi/django@2.0 pkg:pypi/pyyaml@5.1"
	cases := map[string]struct {
		data []byte
		want string
	}{
		"npm":   {tgzBytes(t, map[string][]byte{"package/package.json": []byte(npm)}), "pkg:npm/%40acme/app@1.2.3 pkg:npm/left-pad@1.3.0 pkg:npm/lodash@4.17.4"},
		"wheel": {zipBytes(t, map[string][]byte{"my_pkg-1.0.dist-info/METADATA": []byte(meta), "x/y.dist-info/METADATA": []byte("Name: vendored\nVersion: 9\n")}), py},
		"sdist": {tgzBytes(t, map[string][]byte{"my_pkg-1.0/PKG-INFO": []byte(meta)}), py},
		"other": {zipBytes(t, map[string][]byte{"a.txt": []byte("x")}), ""},
		"text":  {[]byte("hello world"), ""},
	}
	for name, c := range cases {
		if got := purls(manifestComponents(context.Background(), writeArtifactTemp(t, c.data))); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, c.want)
		}
	}
}

// With SCANNER_SAMPLES set to a directory holding vulnerable packages, and syft and grype on
// PATH, every one of them must have findings.
func TestSyftScannerRealPackages(t *testing.T) {
	dir := os.Getenv("SCANNER_SAMPLES")
	if dir == "" {
		t.Skip("SCANNER_SAMPLES not set")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*"))
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		name := filepath.Base(f)
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			typ := "npm"
			switch filepath.Ext(name) {
			case ".whl":
				typ = "pypi"
			case ".pom":
				typ = "maven"
			}
			if strings.HasPrefix(name, "Django") {
				typ = "pypi"
			}
			res, err := NewSyftScanner().ScanWithMetadata(context.Background(), writeArtifactTemp(t, data), typ, map[string]interface{}{"original_filename": name})
			if err != nil {
				t.Fatal(err)
			}
			pk := map[string]int{}
			for _, v := range res.Vulnerabilities {
				pk[v.Package+" "+v.Version]++
			}
			t.Log(pk)
			if len(pk) == 0 {
				t.Error("no findings")
			}
		})
	}
}

// Files written by joblib 1.6 with numpy arrays, whose bytes joblib puts inside the pickle stream.
var realJoblib = map[string]string{
	"clean":                       "gASV2gAAAAAAAAB9lCiMAWaUjBNqb2JsaWIubnVtcHlfcGlja2xllIwRTnVtcHlBcnJheVdyYXBwZXKUk5QpgZR9lCiMCHN1YmNsYXNzlIwFbnVtcHmUjAduZGFycmF5lJOUjAVzaGFwZZRLAksDhpSMBW9yZGVylIwBQ5SMBWR0eXBllGgIjAVkdHlwZZSTlIwCZjiUiYiHlFKUKEsDjAE8lE5OTkr/////Sv////9LAHSUYowKYWxsb3dfbW1hcJSIjBtudW1weV9hcnJheV9hbGlnbm1lbnRfYnl0ZXOUSxB1Ygr/////////////AAAAAAAAAAAAAAAAAADwPwAAAAAAAABAAAAAAAAACEAAAAAAAAAQQAAAAAAAABRAlSkAAAAAAAAAjAFllGgEKYGUfZQoaAdoCmgLSwBLBIaUaA1oDmgPaBRoF4hoGEsQdWIN/////////////////5UkAAAAAAAAAIwBepRoBCmBlH2UKGgHaApoCyloDWgOaA9oFGgXiGgYSxB1YgL//wAAAAAAABRAlUMAAAAAAAAAjAF1lGgEKYGUfZQoaAdoCmgLSwKFlGgNaA5oD2gRjAJVM5SJiIeUUpQoSwNoFU5OTksMSwRLCHSUYmgXiGgYSxB1Ygv//////////////2EAAABiAAAAYwAAAGQAAABlAAAAAAAAAJVLAAAAAAAAAIwBb5RoBCmBlH2UKGgHaApoC0sChZRoDWgOaA9oEYwCTziUiYiHlFKUKEsDjAF8lE5OTkr/////Sv////9LP3SUYmgXiWgYSxB1YoAFlZQAAAAAAAAAjBZudW1weS5fY29yZS5tdWx0aWFycmF5lIwMX3JlY29uc3RydWN0lJOUjAVudW1weZSMB25kYXJyYXmUk5RLAIWUQwFilIeUUpQoSwFLAoWUaAOMBWR0eXBllJOUjAJPOJSJiIeUUpQoSwOMAXyUTk5OSv////9K/////0s/dJRiiV2UKH2UjAFhlEsBc05ldJRiLpWCAAAAAAAAAIwBc5RoBCmBlH2UKGgHaApoC0sChZRoDWgOaA9oEYwDVjEylImIh5RSlChLA2gvTowBYZSMAWKUhpR9lChoOGgRjAJpNJSJiIeUUpQoSwNoFU5OTkr/////Sv////9LAHSUYksAhpRoOWgUSwSGlHVLDEsBSxB0lGJoF4hoGEsQdWIJ////////////AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAlUoAAAAAAAAAjAFulGgEKYGUfZQoaAdoCmgLTYAChZRoDWgOaA9oEYwCdTGUiYiHlFKUKEsDaC9OTk5K/////0r/////SwB0lGJoF4hoGEsQdWIE/////wEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQF1Lg==",
	"evil after arrays":           "gASV2gAAAAAAAAB9lCiMAWaUjBNqb2JsaWIubnVtcHlfcGlja2xllIwRTnVtcHlBcnJheVdyYXBwZXKUk5QpgZR9lCiMCHN1YmNsYXNzlIwFbnVtcHmUjAduZGFycmF5lJOUjAVzaGFwZZRLAksDhpSMBW9yZGVylIwBQ5SMBWR0eXBllGgIjAVkdHlwZZSTlIwCZjiUiYiHlFKUKEsDjAE8lE5OTkr/////Sv////9LAHSUYowKYWxsb3dfbW1hcJSIjBtudW1weV9hcnJheV9hbGlnbm1lbnRfYnl0ZXOUSxB1Ygr/////////////AAAAAAAAAAAAAAAAAADwPwAAAAAAAABAAAAAAAAACEAAAAAAAAAQQAAAAAAAABRAlSkAAAAAAAAAjAFllGgEKYGUfZQoaAdoCmgLSwBLBIaUaA1oDmgPaBRoF4hoGEsQdWIN/////////////////5UkAAAAAAAAAIwBepRoBCmBlH2UKGgHaApoCyloDWgOaA9oFGgXiGgYSxB1YgL//wAAAAAAABRAlUMAAAAAAAAAjAF1lGgEKYGUfZQoaAdoCmgLSwKFlGgNaA5oD2gRjAJVM5SJiIeUUpQoSwNoFU5OTksMSwRLCHSUYmgXiGgYSxB1Ygv//////////////2EAAABiAAAAYwAAAGQAAABlAAAAAAAAAJVLAAAAAAAAAIwBb5RoBCmBlH2UKGgHaApoC0sChZRoDWgOaA9oEYwCTziUiYiHlFKUKEsDjAF8lE5OTkr/////Sv////9LP3SUYmgXiWgYSxB1YoAFlZQAAAAAAAAAjBZudW1weS5fY29yZS5tdWx0aWFycmF5lIwMX3JlY29uc3RydWN0lJOUjAVudW1weZSMB25kYXJyYXmUk5RLAIWUQwFilIeUUpQoSwFLAoWUaAOMBWR0eXBllJOUjAJPOJSJiIeUUpQoSwOMAXyUTk5OSv////9K/////0s/dJRiiV2UKH2UjAFhlEsBc05ldJRiLpWCAAAAAAAAAIwBc5RoBCmBlH2UKGgHaApoC0sChZRoDWgOaA9oEYwDVjEylImIh5RSlChLA2gvTowBYZSMAWKUhpR9lChoOGgRjAJpNJSJiIeUUpQoSwNoFU5OTkr/////Sv////9LAHSUYksAhpRoOWgUSwSGlHVLDEsBSxB0lGJoF4hoGEsQdWIJ////////////AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAlUoAAAAAAAAAjAFulGgEKYGUfZQoaAdoCmgLTYAChZRoDWgOaA9oEYwCdTGUiYiHlFKUKEsDaC9OTk5K/////0r/////SwB0lGJoF4hoGEsQdWIE/////wEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQGVIgAAAAAAAACMAXiUjAVwb3NpeJSMBnN5c3RlbZSTlIwCaWSUhZRSlHUu",
	"evil bz2":                    "QlpoMzFBWSZTWbQmKz0AAXB/4v//78gUYbxk6BuTgr//3vdz5A4AABBACMAB/Da22NhpJ6hIGNNCNqMTDRNMjJoPUyaZMIMEZqPIJmmg0RT2oCjT1HiaT1AaABtIB6QBkZABkAYDgyDRoAyaYhpoMgxDCBoDRiYjQAACRTSJNNTaank8pGjRmSYhkeoNA9TQ9IANAyaNHo9U2lZt82tubvH3MOLNv4MGigPNk8+/NCL7QDAuskEkWEqhZiY1eYSYoUwiEmuR585wEmNJnrkMUlRRbpAiUnQKR03TE6ZwK1EhOgnAoYKmYE4Q4JKhkME+cviB6+qKOKq5+HbMsb2X30e7gJRYYRq6828IIspxVkhIQVSUTIq8yw2hUAJTJjT2XI+5OTxlAHGoATVpUkm/NOGFCARHi7kD+uOHGayWelxtNmqG1CHOGJQSQhRgXXFrCBE0Npppl0O8BN0FiOjR+F56sc4DEq3YCWwJ1irFIMj9QsouA+TPmzCdrqpvnRsTLtzav11VGkn8+odg3ArNlTZxgutmUHKJ4sitIMurmjlWUSidhLQDXBIc2SGQEuMAlyQ+60x6OftbbzGGkCtwkqiu74hcdSoaAnDipXcbC9gePUKhmmrmGCapWglsvZji1s7GlkrzqkZIcXHuJfZG6lGfEkqGVuWiwPLDbbHLVkBO1JTtyS0OMDlS5GWcz08Wp/P8WAWusA81rX3reKdIWF52Cb7fMKDz2Z68XaxIYJ1EWHuNHiUZviMxX6DfffHx1d9rupY2hqAA4TBETMAIPpc88Qu5IpwoSFoTFZ6A",
	"evil in object array":        "gASV0QAAAAAAAACME2pvYmxpYi5udW1weV9waWNrbGWUjBFOdW1weUFycmF5V3JhcHBlcpSTlCmBlH2UKIwIc3ViY2xhc3OUjAVudW1weZSMB25kYXJyYXmUk5SMBXNoYXBllEsChZSMBW9yZGVylIwBQ5SMBWR0eXBllGgGjAVkdHlwZZSTlIwCTziUiYiHlFKUKEsDjAF8lE5OTkr/////Sv////9LP3SUYowKYWxsb3dfbW1hcJSJjBtudW1weV9hcnJheV9hbGlnbm1lbnRfYnl0ZXOUSxB1YoAFlagAAAAAAAAAjBZudW1weS5fY29yZS5tdWx0aWFycmF5lIwMX3JlY29uc3RydWN0lJOUjAVudW1weZSMB25kYXJyYXmUk5RLAIWUQwFilIeUUpQoSwFLAoWUaAOMBWR0eXBllJOUjAJPOJSJiIeUUpQoSwOMAXyUTk5OSv////9K/////0s/dJRiiV2UKIwFcG9zaXiUjAZzeXN0ZW2Uk5SMAmlklIWUUpRLAWV0lGIuLg==",
	"evil if read by pickle.load": "gASV1gAAAAAAAAB9lIwBYZSME2pvYmxpYi5udW1weV9waWNrbGWUjBFOdW1weUFycmF5V3JhcHBlcpSTlCmBlH2UKIwIc3ViY2xhc3OUjAVudW1weZSMB25kYXJyYXmUk5SMBXNoYXBllEsZhZSMBW9yZGVylIwBQ5SMBWR0eXBllGgIjAVkdHlwZZSTlIwCdTGUiYiHlFKUKEsDjAF8lE5OTkr/////Sv////9LAHSUYowKYWxsb3dfbW1hcJSIjBtudW1weV9hcnJheV9hbGlnbm1lbnRfYnl0ZXOUTnViY3Bvc2l4CnN5c3RlbQooWAIAAABpZHRSLnMu",
	"clean unpadded":              "gASV1wAAAAAAAAB9lCiMAWGUjBNqb2JsaWIubnVtcHlfcGlja2xllIwRTnVtcHlBcnJheVdyYXBwZXKUk5QpgZR9lCiMCHN1YmNsYXNzlIwFbnVtcHmUjAduZGFycmF5lJOUjAVzaGFwZZRLyIWUjAVvcmRlcpSMAUOUjAVkdHlwZZRoCIwFZHR5cGWUk5SMAnUxlImIh5RSlChLA4wBfJROTk5K/////0r/////SwB0lGKMCmFsbG93X21tYXCUiIwbbnVtcHlfYXJyYXlfYWxpZ25tZW50X2J5dGVzlE51YgABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj9AQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVpbXF1eX2BhYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ent8fX5/gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp+goaKjpKWmp6ipqqusra6vsLGys7S1tre4ubq7vL2+v8DBwsPExcbHlUoAAAAAAAAAjAFilGgEKYGUfZQoaAdoCmgLSzKFlGgNaA5oD2gRjAJmOJSJiIeUUpQoSwOMATyUTk5OSv////9K/////0sAdJRiaBeIaBhOdWIAAAAAAAD4PwAAAAAAAPg/AAAAAAAA+D8AAAAAAAD4PwAAAAAAAPg/AAAAAAAA+D8AAAAAAAD4PwAAAAAAAPg/AAAAAAAA+D8AAAAAAAD4PwAAAAAAAPg/AAAAAAAA+D8AAAAAAAD4PwAAAAAAAPg/AAAAAAAA+D8AAAAAAAD4PwAAAAAAAPg/AAAAAAAA+D8AAAAAAAD4PwAAAAAAAPg/AAAAAAAA+D8AAAAAAAD4PwAAAAAAAPg/AAAAAAAA+D8AAAAAAAD4PwAAAAAAAPg/AAAAAAAA+D8AAAAAAAD4PwAAAAAAAPg/AAAAAAAA+D8AAAAAAAD4PwAAAAAAAPg/AAAAAAAA+D8AAAAAAAD4PwAAAAAAAPg/AAAAAAAA+D8AAAAAAAD4PwAAAAAAAPg/AAAAAAAA+D8AAAAAAAD4PwAAAAAAAPg/AAAAAAAA+D8AAAAAAAD4PwAAAAAAAPg/AAAAAAAA+D8AAAAAAAD4PwAAAAAAAPg/AAAAAAAA+D8AAAAAAAD4PwAAAAAAAPg/dS4=",
}

func TestJoblibArraysInsideThePickle(t *testing.T) {
	for name, enc := range realJoblib {
		data, err := base64.StdEncoding.DecodeString(enc)
		if err != nil {
			t.Fatal(err)
		}
		res := scanModel(t, data, "m.joblib")
		if strings.HasPrefix(name, "clean") {
			if got := unexpectedFindings(res); len(got) != 0 {
				t.Errorf("%s: %+v", name, got)
			}
		} else if got := findingIDs(res.Vulnerabilities); got["PICKLE-RCE-001"].ID == "" {
			t.Errorf("%s: payload missed: %v", name, keys(got))
		}
	}
	// An array that cannot be measured is reported, never passed over
	data, _ := base64.StdEncoding.DecodeString(realJoblib["clean"])
	odd := bytes.Replace(data, []byte("\x8c\x02f8"), []byte("\x8c\x02q8"), 1)
	if got := findingIDs(scanModel(t, odd, "m.joblib").Vulnerabilities); got["PICKLE-MALFORMED-001"].ID == "" {
		t.Errorf("unknown dtype not reported: %v", keys(got))
	}
}
