package scanner

import (
	"encoding/binary"
	"encoding/json"
	"testing"
)

func TestDamagedSafetensorsAreReported(t *testing.T) {
	build := func(header map[string]any, data int) []byte {
		h, _ := json.Marshal(header)
		return append(append(binary.LittleEndian.AppendUint64(nil, uint64(len(h))), h...), make([]byte, data)...)
	}
	tensor := func(dtype string, from, to int, shape ...int) map[string]any {
		return map[string]any{"dtype": dtype, "shape": append([]int{}, shape...), "data_offsets": []int{from, to}}
	}
	good := build(map[string]any{"a": tensor("F32", 0, 16, 2, 2), "b": tensor("F32", 16, 20), "c": tensor("I8", 20, 20, 0, 3), "d": tensor("NEW9", 20, 25, 7)}, 25)
	if got := scanModel(t, good, "m.safetensors").Vulnerabilities; len(got) != 0 {
		t.Errorf("good file: %+v", got)
	}
	for name, data := range map[string][]byte{
		"huge header length": append(binary.LittleEndian.AppendUint64(nil, 1<<62), "{}"...),
		"four bytes":         {1, 0, 0, 0},
		"cut short":          good[:len(good)-5],
		"overlap":            build(map[string]any{"a": tensor("F32", 0, 16, 4), "b": tensor("F32", 0, 16, 4)}, 16),
		"wrong shape":        build(map[string]any{"a": tensor("F32", 0, 16, 999)}, 16),
		"overflowing shape":  build(map[string]any{"a": tensor("F32", 0, 16, 1<<62, 1<<62)}, 16),
		"gap":                build(map[string]any{"a": tensor("U8", 0, 4, 4), "b": tensor("U8", 8, 12, 4)}, 12),
		"trailing data":      build(map[string]any{"a": tensor("U8", 0, 4, 4)}, 400),
	} {
		if got := findingIDs(scanModel(t, data, "m.safetensors").Vulnerabilities); got["MODEL-INTEGRITY-002"].ID == "" {
			t.Errorf("%s not reported: %v", name, keys(got))
		}
	}
}

func TestDamagedGGUFIsReported(t *testing.T) {
	le := binary.LittleEndian
	str := func(b []byte, s string) []byte { return append(le.AppendUint64(b, uint64(len(s))), s...) }
	build := func(dim uint64, data int) []byte {
		b := le.AppendUint32([]byte("GGUF"), 3)
		b = le.AppendUint64(le.AppendUint64(b, 1), 3) // tensors, metadata entries
		b = le.AppendUint32(le.AppendUint32(str(b, "general.alignment"), 4), 64)
		b = str(le.AppendUint32(str(b, "general.name"), 8), "demo")
		b = le.AppendUint64(le.AppendUint32(le.AppendUint32(str(b, "tokens"), 9), 8), 2) // two strings
		b = str(str(b, "a"), "b")
		b = le.AppendUint64(le.AppendUint32(str(b, "w"), 1), dim)
		b = le.AppendUint64(le.AppendUint32(b, 0), 0) // F32 at offset 0
		for len(b)%64 != 0 {
			b = append(b, 0)
		}
		return append(b, make([]byte, data)...)
	}
	good := build(16, 64)
	if got := scanModel(t, good, "m.gguf").Vulnerabilities; len(got) != 0 {
		t.Errorf("good file: %+v", got)
	}
	for name, data := range map[string][]byte{
		"only the signature": []byte("GGUF"),
		"cut in the header":  good[:60],
		"cut in the data":    good[:len(good)-1],
		"huge tensor":        build(1<<62, 64),
	} {
		if got := findingIDs(scanModel(t, data, "m.gguf").Vulnerabilities); got["MODEL-INTEGRITY-002"].ID == "" {
			t.Errorf("%s not reported: %v", name, keys(got))
		}
	}
}
