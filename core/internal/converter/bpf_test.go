package converter

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"testing"
)

func encodeTestBPF(name string, pType int32, cfg, remote string) []byte {
	var buf bytes.Buffer
	buf.WriteByte(bpfMessageTypeProfileContent)
	buf.WriteByte(1)
	gz := gzip.NewWriter(&buf)
	bw := bufio.NewWriter(gz)
	writeStr := func(s string) {
		var tmp [binary.MaxVarintLen64]byte
		n := binary.PutUvarint(tmp[:], uint64(len(s)))
		_, _ = bw.Write(tmp[:n])
		_, _ = bw.WriteString(s)
	}
	writeStr(name)
	_ = binary.Write(bw, binary.BigEndian, pType)
	writeStr(cfg)
	if pType != bpfProfileTypeLocal {
		writeStr(remote)
	}
	if pType == bpfProfileTypeRemote {
		_ = binary.Write(bw, binary.BigEndian, true)
		_ = binary.Write(bw, binary.BigEndian, int32(60))
		_ = binary.Write(bw, binary.BigEndian, int64(1700000000))
	}
	_ = bw.Flush()
	_ = gz.Close()
	return buf.Bytes()
}

func TestDecodeBPF(t *testing.T) {
	raw := encodeTestBPF("test-profile", bpfProfileTypeLocal, `{"outbounds":[{"type":"direct","tag":"direct"}]}`, "")
	if !IsBPF(raw) {
		t.Fatalf("expected IsBPF to be true")
	}
	p, err := DecodeBPF(raw)
	if err != nil {
		t.Fatalf("DecodeBPF failed: %v", err)
	}
	if p.Name != "test-profile" {
		t.Fatalf("unexpected name: %q", p.Name)
	}
	if p.Config != `{"outbounds":[{"type":"direct","tag":"direct"}]}` {
		t.Fatalf("unexpected config: %q", p.Config)
	}
}
