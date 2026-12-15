package converter

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"io"
)

const (
	bpfMessageTypeProfileContent = 3
	bpfProfileTypeLocal          = 0
	bpfProfileTypeICloud         = 1
	bpfProfileTypeRemote         = 2
)

// BPFProfile represents a decoded sing-box Profile Format (.bpf) file.
type BPFProfile struct {
	Name               string
	Type               int32 // 0 = Local, 1 = iCloud, 2 = Remote
	Config             string
	RemotePath         string
	AutoUpdate         bool
	AutoUpdateInterval int32
	LastUpdated        int64
}

// IsBPF reports whether raw bytes look like a sing-box .bpf binary profile.
func IsBPF(data []byte) bool {
	return len(data) >= 4 &&
		data[0] == bpfMessageTypeProfileContent &&
		(data[1] == 0 || data[1] == 1) &&
		data[2] == 0x1f && data[3] == 0x8b
}

// DecodeBPF decodes a sing-box Profile Format (.bpf) binary payload.
func DecodeBPF(data []byte) (*BPFProfile, error) {
	if len(data) < 4 {
		return nil, fmt.Errorf("bpf file too short")
	}
	reader := bytes.NewReader(data)
	msgType, err := reader.ReadByte()
	if err != nil {
		return nil, err
	}
	if msgType != bpfMessageTypeProfileContent {
		return nil, fmt.Errorf("invalid bpf message type: %d", msgType)
	}
	version, err := reader.ReadByte()
	if err != nil {
		return nil, err
	}
	if version > 1 {
		return nil, fmt.Errorf("unsupported bpf version: %d", version)
	}
	gz, err := gzip.NewReader(reader)
	if err != nil {
		return nil, fmt.Errorf("open bpf gzip stream: %w", err)
	}
	defer gz.Close()

	br := bufio.NewReader(gz)
	var out BPFProfile
	out.Name, err = readVarString(br)
	if err != nil {
		return nil, fmt.Errorf("read bpf name: %w", err)
	}
	if err := binary.Read(br, binary.BigEndian, &out.Type); err != nil {
		return nil, fmt.Errorf("read bpf type: %w", err)
	}
	out.Config, err = readVarString(br)
	if err != nil {
		return nil, fmt.Errorf("read bpf config: %w", err)
	}
	if out.Type != bpfProfileTypeLocal {
		out.RemotePath, err = readVarString(br)
		if err != nil && err != io.EOF {
			return nil, fmt.Errorf("read bpf remote path: %w", err)
		}
	}
	if out.Type == bpfProfileTypeRemote || (version == 0 && out.Type != bpfProfileTypeLocal) {
		_ = binary.Read(br, binary.BigEndian, &out.AutoUpdate)
		if version >= 1 {
			_ = binary.Read(br, binary.BigEndian, &out.AutoUpdateInterval)
		}
		_ = binary.Read(br, binary.BigEndian, &out.LastUpdated)
	}
	return &out, nil
}

func readVarString(r *bufio.Reader) (string, error) {
	length, err := binary.ReadUvarint(r)
	if err != nil {
		return "", err
	}
	if length > 32*1024*1024 {
		return "", fmt.Errorf("bpf string too large: %d", length)
	}
	buf := make([]byte, length)
	if _, err := io.ReadFull(r, buf); err != nil {
		return "", err
	}
	return string(buf), nil
}
