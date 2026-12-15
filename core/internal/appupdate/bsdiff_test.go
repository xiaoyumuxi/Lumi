package appupdate

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

func TestMalformedBSDIFF40(t *testing.T) {
	s := setup(t, "macOS-arm64.dmg")
	reject := func(ctx context.Context, patch []byte) {
		t.Helper()
		var dst bytes.Buffer
		err := apply(ctx, &dst, bytes.NewReader(s.old), bytes.NewReader(patch), int64(len(s.old)), int64(len(patch)), int64(len(s.full)))
		if err == nil || dst.Len() > len(s.full) {
			t.Fatalf("invalid patch accepted or output exceeded bound: err=%v size=%d", err, dst.Len())
		}
	}
	for _, i := range []int{0, 8, 16, 24, 32, 89, 140, len(s.patch) - 3} {
		p := bytes.Clone(s.patch)
		p[i] ^= 0xff
		reject(t.Context(), p)
	}
	for _, i := range []int{0, 31, 32, 89, 140, len(s.patch) - 1} {
		reject(t.Context(), s.patch[:i])
	}
	reject(t.Context(), append(bytes.Clone(s.patch), 0))
	for _, i := range []int{8, 16, 24} {
		p := bytes.Clone(s.patch)
		binary.LittleEndian.PutUint64(p[i:], 1<<63-1)
		reject(t.Context(), p)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	reject(ctx, s.patch)

	// Independently bzip2-compressed little-endian signed-magnitude triples.
	for _, encoded := range []string{
		// x = MaxInt64
		"425a6839314159265359730ace110000054080c80400008000a0002183419a0d193567177245385090730ace11",
		// negative x
		"425a6839314159265359bf98c4ac000004404070084000200030cd00900c62ba1b8bb9229c28485fcc625600",
		// no progress
		"425a6839314159265359045383c5000000600040000400200021008283177245385090045383c5",
		// seek = MaxInt64
		"425a6839314159265359c35f05090000004080c80400008000a0002183419a0d193567177245385090c35f0509",
		// short extra
		"425a6839314159265359896439f60000064000d0188000a00021800c02c64c5b7177245385090896439f60",
		// short diff
		"425a68393141592653594f42671000000460007048400020002218683002bef108c2ee48a70a1209e84ce200",
		// unused control data
		"425a6839314159265359365a459800000460005028400020002183419a0354c845c5dc914e14240d96916600425a6839314159265359365a459800000460005028400020002183419a0354c845c5dc914e14240d96916600",
	} {
		ctrl, err := hex.DecodeString(encoded)
		if err != nil {
			t.Fatal(err)
		}
		p := append(bytes.Clone(s.patch[:32]), ctrl...)
		binary.LittleEndian.PutUint64(p[8:], uint64(len(ctrl)))
		reject(t.Context(), append(p, s.patch[89:]...))
	}
}

func TestPlatformAndVersions(t *testing.T) {
	if suffix("darwin", "arm64") != "macOS-arm64.dmg" || suffix("windows", "amd64") != "Windows-x64.exe" ||
		suffix("darwin", "amd64") != "" || suffix("windows", "arm64") != "" || suffix("android", "arm64") != "" {
		t.Fatal("unexpected update platform")
	}
	if _, err := prepare(t.Context(), t.TempDir(), "macOS-arm64.dmg", "0.0.9", "0.0.10", github{}); err == ErrVersion {
		t.Fatal("versions must be ordered numerically")
	}
}
