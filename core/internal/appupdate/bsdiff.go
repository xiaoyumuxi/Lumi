package appupdate

import (
	"compress/bzip2"
	"context"
	"encoding/binary"
	"errors"
	"io"
)

var errPatch = errors.New("invalid BSDIFF40 patch")

// BSDIFF40 stores signed magnitudes, not two's complement integers.
func offset(b []byte) int64 {
	n := binary.LittleEndian.Uint64(b)
	if n>>63 != 0 {
		return -int64(n &^ (1 << 63))
	}
	return int64(n)
}

// apply streams three independently bounded bzip2 sections. No allocation or
// unbounded decompression is driven by a length from the patch itself.
func apply(ctx context.Context, dst io.Writer, old, patch io.ReaderAt, oldSize, patchSize, fullSize int64) error {
	var header [32]byte
	if patchSize <= 32 || patchSize > maxAsset || fullSize <= 0 || fullSize > maxAsset || oldSize <= 0 || oldSize > maxAsset {
		return errPatch
	}
	if _, err := patch.ReadAt(header[:], 0); err != nil || string(header[:8]) != "BSDIFF40" || offset(header[24:]) != fullSize {
		return errPatch
	}
	ctrlLen, diffLen := offset(header[8:]), offset(header[16:])
	if ctrlLen <= 0 || ctrlLen >= patchSize-32 || diffLen <= 0 || diffLen >= patchSize-32-ctrlLen {
		return errPatch
	}
	section := func(start, size int64) io.Reader {
		return bzip2.NewReader(contextReader{ctx, io.NewSectionReader(patch, start, size)})
	}
	ctrl := section(32, ctrlLen)
	diff := section(32+ctrlLen, diffLen)
	extra := section(32+ctrlLen+diffLen, patchSize-32-ctrlLen-diffLen)

	var triple [24]byte
	var pos int64
	buf, base := make([]byte, 64<<10), make([]byte, 64<<10)
	remaining := fullSize
	for records := 0; remaining > 0; records++ {
		// A legitimate initial seek can produce no bytes. Bound those too.
		if records >= 1<<20 || ctx.Err() != nil {
			return errPatch
		}
		if _, err := io.ReadFull(ctrl, triple[:]); err != nil {
			return errPatch
		}
		x, y, seek := offset(triple[:]), offset(triple[8:]), offset(triple[16:])
		if x < 0 || x > remaining || y < 0 || y > remaining-x || (x == 0 && y == 0 && seek == 0) {
			return errPatch
		}
		remaining -= x + y
		for x > 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
			n := min(x, int64(len(buf)))
			if _, err := io.ReadFull(diff, buf[:n]); err != nil {
				return errPatch
			}
			// bspatch treats bytes outside the old file as zero.
			lo, hi := max(0, -pos), min(n, oldSize-pos)
			if lo < hi {
				if _, err := old.ReadAt(base[:hi-lo], pos+lo); err != nil {
					return err
				}
				for i := lo; i < hi; i++ {
					buf[i] += base[i-lo]
				}
			}
			if _, err := dst.Write(buf[:n]); err != nil {
				return err
			}
			x -= n
			pos += n
		}
		if n, err := io.CopyBuffer(dst, io.LimitReader(contextReader{ctx, extra}, y), buf); err != nil || n != y {
			return errPatch
		}
		if seek < -maxAsset-pos || seek > maxAsset-pos {
			return errPatch
		}
		pos += seek
	}
	// Consume the CRCs and require exact control, diff and extra lengths.
	for _, stream := range []io.Reader{ctrl, diff, extra} {
		if n, err := stream.Read(buf[:1]); n != 0 || err != io.EOF {
			return errPatch
		}
	}
	return ctx.Err()
}
