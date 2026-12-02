package veraison

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"path"
	"strings"
)

type replayResult struct {
	Method    string `json:"method"`
	Bank      string `json:"bank"`
	Initial   string `json:"initial"`
	Processed int    `json:"processed"`
	Match     bool   `json:"match"`
	Status    string `json:"status"`
}

// Linux v6.8 ima-ng on little-endian x86. JAN wire-v1 exposes the ASCII
// filename token, not arbitrary binary names. Never repair an ambiguous token.
func imaNGData(e IMAEntry) ([]byte, bool) {
	if e.PCR != 10 || e.Template != "ima-ng" || e.Algorithm != "sha256" ||
		e.Filename == "" || len(e.Filename) > 4096 || e.Name != path.Base(e.Filename) ||
		strings.HasSuffix(e.Filename, "/") || strings.IndexFunc(e.Filename, func(r rune) bool { return r <= ' ' || r > '~' }) >= 0 {
		return nil, false
	}
	hash, err := hex.DecodeString(e.FileHash)
	if err != nil || len(hash) != sha256.Size {
		return nil, false
	}
	// d-ng contains algorithm name, colon, NUL and raw file digest.
	data := binary.LittleEndian.AppendUint32(nil, uint32(len("sha256:\x00")+len(hash)))
	data = append(data, "sha256:\x00"...)
	data = append(data, hash...)
	data = binary.LittleEndian.AppendUint32(data, uint32(len(e.Filename)+1))
	data = append(data, e.Filename...)
	return append(data, 0), true
}

func replayIMA(entries []IMAEntry, target []byte) replayResult {
	out := replayResult{Method: "linux-ima-ng-le/1", Bank: "sha256-pcr10", Initial: "cold-boot-zero", Status: "unsupported_event"}
	if len(entries) == 0 || len(entries) > 4096 {
		return out
	}
	var pcr [sha256.Size]byte
	for _, e := range entries {
		data, ok := imaNGData(e)
		if !ok {
			return out
		}
		display, err := hex.DecodeString(e.TemplateHash)
		if err != nil || len(display) != sha1.Size {
			return out
		}
		if bytes.Equal(display, make([]byte, sha1.Size)) {
			out.Status = "violation"
			return out
		}
		expected := sha1.Sum(data) // IMA legacy display column only
		if !bytes.Equal(display, expected[:]) {
			out.Status = "display_mismatch"
			return out
		}
		event := sha256.Sum256(data)
		pcr = sha256.Sum256(append(pcr[:], event[:]...))
		out.Processed++
	}
	out.Match = bytes.Equal(pcr[:], target)
	out.Status = "pcr_mismatch"
	if out.Match {
		out.Status = "match"
	}
	return out
}
