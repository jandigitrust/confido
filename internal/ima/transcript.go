package ima

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
)

// IMAEntry follows Evidence wire-v1 field order for its canonical transcript.
// This profile deliberately bounds strings to printable ASCII (no Unicode drift).
type Entry struct {
	Name         string `json:"name"`
	PCR          uint32 `json:"PCR"`
	TemplateHash string `json:"template_hash"`
	Template     string `json:"ima_template"`
	Algorithm    string `json:"filedata_alg"`
	FileHash     string `json:"filedata_hash"`
	Filename     string `json:"filename_hint"`
}

func Canonical(entries []Entry, measured bool) ([]byte, error) {
	if len(entries) == 0 || len(entries) > 4096 {
		return nil, errors.New("invalid IMA transcript")
	}
	for _, entry := range entries {
		if entry.PCR != 10 || entry.Template != "ima-ng" || entry.Algorithm != "sha256" {
			return nil, errors.New("invalid IMA transcript")
		}
		for _, value := range []string{entry.Name, entry.TemplateHash, entry.Template, entry.Algorithm, entry.FileHash, entry.Filename} {
			if len(value) > 4096 {
				return nil, errors.New("invalid IMA transcript")
			}
			for _, c := range []byte(value) {
				if c < 32 || c > 126 {
					return nil, errors.New("invalid IMA transcript")
				}
			}
		}
		templateSize := 32
		if measured {
			templateSize = 20
		}
		for i, value := range []string{entry.TemplateHash, entry.FileHash} {
			size := 32
			if i == 0 {
				size = templateSize
			}
			decoded, err := hex.DecodeString(value)
			if err != nil || len(decoded) != size {
				return nil, errors.New("invalid IMA transcript")
			}
		}
	}
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(entries) != nil {
		return nil, errors.New("invalid IMA transcript")
	}
	return bytes.TrimSuffix(out.Bytes(), []byte{'\n'}), nil
}
