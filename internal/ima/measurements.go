package ima

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
)

// Diagnostics identify positions and fields, never report filenames or measurement contents.
type entryDifference struct {
	Index  int      `json:"index"`
	Fields []string `json:"fields"`
}
type Comparison struct {
	Boot        string            `json:"boot"`
	Exact       bool              `json:"exact"`
	Expected    int               `json:"expected"`
	Observed    int               `json:"observed"`
	Differences []entryDifference `json:"differences,omitempty"`
}

// Linux 6.8 ima_calc_boot_aggregate_tfm includes PCR8 and PCR9 for SHA256.
func bootStatus(entries []Entry, computed string) string {
	count := 0
	valid := false
	for _, entry := range entries {
		if entry.Name == "boot_aggregate" || entry.Filename == "boot_aggregate" {
			count++
			valid = entry.Name == "boot_aggregate" && entry.Filename == entry.Name && entry.Algorithm == "sha256" && entry.FileHash == computed
		}
	}
	switch {
	case count == 0:
		return "missing"
	case count > 1:
		return "ambiguous"
	case !valid:
		return "mismatch"
	default:
		return "match"
	}
}

// Called only after the maintained quote helper authenticates every selected PCR and the log commitment.
func Compare(baseline, entries []Entry, pcrs [][]byte) Comparison {
	out := Comparison{Observed: len(entries)}
	out.Expected = len(baseline)
	sum := sha256.Sum256(bytes.Join(pcrs[:10], nil))
	computed := hex.EncodeToString(sum[:])
	out.Boot = bootStatus(entries, computed)
	if out.Boot == "match" && bootStatus(baseline, computed) != "match" {
		out.Boot = "baseline_mismatch"
	}
	out.Exact = true
	for i := 0; i < max(len(entries), len(baseline)); i++ {
		var fields []string
		switch {
		case i >= len(entries):
			fields = []string{"missing"}
		case i >= len(baseline):
			fields = []string{"extra"}
		default:
			a, b := entries[i], baseline[i]
			if a == b {
				continue
			}
			if a.Name != b.Name {
				fields = append(fields, "name")
			}
			if a.PCR != b.PCR {
				fields = append(fields, "PCR")
			}
			if a.TemplateHash != b.TemplateHash {
				fields = append(fields, "template_hash")
			}
			if a.Template != b.Template {
				fields = append(fields, "ima_template")
			}
			if a.Algorithm != b.Algorithm {
				fields = append(fields, "filedata_alg")
			}
			if a.FileHash != b.FileHash {
				fields = append(fields, "filedata_hash")
			}
			if a.Filename != b.Filename {
				fields = append(fields, "filename_hint")
			}
		}
		out.Exact = false
		if len(out.Differences) < 8 {
			out.Differences = append(out.Differences, entryDifference{i, fields})
		}
	}
	return out
}
