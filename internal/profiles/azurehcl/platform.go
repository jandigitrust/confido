package azurehcl

import (
	"github.com/google/go-sev-guest/kds"
	spb "github.com/google/go-sev-guest/proto/sevsnp"
)

// platformFacts contain authenticated observations, not their acceptability.
// Fixed-size arrays and bit indices preserve values across JSON/OPA/JS without
// the base64 encoding of []byte or uint64 floating-point precision loss.
type platformFacts struct {
	CurrentTCB                 [4]uint8 `json:"current_tcb"`
	CommittedTCB               [4]uint8 `json:"committed_tcb"`
	ReportedTCB                [4]uint8 `json:"reported_tcb"`
	LaunchTCB                  [4]uint8 `json:"launch_tcb"`
	FirmwareCommitted          bool     `json:"firmware_committed"`
	MitigationVectorsAvailable bool     `json:"mitigation_vectors_available"`
	CurrentMitigations         []uint32 `json:"current_mitigations"`
	LaunchMitigations          []uint32 `json:"launch_mitigations"`
}

func tcbComponents(raw uint64) [4]uint8 {
	parts := kds.DecomposeTCBVersion(kds.TCBVersion(raw))
	return [4]uint8{parts.BlSpl, parts.TeeSpl, parts.SnpSpl, parts.UcodeSpl}
}

func mitigationBits(vector uint64) []uint32 {
	bits := []uint32{}
	for bit := uint32(0); bit < 64; bit++ {
		if vector&(uint64(1)<<bit) != 0 {
			bits = append(bits, bit)
		}
	}
	return bits
}

// authenticatedPlatform is called only after validation of the original signed
// 1184-byte report and its quote. SNP v2 has no mitigation vectors; zero bytes
// there cannot be treated as evidence of support for a requested mitigation.
func authenticatedPlatform(report *spb.Report) *platformFacts {
	facts := &platformFacts{
		CurrentTCB:   tcbComponents(report.CurrentTcb),
		CommittedTCB: tcbComponents(report.CommittedTcb),
		ReportedTCB:  tcbComponents(report.ReportedTcb),
		LaunchTCB:    tcbComponents(report.LaunchTcb),
		FirmwareCommitted: report.CurrentTcb == report.CommittedTcb &&
			report.CurrentMajor == report.CommittedMajor && report.CurrentMinor == report.CommittedMinor &&
			report.CurrentBuild == report.CommittedBuild,
		MitigationVectorsAvailable: report.Version == 5,
		CurrentMitigations:         []uint32{},
		LaunchMitigations:          []uint32{},
	}
	if facts.MitigationVectorsAvailable {
		facts.LaunchMitigations = mitigationBits(report.LaunchMitVector)
		facts.CurrentMitigations = mitigationBits(report.CurrentMitVector)
	}
	return facts
}
