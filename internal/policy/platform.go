package policy

import "encoding/json"

// TCB contains Milan/Genoa component floors: bootloader, TEE, SNP, microcode.
// An explicit four-element array is required; omitted components never become
// implicit zero floors through encoding/json's fixed-array padding behavior.
type TCB [4]uint8

func (t *TCB) UnmarshalJSON(raw []byte) error {
	var parts []*uint16
	if err := json.Unmarshal(raw, &parts); err != nil {
		return err
	}
	if len(parts) != len(t) {
		return errPlatform
	}
	var value TCB
	for i, part := range parts {
		if part == nil || *part > 255 {
			return errPlatform
		}
		value[i] = uint8(*part)
	}
	*t = value
	return nil
}

// Platform is independently admitted policy for attested-snapshot/4. Reported
// TCB floors remain in CoMID key 647. Every field is required, including empty
// mitigation sets and explicit zero floors when the operator intends those.
type Platform struct {
	UpdatePolicy               string        `json:"update_policy"`
	MinimumCurrentTCB          *TCB          `json:"minimum_current_tcb"`
	MinimumCommittedTCB        *TCB          `json:"minimum_committed_tcb"`
	MinimumLaunchTCB           *TCB          `json:"minimum_launch_tcb"`
	RequiredCurrentMitigations MitigationSet `json:"required_current_mitigations"`
	RequiredLaunchMitigations  MitigationSet `json:"required_launch_mitigations"`
}

// MitigationSet carries bit indices, requiring explicit integers rather than
// allowing encoding/json to silently turn a null element into bit zero.
type MitigationSet []uint32

func (m *MitigationSet) UnmarshalJSON(raw []byte) error {
	var bits []*uint32
	if err := json.Unmarshal(raw, &bits); err != nil {
		return err
	}
	if bits == nil || len(bits) > 64 {
		return errPlatform
	}
	value := make(MitigationSet, 0, len(bits))
	seen := [64]bool{}
	for _, bit := range bits {
		if bit == nil || *bit >= 64 || seen[*bit] {
			return errPlatform
		}
		seen[*bit] = true
		value = append(value, *bit)
	}
	*m = value
	return nil
}

// Valid rejects missing requirements and unsupported semantics before an engine
// is created. Bit lists avoid losing uint64 precision in JSON/OPA consumers.
func (p *Platform) Valid() bool {
	if p == nil || (p.UpdatePolicy != "committed-only" && p.UpdatePolicy != "allow-provisional") ||
		p.MinimumCurrentTCB == nil || p.MinimumCommittedTCB == nil || p.MinimumLaunchTCB == nil {
		return false
	}
	for _, bits := range [][]uint32{p.RequiredCurrentMitigations, p.RequiredLaunchMitigations} {
		if bits == nil || len(bits) > 64 {
			return false
		}
		seen := [64]bool{}
		for _, bit := range bits {
			if bit >= 64 || seen[bit] {
				return false
			}
			seen[bit] = true
		}
	}
	return true
}
