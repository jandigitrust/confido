package veraison

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"sync"

	"github.com/veraison/corim/comid"
	"github.com/veraison/corim/coserv"
	"github.com/veraison/services/handler"
	"github.com/veraison/services/vts/appraisal"
)

// admittedRequest owns an immutable snapshot, native stage state and exact
// material extensions attached to its upstream lookup records.
type admittedRequest struct {
	id             string
	digest         string
	input          []byte
	ctx            context.Context
	env            *comid.Environment
	anchor         *comid.KeyTriple
	reference      *comid.ValueTriple
	mu             sync.Mutex
	result         []byte
	handle         uint64
	anchors        anchorMaterial
	referenceBytes []byte
}

type requestStore struct {
	pluginInfo
	mu     sync.RWMutex
	active map[string]*admittedRequest
}

// selectedAnchors resolves the typed extension on a returned key triple. The
// bytes are consumed by Rust, not merely checked as an association receipt.
// Upstream CoMID keys cannot represent arbitrary invalid/empty legacy PEM/DER;
// parsing them here would change which negative appraisal/check is returned.
func (s *requestStore) selectedAnchors(r *admittedRequest, triples []*comid.KeyTriple) (anchorMaterial, error) {
	if len(triples) != 1 || triples[0] != r.anchor {
		return anchorMaterial{}, internal()
	}
	return r.anchors, nil
}

// selectedReference returns the exact reference extension selected by VTS.
func (s *requestStore) selectedReference(r *admittedRequest, triples []*comid.ValueTriple) ([]byte, error) {
	if len(triples) != 1 || triples[0] != r.reference {
		return nil, internal()
	}
	return r.referenceBytes, nil
}

// anchorMaterial is the typed Confido extension for exact caller material.
// CoMID cannot encode malformed/incomplete PEM/DER while preserving negatives.
type anchorMaterial struct {
	Chain  []byte `json:"chain"`
	Vcek   []byte `json:"vcek"`
	Policy []byte `json:"policy"`
}

func newStore() *requestStore {
	return &requestStore{pluginInfo: pluginInfo{name: "confido-request-store"}, active: make(map[string]*admittedRequest)}
}

func (s *requestStore) admit(ctx context.Context, input []byte) (*admittedRequest, error) {
	var association [32]byte
	if _, err := rand.Read(association[:]); err != nil {
		return nil, internal()
	}
	id := hex.EncodeToString(association[:])
	instance, err := comid.NewBytesInstance(association[:])
	if err != nil {
		return nil, internal()
	}
	env := &comid.Environment{Instance: instance}
	digest := sha256.Sum256(input)
	r := &admittedRequest{id: id, digest: hex.EncodeToString(digest[:]), input: bytes.Clone(input), ctx: ctx, env: env,
		anchor: &comid.KeyTriple{Environment: *env}, reference: &comid.ValueTriple{Environment: *env}}
	var envelope struct {
		Inputs struct {
			Chain     []byte `json:"amd_chain"`
			Vcek      []byte `json:"vcek"`
			Reference []byte `json:"reference"`
		} `json:"inputs"`
		Policy []byte `json:"policy"`
	}
	if json.Unmarshal(input, &envelope) != nil {
		return nil, internal()
	}
	r.anchors = anchorMaterial{envelope.Inputs.Chain, envelope.Inputs.Vcek, envelope.Policy}
	r.referenceBytes = envelope.Inputs.Reference
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.active[id]; exists {
		return nil, internal()
	}
	s.active[id] = r
	return r, nil
}

func (s *requestStore) remove(id string) { s.mu.Lock(); defer s.mu.Unlock(); delete(s.active, id) }
func (s *requestStore) get(id string) (*admittedRequest, error) {
	s.mu.RLock()
	r := s.active[id]
	s.mu.RUnlock()
	if r == nil || r.ctx.Err() != nil {
		return nil, internal()
	}
	return r, nil
}
func (s *requestStore) fromEvidence(e *appraisal.Evidence) (*admittedRequest, error) {
	r, err := s.get(e.TenantID)
	if err != nil {
		return nil, err
	}
	if e.MediaType != mediaType || !bytes.Equal(e.Data, r.input) || !bytes.Equal(e.Nonce, r.env.Instance.Bytes()) {
		return nil, internal()
	}
	return r, nil
}

// lookup enforces exact request identity even though upstream VTS requests
// inexact trust-anchor matches. No fallback store or default material exists.
func (s *requestStore) lookup(env *comid.Environment, label string) (*admittedRequest, error) {
	id, ok := strings.CutSuffix(label, "/"+schemeName)
	if !ok {
		return nil, internal()
	}
	r, err := s.get(id)
	if err != nil {
		return nil, err
	}
	if env == nil || env.Class != nil || env.Group != nil || env.Instance == nil || env.Instance.Type() != "bytes" || !bytes.Equal(env.Instance.Bytes(), r.env.Instance.Bytes()) {
		return nil, internal()
	}
	return r, nil
}
func (s *requestStore) GetKeyTriples(env *comid.Environment, label string, _ bool) ([]*comid.KeyTriple, error) {
	r, err := s.lookup(env, label)
	if err != nil {
		return nil, err
	}
	return []*comid.KeyTriple{r.anchor}, nil
}
func (s *requestStore) GetValueTriples(env *comid.Environment, label string, exact bool) ([]*comid.ValueTriple, error) {
	if !exact {
		return nil, internal()
	}
	r, err := s.lookup(env, label)
	if err != nil {
		return nil, err
	}
	return []*comid.ValueTriple{r.reference}, nil
}
func (*requestStore) AddCorimBytes([]byte, string, bool) error        { return handler.ErrUnsupported }
func (*requestStore) SetEndorsementsState(string, []byte, bool) error { return handler.ErrUnsupported }
func (*requestStore) ExecuteCoservQuery(string, string) (*coserv.Coserv, error) {
	return nil, handler.ErrUnsupported
}
