// Package veraison hosts the existing Confido invocation contract in Veraison VTS.
// It is an opt-in native service; the portable verifier has no dependency on it.
package veraison

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

const (
	MaxBundle      = 16 * 1024 * 1024
	maxPayload     = 16 * 1024 * 1024
	maxBridgeReply = 24 * 1024 * 1024
)

// Failure preserves core invocation categories without exposing supplied bytes,
// parser diagnostics, child stderr, service addresses or nested provider errors.
type Failure struct {
	Kind string `json:"kind"`
}

func (f *Failure) Error() string { return "Confido invocation failure: " + f.Kind }
func internal() error            { return &Failure{Kind: "internal"} }

func knownKind(kind string) bool {
	switch kind {
	case "invalid_input", "invalid_policy", "invalid_context", "unsupported_profile", "unsupported_version", "resource_limit", "internal":
		return true
	}
	return false
}

// processBridge runs a fresh Rust process per operation. The executable is an
// operator-selected absolute path; no request data reaches argv or a shell.
type processBridge struct{ path string }

func newBridge(path string) (*processBridge, error) {
	if !filepath.IsAbs(path) {
		return nil, internal()
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return nil, internal()
	}
	return &processBridge{path: path}, nil
}

// cappedBuffer stops an oversized child response while retaining a fixed budget.
// Keep the buffer named: embedding would promote ReadFrom and let io.Copy
// bypass Write's limit when os/exec drains the child's stdout pipe.
type cappedBuffer struct{ buffer bytes.Buffer }

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if len(p) > maxBridgeReply-b.buffer.Len() {
		return 0, internal()
	}
	return b.buffer.Write(p)
}

func (b *processBridge) invoke(ctx context.Context, operation string, input []byte) ([]byte, error) {
	if len(input) > MaxBundle {
		return nil, &Failure{Kind: "resource_limit"}
	}
	if err := ctx.Err(); err != nil {
		return nil, internal()
	}
	cmd := exec.CommandContext(ctx, b.path, operation)
	cmd.Stdin = bytes.NewReader(input)
	cmd.Stderr = io.Discard
	cmd.WaitDelay = time.Second
	var output cappedBuffer
	cmd.Stdout = &output
	if err := cmd.Run(); err != nil {
		return nil, internal()
	}
	var reply struct {
		Version int     `json:"bridge_version"`
		Payload *[]byte `json:"payload_base64"`
		Kind    string  `json:"kind"`
	}
	decoder := json.NewDecoder(&output.buffer)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&reply); err != nil {
		return nil, internal()
	}
	if decoder.Decode(new(any)) != io.EOF || reply.Version != 1 {
		return nil, internal()
	}
	if reply.Kind != "" {
		if !knownKind(reply.Kind) || reply.Payload != nil {
			return nil, internal()
		}
		return nil, &Failure{Kind: reply.Kind}
	}
	if reply.Payload == nil || len(*reply.Payload) > maxPayload {
		return nil, internal()
	}
	if operation == "verify" {
		if !validResultHeader(*reply.Payload) {
			return nil, internal()
		}
	} else if len(*reply.Payload) != 0 {
		return nil, internal()
	}
	if ctx.Err() != nil {
		return nil, internal()
	}
	return *reply.Payload, nil
}

// Validate the carrier type without reserializing it or interpreting appraisal
// reasons/checks. A JSON scalar or empty object from a broken bridge is not a
// completed Confido result and must not turn into HTTP 200.
func validResultHeader(payload []byte) bool {
	var header struct {
		Version int    `json:"schema_version"`
		Scope   string `json:"scope"`
		Status  string `json:"status"`
		Reason  string `json:"reason"`
	}
	if json.Unmarshal(payload, &header) != nil || header.Version != 2 || header.Scope != "evidence_only" || header.Reason == "" {
		return false
	}
	switch header.Status {
	case "verified", "invalid_evidence", "policy_mismatch", "unsupported_profile", "incomplete_input":
		return true
	}
	return false
}
