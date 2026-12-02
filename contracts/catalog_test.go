package contracts

import (
	"encoding/json"
	"os"
	"testing"
)

func TestUniqueContractMembers(t *testing.T) {
	var envelope struct {
		Schema   int `json:"schema_version"`
		Children []struct {
			ID string `json:"id"`
		} `json:"children"`
	}
	for _, raw := range []string{`null`, `{"children":[null]}`, `{"Schema_version":1}`, `{"schema_version":1,"schema_version":2}`, `{"children":[{"id":"a","id":"b"}]}`} {
		if Decode([]byte(raw), &envelope) == nil {
			t.Fatal("ambiguous member admitted")
		}
	}
}
func TestGoldenRequestBytes(t *testing.T) {
	var expected struct {
		Request  string `json:"request_sha256"`
		Evidence string `json:"evidence_sha256"`
	}
	raw, err := os.ReadFile("examples/request.json")
	if err != nil {
		t.Fatal(err)
	}
	exp, err := os.ReadFile("examples/expectation.json")
	if err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal(exp, &expected) != nil {
		t.Fatal("example expectation")
	}
	var wire struct {
		Evidence json.RawMessage `json:"evidence"`
	}
	if json.Unmarshal(raw, &wire) != nil || Digest(raw) != expected.Request || Digest(wire.Evidence) != expected.Evidence {
		t.Fatal("golden byte identities")
	}
}
