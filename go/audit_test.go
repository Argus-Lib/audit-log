package argusaudit

import (
	"encoding/json"
	"os"
	"testing"
)

func TestVectors(t *testing.T) {
	b, _ := os.ReadFile("../spec/vectors/audit-v1.json")
	var v struct {
		Secret string `json:"secret"`
		Chain  []struct {
			Seq   int             `json:"seq"`
			Ts    int64           `json:"ts"`
			Event string          `json:"event"`
			Data  json.RawMessage `json:"data"`
			Prev  string          `json:"prev"`
			Hash  string          `json:"hash"`
		} `json:"chain"`
	}
	json.Unmarshal(b, &v)
	for _, e := range v.Chain {
		var data interface{}
		json.Unmarshal(e.Data, &data)
		if HashEntry(v.Secret, e.Seq, e.Ts, e.Event, data, e.Prev) != e.Hash {
			t.Errorf("seq %d hash mismatch", e.Seq)
		}
	}
}
