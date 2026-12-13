// Package argusaudit — tamper-evident hash-chained audit log.
package argusaudit

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sort"
)

const Genesis = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func canonicalJSON(v interface{}) string {
	switch t := v.(type) {
	case map[string]interface{}:
		keys := make([]string, 0, len(t))
		for k := range t { keys = append(keys, k) }
		sort.Strings(keys)
		out := "{"
		for i, k := range keys {
			if i > 0 { out += "," }
			kb, _ := json.Marshal(k)
			out += string(kb) + ":" + canonicalJSON(t[k])
		}
		return out + "}"
	case []interface{}:
		out := "["
		for i, x := range t { if i > 0 { out += "," }; out += canonicalJSON(x) }
		return out + "]"
	default:
		b, _ := json.Marshal(v)
		return string(b)
	}
}

func HashEntry(secret string, seq int, ts int64, event string, data interface{}, prev string) string {
	msg := fmt.Sprintf("%d|%d|%s|%s|%s", seq, ts, event, canonicalJSON(data), prev)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(msg))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
