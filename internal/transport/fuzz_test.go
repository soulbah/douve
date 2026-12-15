package transport

import (
	"encoding/json"
	"testing"
)

func FuzzDecodeFrame(f *testing.F) {
	for _, seed := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":1,"result":{"value":"synthetic"}}`,
		`{"jsonrpc":"2.0","method":"ping","Method":"ping"}`,
		`{"jsonrpc":"2.0","id":1,"result":{"value":"\ud800"}}`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65536 {
			return
		}
		msg, err := decodeFrame(data, 32)
		if err == nil && (msg == nil || !json.Valid(data)) {
			t.Fatal("invalid frame accepted")
		}
	})
}
