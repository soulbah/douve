package jsonutil

import "testing"

func TestValidUnicode(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
		valid bool
	}{
		{"plain", []byte(`{"name":"synthetic"}`), true},
		{"utf8", []byte(`{"name":"é"}`), true},
		{"surrogate pair", []byte(`{"name":"\ud83d\ude00"}`), true},
		{"escaped backslash", []byte(`{"name":"\\ud800"}`), true},
		{"escaped quote", []byte(`{"name":"\" \ud83d\ude00"}`), true},
		{"high only", []byte(`{"name":"\ud800"}`), false},
		{"low only", []byte(`{"name":"\udc00"}`), false},
		{"high followed by high", []byte(`{"name":"\ud800\ud800"}`), false},
		{"invalid hex", []byte(`{"name":"\uzzzz"}`), false},
		{"short escape", []byte(`{"name":"\u12`), false},
		{"invalid utf8", []byte{'{', '"', 0xff, '"', '}'}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ValidUnicode(tt.input); got != tt.valid {
				t.Fatalf("got %v, want %v", got, tt.valid)
			}
		})
	}
}
