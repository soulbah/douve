package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"math/big"
	"strconv"
	"strings"

	"github.com/soulbah/douve/internal/jsonutil"
)

var errInvalidJSON = errors.New("invalid or ambiguous JSON")

// decodeJSON rejects duplicate keys, invalid Unicode, excessive nesting and
// numbers that would change value when decoded by the schema library.
func decodeJSON(data []byte, maxBytes, maxDepth int) (any, error) {
	if len(data) == 0 || len(data) > maxBytes || !jsonutil.ValidUnicode(data) {
		return nil, errInvalidJSON
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	v, err := jsonValue(d, 0, maxDepth)
	if err != nil {
		return nil, errInvalidJSON
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errInvalidJSON
	}
	return v, nil
}

func jsonValue(d *json.Decoder, depth, maxDepth int) (any, error) {
	if depth > maxDepth {
		return nil, errInvalidJSON
	}
	token, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch v := token.(type) {
	case json.Delim:
		switch v {
		case '{':
			m := make(map[string]any)
			for d.More() {
				t, err := d.Token()
				if err != nil {
					return nil, err
				}
				key, ok := t.(string)
				if !ok {
					return nil, errInvalidJSON
				}
				if _, exists := m[key]; exists {
					return nil, errInvalidJSON
				}
				m[key], err = jsonValue(d, depth+1, maxDepth)
				if err != nil {
					return nil, err
				}
			}
			if end, err := d.Token(); err != nil || end != json.Delim('}') {
				return nil, errInvalidJSON
			}
			return m, nil
		case '[':
			a := make([]any, 0)
			for d.More() {
				item, err := jsonValue(d, depth+1, maxDepth)
				if err != nil {
					return nil, err
				}
				a = append(a, item)
			}
			if end, err := d.Token(); err != nil || end != json.Delim(']') {
				return nil, errInvalidJSON
			}
			return a, nil
		}
	case json.Number:
		if len(v) > 64 {
			return nil, errInvalidJSON
		}
		if i := strings.IndexAny(string(v), "eE"); i >= 0 {
			exponent, err := strconv.Atoi(string(v[i+1:]))
			if err != nil || exponent < -400 || exponent > 400 {
				return nil, errInvalidJSON
			}
		}
		f, err := strconv.ParseFloat(string(v), 64)
		if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
			return nil, errInvalidJSON
		}
		exact, ok := new(big.Rat).SetString(string(v))
		if !ok {
			return nil, errInvalidJSON
		}
		roundTrip, ok := new(big.Rat).SetString(strconv.FormatFloat(f, 'g', -1, 64))
		if !ok || exact.Cmp(roundTrip) != 0 {
			return nil, errInvalidJSON
		}
		if f == 0 {
			return float64(0), nil
		}
		return f, nil
	case string, bool, nil:
		return v, nil
	}
	return nil, errInvalidJSON
}
