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
	"unicode/utf8"
)

var errInvalidJSON = errors.New("invalid or ambiguous JSON")

// decodeJSON rejects duplicate keys, invalid Unicode, excessive nesting and
// numbers that would change value when decoded by the schema library.
func decodeJSON(data []byte, maxBytes, maxDepth int) (any, error) {
	if len(data) == 0 || len(data) > maxBytes || !utf8.Valid(data) || !validSurrogates(data) {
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

func validSurrogates(data []byte) bool {
	inString := false
	for i := 0; i < len(data); i++ {
		switch data[i] {
		case '"':
			inString = !inString
		case '\\':
			if !inString || i+1 >= len(data) {
				continue
			}
			i++
			if data[i] != 'u' {
				continue
			}
			if i+4 >= len(data) {
				return false
			}
			n, err := strconv.ParseUint(string(data[i+1:i+5]), 16, 16)
			if err != nil {
				return false
			}
			i += 4
			if n >= 0xDC00 && n <= 0xDFFF {
				return false
			}
			if n >= 0xD800 && n <= 0xDBFF {
				if i+6 >= len(data) || data[i+1] != '\\' || data[i+2] != 'u' {
					return false
				}
				low, err := strconv.ParseUint(string(data[i+3:i+7]), 16, 16)
				if err != nil || low < 0xDC00 || low > 0xDFFF {
					return false
				}
				i += 6
			}
		}
	}
	return true
}
