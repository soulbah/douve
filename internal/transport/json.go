package transport

import (
	"bytes"
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
)

// validateJSON bounds nesting before decoding an entire value and rejects keys
// that encoding/json could interpret as the same struct field.
func validateJSON(data []byte, maxDepth int) error {
	if !utf8.Valid(data) || !validSurrogates(data) {
		return ErrInvalidFrame
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := jsonValue(dec, 0, maxDepth); err != nil {
		return ErrInvalidFrame
	}
	if _, err := dec.Token(); err != io.EOF {
		return ErrInvalidFrame
	}
	return nil
}

func jsonValue(dec *json.Decoder, depth, maxDepth int) error {
	token, err := dec.Token()
	if err != nil {
		return ErrInvalidFrame
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	if (delim != '{' && delim != '[') || depth >= maxDepth {
		return ErrInvalidFrame
	}
	if delim == '{' {
		keys := make(map[string]struct{})
		for dec.More() {
			key, err := dec.Token()
			name, ok := key.(string)
			if err != nil || !ok {
				return ErrInvalidFrame
			}
			folded := foldKey(name)
			if _, exists := keys[folded]; exists {
				return ErrInvalidFrame
			}
			keys[folded] = struct{}{}
			if err := jsonValue(dec, depth+1, maxDepth); err != nil {
				return err
			}
		}
	} else {
		for dec.More() {
			if err := jsonValue(dec, depth+1, maxDepth); err != nil {
				return err
			}
		}
	}
	end, err := dec.Token()
	if err != nil || (delim == '{' && end != json.Delim('}')) || (delim == '[' && end != json.Delim(']')) {
		return ErrInvalidFrame
	}
	return nil
}

func foldKey(s string) string {
	var b strings.Builder
	for _, r := range s {
		minimum := r
		for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
			if next < minimum {
				minimum = next
			}
		}
		b.WriteRune(minimum)
	}
	return b.String()
}

func hex4(data []byte) (uint64, bool) {
	if len(data) < 4 {
		return 0, false
	}
	n, err := strconv.ParseUint(string(data[:4]), 16, 16)
	return n, err == nil
}

func validSurrogates(data []byte) bool {
	inString := false
	for i := 0; i < len(data); i++ {
		if !inString {
			if data[i] == '"' {
				inString = true
			}
			continue
		}
		switch data[i] {
		case '"':
			inString = false
		case '\\':
			i++
			if i >= len(data) {
				return false
			}
			if data[i] != 'u' {
				continue
			}
			value, ok := hex4(data[i+1:])
			if !ok {
				return false
			}
			i += 4
			if value >= 0xDC00 && value <= 0xDFFF {
				return false
			}
			if value >= 0xD800 && value <= 0xDBFF {
				if i+6 >= len(data) || data[i+1] != '\\' || data[i+2] != 'u' {
					return false
				}
				low, ok := hex4(data[i+3:])
				if !ok || low < 0xDC00 || low > 0xDFFF {
					return false
				}
				i += 6
			}
		}
	}
	return true
}

func decodeFrame(data []byte, maxDepth int) (jsonrpc.Message, error) {
	if err := validateJSON(data, maxDepth); err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil || fields == nil {
		return nil, ErrInvalidFrame
	}
	for key := range fields {
		switch key {
		case "jsonrpc", "id", "method", "params", "result", "error":
		default:
			return nil, ErrInvalidFrame
		}
	}
	if string(fields["jsonrpc"]) != `"2.0"` {
		return nil, ErrInvalidFrame
	}
	if id, exists := fields["id"]; exists {
		var number json.Number
		if len(id) == 0 || bytes.Equal(id, []byte("null")) {
			return nil, ErrInvalidFrame
		}
		if id[0] == '"' {
			var s string
			if json.Unmarshal(id, &s) != nil {
				return nil, ErrInvalidFrame
			}
		} else if json.Unmarshal(id, &number) != nil {
			return nil, ErrInvalidFrame
		} else if _, err := number.Int64(); err != nil {
			return nil, ErrInvalidFrame
		}
	}
	_, method := fields["method"]
	_, id := fields["id"]
	_, params := fields["params"]
	_, result := fields["result"]
	_, wireErr := fields["error"]
	if method {
		var name string
		if json.Unmarshal(fields["method"], &name) != nil || name == "" || result || wireErr {
			return nil, ErrInvalidFrame
		}
		if params {
			p := bytes.TrimSpace(fields["params"])
			if len(p) == 0 || (p[0] != '{' && p[0] != '[') {
				return nil, ErrInvalidFrame
			}
		}
	} else if !id || params || result == wireErr {
		return nil, ErrInvalidFrame
	}
	if wireErr {
		var e struct {
			Code    *int    `json:"code"`
			Message *string `json:"message"`
		}
		if json.Unmarshal(fields["error"], &e) != nil || e.Code == nil || e.Message == nil {
			return nil, ErrInvalidFrame
		}
	}
	msg, err := jsonrpc.DecodeMessage(data)
	if err != nil {
		return nil, ErrInvalidFrame
	}
	if response, ok := msg.(*jsonrpc.Response); ok && response.Error != nil {
		response.Error = safeWireError(response.Error)
	}
	return msg, nil
}

func safeWireError(err error) error {
	if err == nil {
		return nil
	}
	code := int64(jsonrpc.CodeInternalError)
	if wire, ok := err.(*jsonrpc.Error); ok {
		switch wire.Code {
		case jsonrpc.CodeParseError, jsonrpc.CodeInvalidRequest, jsonrpc.CodeMethodNotFound, jsonrpc.CodeInvalidParams:
			code = wire.Code
		}
	}
	return &jsonrpc.Error{Code: code, Message: "peer request failed"}
}
