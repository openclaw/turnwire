package mcpserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
)

var errRequestID = errors.New("numeric MCP request ID must be an exact signed 64-bit integer")

// The SDK preserves decimal int64 literals but falls back to float64 on a
// decimal point or exponent. Resolve the JSON number without rounding first.
func canonicalIntegerID(raw []byte) (string, error) {
	digits, ok := decimalInteger(string(raw))
	if ok {
		if _, err := strconv.ParseInt(digits, 10, 64); err == nil {
			return digits, nil
		}
	}
	return "", errRequestID
}

// decimalInteger resolves an already validated JSON number without a float or
// an unbounded power of ten. The caller selects its signed or unsigned range.
func decimalInteger(number string) (string, bool) {
	if !strings.ContainsAny(number, ".eE") {
		if number == "-0" {
			return "0", true
		}
		return number, len(number) <= 21
	}
	mantissa, exponentText, hasExponent := strings.Cut(strings.ToLower(number), "e")
	negative := strings.HasPrefix(mantissa, "-")
	whole, fraction, _ := strings.Cut(strings.TrimPrefix(mantissa, "-"), ".")
	digits := strings.TrimLeft(whole+fraction, "0")
	if digits == "" {
		return "0", true
	}
	var exponent int64
	if hasExponent {
		var err error
		exponent, err = strconv.ParseInt(exponentText, 10, 64)
		if err != nil || exponent > int64(len(number))+20 || exponent < -int64(len(number)) {
			return "", false
		}
	}
	shift := int(exponent) - len(fraction)
	if shift < 0 {
		keep := len(digits) + shift
		if keep <= 0 || strings.Trim(digits[keep:], "0") != "" {
			return "", false
		}
		digits = digits[:keep]
	} else {
		if len(digits)+shift > 20 {
			return "", false
		}
		digits += strings.Repeat("0", shift)
	}
	if negative {
		digits = "-" + digits
	}
	return digits, true
}

type wireField struct{ start, end int }

func (f wireField) value(data []byte) []byte { return data[f.start:f.end] }

// visitWireFields reports the original byte spans for a single JSON object.
func visitWireFields(data []byte, visit func(string, wireField) error) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if first, err := decoder.Token(); err != nil || first != json.Delim('{') {
		return nil
	}
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return err
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return err
		}
		end := int(decoder.InputOffset())
		name, _ := key.(string)
		if err := visit(name, wireField{end - len(value), end}); err != nil {
			return err
		}
	}
	return nil
}

// Preserve bytes outside the normalized IDs, including the arguments to a tool.
func idFields(data []byte, cancellationParams bool) (id, method, params wireField, err error) {
	err = visitWireFields(data, func(name string, value wireField) error {
		var slot *wireField
		switch {
		case cancellationParams && name == "requestId":
			slot = &id
		case !cancellationParams && name == "id":
			slot = &id
		case !cancellationParams && name == "method":
			slot = &method
		case !cancellationParams && name == "params":
			slot = &params
		}
		if slot != nil {
			if slot.end != 0 {
				return errors.New("ambiguous MCP frame member")
			}
			*slot = value
		}
		return nil
	})
	return id, method, params, err
}

func rewriteIntegerID(data []byte, id wireField) ([]byte, error) {
	raw := id.value(data)
	if len(raw) == 0 || raw[0] != '-' && (raw[0] < '0' || raw[0] > '9') {
		return data, nil
	}
	canonical, err := canonicalIntegerID(raw)
	if err != nil {
		return nil, err
	}
	if string(raw) == canonical {
		return data, nil
	}
	out := make([]byte, 0, len(data)-len(raw)+len(canonical))
	out = append(out, data[:id.start]...)
	out = append(out, canonical...)
	return append(out, data[id.end:]...), nil
}

func normalizeFrameIDs(frame []byte) ([]byte, error) {
	id, method, params, err := idFields(frame, false)
	if err != nil {
		return nil, err
	}
	var methodName string
	if method.end != 0 && json.Unmarshal(method.value(frame), &methodName) == nil &&
		methodName == "notifications/cancelled" && params.end != 0 {
		nested, _, _, err := idFields(params.value(frame), true)
		if err != nil {
			return nil, err
		}
		if nested.end != 0 {
			nested.start += params.start
			nested.end += params.start
			// Apply replacements from right to left so neither moves the
			// original offsets of the other.
			first, second := nested, id
			if id.start > nested.start {
				first, second = id, nested
			}
			frame, err = rewriteIntegerID(frame, first)
			if err != nil {
				return nil, err
			}
			return rewriteIntegerID(frame, second)
		}
	}
	return rewriteIntegerID(frame, id)
}
