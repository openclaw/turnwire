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
	number := string(raw)
	if n, err := strconv.ParseInt(number, 10, 64); err == nil {
		return strconv.FormatInt(n, 10), nil
	}
	mantissa, exponentText, hasExponent := strings.Cut(strings.ToLower(number), "e")
	negative := strings.HasPrefix(mantissa, "-")
	whole, fraction, _ := strings.Cut(strings.TrimPrefix(mantissa, "-"), ".")
	digits := strings.TrimLeft(whole+fraction, "0")
	if digits == "" {
		return "0", nil
	}
	var exponent int64
	if hasExponent {
		var err error
		exponent, err = strconv.ParseInt(exponentText, 10, 64)
		if err != nil || exponent > int64(len(raw))+19 || exponent < -int64(len(raw)) {
			return "", errRequestID
		}
	}
	shift := int(exponent) - len(fraction)
	if shift < 0 {
		keep := len(digits) + shift
		if keep <= 0 || strings.Trim(digits[keep:], "0") != "" {
			return "", errRequestID
		}
		digits = digits[:keep]
	} else {
		if len(digits)+shift > 19 {
			return "", errRequestID
		}
		digits += strings.Repeat("0", shift)
	}
	if negative {
		digits = "-" + digits
	}
	if _, err := strconv.ParseInt(digits, 10, 64); err != nil {
		return "", errRequestID
	}
	return digits, nil
}

type wireField struct{ start, end int }

func (f wireField) value(data []byte) []byte { return data[f.start:f.end] }

// Preserve the original bytes outside the two possible ID fields. In
// particular the transport must not re-encode arguments to a tool call.
func idFields(data []byte, cancellationParams bool) (id, method, params wireField, err error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if first, err := decoder.Token(); err != nil || first != json.Delim('{') {
		return id, method, params, nil
	}
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return id, method, params, err
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return id, method, params, err
		}
		name, _ := key.(string)
		var slot *wireField
		switch {
		case cancellationParams && strings.EqualFold(name, "requestId"):
			slot = &id
		case !cancellationParams && strings.EqualFold(name, "id"):
			slot = &id
		case !cancellationParams && strings.EqualFold(name, "method"):
			slot = &method
		case !cancellationParams && strings.EqualFold(name, "params"):
			slot = &params
		}
		if slot != nil {
			if slot.end != 0 {
				return id, method, params, errors.New("ambiguous MCP frame member")
			}
			end := int(decoder.InputOffset())
			*slot = wireField{end - len(value), end}
		}
	}
	return id, method, params, nil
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
