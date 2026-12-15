package mcpserver

import (
	"bytes"
	"strconv"
	"strings"
)

// The SDK decodes params._meta into map[string]any. Long mantissas and
// compensating exponents can produce different binary64 range decisions
// across supported Go versions. Put the decimal point after the first
// significant digit before the SDK reads those values.
func normalizeMetadataNumbers(frame []byte) ([]byte, error) {
	if len(frame) < longDecimalBytes {
		return frame, nil
	}
	if start, _ := nextLongDecimal(frame, 0); start == len(frame) {
		return frame, nil
	}
	params, err := objectMember(frame, "params")
	if err != nil || params.end == 0 {
		return frame, err
	}
	meta, err := objectMember(params.value(frame), "_meta")
	if err != nil || meta.end == 0 {
		return frame, err
	}
	meta.start += params.start
	meta.end += params.start
	value := meta.value(frame)
	if len(value) == 0 || value[0] != '{' {
		return frame, nil
	}

	var out []byte
	copied := 0
	for start, end := nextLongDecimal(value, 0); start < len(value); start, end = nextLongDecimal(value, end) {
		out = append(out, frame[copied:meta.start+start]...)
		out = append(out, scientificNotation(string(value[start:end]))...)
		copied = meta.start + end
	}
	if copied == 0 {
		return frame, nil
	}
	return append(out, frame[copied:]...), nil
}

func objectMember(data []byte, name string) (wireField, error) {
	var found wireField
	err := visitWireFields(data, func(key string, value wireField) error {
		if key == name {
			found = value
		}
		return nil
	})
	return found, err
}

// Short JSON numbers cannot have a long mantissa cancelling a large exponent.
// The original bytes have already passed the frame syntax and duplicate checks.
const longDecimalBytes = 768

func nextLongDecimal(data []byte, i int) (int, int) {
	for i < len(data) {
		switch b := data[i]; {
		case b == '"':
			i++
			for i < len(data) {
				c := data[i]
				i++
				if c == '"' {
					break
				}
				if c == '\\' {
					i++
				}
			}
		case b == '-' || (b >= '0' && b <= '9'):
			start := i
			i++
			for i < len(data) && numberByte(data[i]) {
				i++
			}
			if i-start >= longDecimalBytes && bytes.IndexAny(data[start:i], "eE") >= 0 {
				return start, i
			}
		default:
			i++
		}
	}
	return len(data), len(data)
}

func numberByte(b byte) bool {
	return (b >= '0' && b <= '9') || b == '.' || b == '-' || b == '+' || b == 'e' || b == 'E'
}

func scientificNotation(literal string) string {
	sign := ""
	if literal[0] == '-' {
		sign = "-"
		literal = literal[1:]
	}
	end := strings.IndexAny(literal, "eE")
	mantissa, exp := literal[:end], literal[end+1:]
	whole, frac, _ := strings.Cut(mantissa, ".")
	digits := strings.TrimLeft(whole+frac, "0")
	if digits == "" {
		return sign + "0"
	}

	// Only exponents that can cancel the mantissa length need an exact
	// magnitude. Larger orders are outside every finite binary64 boundary.
	negative := exp[0] == '-'
	exp = strings.TrimLeft(exp, "+-")
	bound := len(mantissa) + 1024
	magnitude := 0
	for _, c := range exp {
		magnitude = min(bound, magnitude*10+int(c-'0'))
		if magnitude == bound {
			break
		}
	}
	if negative {
		magnitude = -magnitude
	}
	order := magnitude + len(digits) - 1 - len(frac)
	if order > 308 {
		return sign + "1e309"
	}
	if order < -324 {
		return sign + "1e-325"
	}
	digits = strings.TrimRight(digits, "0")
	normalized := sign + digits[:1]
	if len(digits) > 1 {
		normalized += "." + digits[1:]
	}
	return normalized + "e" + strconv.Itoa(order)
}
