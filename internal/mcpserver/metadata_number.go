package mcpserver

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
)

// The SDK decodes request metadata and tool retry responses with binary64
// fields. Normalize long scientific tokens there before decoding so that
// compensating exponents give the same range decision across Go versions.
func normalizeMetadataNumbers(frame []byte) ([]byte, error) {
	if len(frame) < longDecimalBytes {
		return frame, nil
	}
	if start, _ := nextLongDecimal(frame, 0); start == len(frame) {
		return frame, nil
	}
	_, method, params, err := idFields(frame, false)
	if err != nil || params.end == 0 {
		return frame, err
	}
	var methodName string
	if method.end != 0 {
		_ = json.Unmarshal(method.value(frame), &methodName)
	}
	var out []byte
	copied := 0
	err = visitWireFields(params.value(frame), func(key string, field wireField) error {
		if key != "_meta" && !(methodName == "tools/call" && key == "inputResponses") {
			return nil
		}
		field.start += params.start
		field.end += params.start
		value := field.value(frame)
		if len(value) == 0 || value[0] != '{' {
			return nil
		}
		for start, end := nextLongDecimal(value, 0); start < len(value); start, end = nextLongDecimal(value, end) {
			out = append(out, frame[copied:field.start+start]...)
			out = append(out, scientificNotation(string(value[start:end]))...)
			copied = field.start + end
		}
		return nil
	})
	if err != nil || copied == 0 {
		return frame, err
	}
	return append(out, frame[copied:]...), nil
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
		// Integer and byte fields reject exponent notation, including for zero.
		return sign + "0e0"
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
