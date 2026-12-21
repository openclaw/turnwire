package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"unicode"
)

// DecodeFields checks a single document before encoding/json can repair text,
// overwrite duplicate fields or ignore unknown struct fields.
func DecodeFields(data []byte, dst any) error {
	if err := ValidateText(data); err != nil {
		return err
	}
	if err := ValidateUniqueKeys(data); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode(dst)
}

// ValidateUniqueKeys rejects object members that encoding/json could overwrite
// while decoding. Case-folded aliases count as duplicates because struct field
// matching is case-insensitive. Keys in separate objects remain independent.
func ValidateUniqueKeys(data []byte) error {
	return validateKeys(data, foldKey)
}

// ValidateExactKeys rejects repeated decoded object names while preserving
// case-sensitive dictionary keys, including keys in MCP metadata.
func ValidateExactKeys(data []byte) error {
	return validateKeys(data, func(name string) string { return name })
}

func foldKey(name string) string {
	return strings.Map(func(r rune) rune {
		for {
			next := unicode.SimpleFold(r)
			if next <= r {
				return next
			}
			r = next
		}
	}, name)
}

func validateKeys(data []byte, normalize func(string) string) error {
	// Validate syntax first, including encoding/json's maximum nesting depth,
	// before recursively traversing untrusted values.
	if !json.Valid(data) {
		return errors.New("invalid JSON")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	return uniqueValue(decoder, normalize)
}

func uniqueValue(decoder *json.Decoder, normalize func(string) string) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	switch token {
	case json.Delim('{'):
		seen := make(map[string]bool)
		for decoder.More() {
			key, err := decoder.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			if !ok {
				return errors.New("JSON object key is not a string")
			}
			name = normalize(name)
			if seen[name] {
				return errors.New("JSON object contains duplicate keys")
			}
			seen[name] = true
			if err := uniqueValue(decoder, normalize); err != nil {
				return err
			}
		}
		_, err = decoder.Token()
		return err
	case json.Delim('['):
		for decoder.More() {
			if err := uniqueValue(decoder, normalize); err != nil {
				return err
			}
		}
		_, err = decoder.Token()
		return err
	}
	return nil
}
