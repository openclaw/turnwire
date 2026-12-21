package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func toolSchema[T any]() (*jsonschema.Schema, *jsonschema.Resolved) {
	schema, err := jsonschema.For[T](&jsonschema.ForOptions{})
	if err != nil {
		panic(err)
	}
	resolved, err := schema.Resolve(&jsonschema.ResolveOptions{ValidateDefaults: true})
	if err != nil {
		panic(err)
	}
	return schema, resolved
}

// The SDK's generic tool handler marshals schema-checked objects through
// float64. Turnwire sequences are signed data and must retain all 64 bits.
func addMailboxTool[In, Out any](server *mcp.Server, tool *mcp.Tool, run func(context.Context, In) (Out, error)) {
	inputSchema, input := toolSchema[In]()
	outputSchema, output := toolSchema[Out]()
	tool.InputSchema, tool.OutputSchema = inputSchema, outputSchema
	server.AddTool(tool, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		// Empty, non-nil content prevents the SDK from duplicating the result as text.
		result := &mcp.CallToolResult{Content: []mcp.Content{}}
		var args In
		raw, err := validatedArguments(req.Params.Arguments, input)
		if err == nil {
			err = json.Unmarshal(raw, &args)
		}
		if err != nil {
			result.SetError(fmt.Errorf("invalid tool arguments: %w", err))
			return result, nil
		}
		value, err := run(ctx, args)
		if err != nil {
			result.SetError(publicToolError(err))
			return result, nil
		}
		data, err := json.Marshal(value)
		if err != nil {
			return nil, err
		}
		obj, err := exactObject(data)
		if err == nil {
			err = output.Validate(obj)
		}
		if err != nil {
			return nil, fmt.Errorf("invalid tool output: %w", err)
		}
		result.StructuredContent = json.RawMessage(data)
		return result, nil
	})
}

func validatedArguments(data json.RawMessage, schema *jsonschema.Resolved) ([]byte, error) {
	obj, err := exactObject(data)
	if err != nil {
		return nil, err
	}
	if err := schema.ApplyDefaults(&obj); err != nil {
		return nil, err
	}
	if err := schema.Validate(obj); err != nil {
		return nil, err
	}
	return json.Marshal(obj)
}

func exactObject(data []byte) (map[string]any, error) {
	var obj map[string]any
	if len(data) > 0 {
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		if err := dec.Decode(&obj); err != nil {
			return nil, err
		}
	}
	if obj == nil {
		obj = map[string]any{}
	}
	_, err := toolIntegers(obj)
	return obj, err
}

func toolIntegers(value any) (any, error) {
	switch v := value.(type) {
	case json.Number:
		if text, ok := decimalInteger(v.String()); ok {
			if n, err := strconv.ParseInt(text, 10, 64); err == nil {
				return n, nil
			}
			if n, err := strconv.ParseUint(text, 10, 64); err == nil {
				return n, nil
			}
		}
		return nil, errors.New("tool number must be an exact 64-bit integer")
	case map[string]any:
		for k, field := range v {
			num, err := toolIntegers(field)
			if err != nil {
				return nil, err
			}
			v[k] = num
		}
	case []any:
		for i, field := range v {
			num, err := toolIntegers(field)
			if err != nil {
				return nil, err
			}
			v[i] = num
		}
	}
	return value, nil
}
