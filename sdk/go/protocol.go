package hpql

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
)

var handshakePreamble = [8]byte{'H', 'P', 'Q', 'L', 0, 1, 0, 0}

const (
	frameHeaderLen = 10

	opAuthRequest byte = 0x01
	opAuthOK      byte = 0x02
	opPing        byte = 0x03
	opPong        byte = 0x04
	opClose       byte = 0x05
	opQuery       byte = 0x13
	opResultSet   byte = 0x14
	opTxBegin     byte = 0x20
	opTxStarted   byte = 0x21
	opTxCommit    byte = 0x22
	opTxRollback  byte = 0x23
	opTxOK        byte = 0x24
	opError       byte = 0xFF
)

// Error represents a structured error returned by `hpqld`.
type Error struct {
	Code    uint16 `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string {
	return fmt.Sprintf("hpql error %d: %s", e.Code, e.Message)
}

type wireFrame struct {
	streamID uint32
	opcode   byte
	flags    byte
	payload  []byte
}

func writeFrame(w io.Writer, streamID uint32, opcode byte, payload []byte) error {
	var hdr [frameHeaderLen]byte
	binary.LittleEndian.PutUint32(hdr[0:4], uint32(len(payload)))
	binary.LittleEndian.PutUint32(hdr[4:8], streamID)
	hdr[8] = opcode
	hdr[9] = 0
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func writeJSONFrame(w io.Writer, streamID uint32, opcode byte, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeFrame(w, streamID, opcode, data)
}

func readFrame(r io.Reader) (wireFrame, error) {
	var hdr [frameHeaderLen]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return wireFrame{}, err
	}
	payloadLen := binary.LittleEndian.Uint32(hdr[0:4])
	streamID := binary.LittleEndian.Uint32(hdr[4:8])
	opcode := hdr[8]
	flags := hdr[9]

	payload := make([]byte, payloadLen)
	if payloadLen > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return wireFrame{}, err
		}
	}
	return wireFrame{
		streamID: streamID,
		opcode:   opcode,
		flags:    flags,
		payload:  payload,
	}, nil
}

// EncodeParam converts a Go value into HPQL's tagged wire Value representation.
func EncodeParam(val any) any {
	if val == nil {
		return "Null"
	}
	switch v := val.(type) {
	case bool:
		return map[string]any{"Bool": v}
	case int:
		return map[string]any{"I64": int64(v)}
	case int32:
		return map[string]any{"I32": v}
	case int64:
		return map[string]any{"I64": v}
	case uint64:
		return map[string]any{"I64": int64(v)}
	case float32:
		return map[string]any{"F64": float64(v)}
	case float64:
		return map[string]any{"F64": v}
	case string:
		return map[string]any{"Str": v}
	case []byte:
		nums := make([]int, len(v))
		for i, b := range v {
			nums[i] = int(b)
		}
		return map[string]any{"Bytes": nums}
	case []float32:
		return map[string]any{"VecF32": v}
	case []float64:
		f32 := make([]float32, len(v))
		for i, x := range v {
			f32[i] = float32(x)
		}
		return map[string]any{"VecF32": f32}
	default:
		b, _ := json.Marshal(v)
		return map[string]any{"Json": string(b)}
	}
}

// DecodeValue unwraps HPQL's tagged wire Value into native Go types.
func DecodeValue(raw any) any {
	if raw == nil || raw == "Null" {
		return nil
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return raw
	}
	if v, exists := m["Bool"]; exists {
		return v
	}
	if v, exists := m["I32"]; exists {
		if f, ok := v.(float64); ok {
			return int32(f)
		}
		return v
	}
	if v, exists := m["I64"]; exists {
		if f, ok := v.(float64); ok {
			return int64(f)
		}
		return v
	}
	if v, exists := m["Timestamp"]; exists {
		if f, ok := v.(float64); ok {
			return int64(f)
		}
		return v
	}
	if v, exists := m["Date"]; exists {
		if f, ok := v.(float64); ok {
			return int32(f)
		}
		return v
	}
	if v, exists := m["F64"]; exists {
		return v
	}
	if v, exists := m["Str"]; exists {
		return v
	}
	if v, exists := m["Uuid"]; exists {
		return v
	}
	if v, exists := m["VecF32"]; exists {
		return v
	}
	if v, exists := m["Bytes"]; exists {
		if arr, ok := v.([]any); ok {
			out := make([]byte, len(arr))
			for i, el := range arr {
				if f, ok := el.(float64); ok {
					out[i] = byte(f)
				}
			}
			return out
		}
	}
	if v, exists := m["Json"]; exists {
		return v
	}
	if v, exists := m["NestedRows"]; exists {
		if arr, ok := v.([]any); ok {
			nested := make([][]any, len(arr))
			for i, item := range arr {
				if rowObj, ok := item.(map[string]any); ok {
					if vals, ok := rowObj["values"].([]any); ok {
						row := make([]any, len(vals))
						for j, cell := range vals {
							row[j] = DecodeValue(cell)
						}
						nested[i] = row
					}
				}
			}
			return nested
		}
	}
	return raw
}
