package hpql

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
)

var handshakePreamble = [8]byte{'H', 'P', 'Q', 'L', 0, 1, 0, 0}

const (
	frameHeaderLen = 10

	// MaxPayloadLen caps incoming and outgoing HPQL/1 wire frames to match hpqld (16 MiB).
	MaxPayloadLen = 16 * 1024 * 1024

	readChunkSize = 64 * 1024

	opAuthRequest  byte = 0x01
	opAuthOK       byte = 0x02
	opPing         byte = 0x03
	opPong         byte = 0x04
	opClose        byte = 0x05
	opHealth       byte = 0x07
	opHealthStatus byte = 0x08
	opQuery        byte = 0x13
	opResultSet    byte = 0x14
	opBulkInsert   byte = 0x16
	opTxBegin      byte = 0x20
	opTxStarted    byte = 0x21
	opTxCommit     byte = 0x22
	opTxRollback   byte = 0x23
	opTxOK         byte = 0x24
	opError        byte = 0xFF
)

// Error represents a structured error returned by `hpqld`.
type Error struct {
	Code      uint16 `json:"code"`
	LimitKind string `json:"limit_kind,omitempty"`
	Message   string `json:"message"`
}

func validateTableIdentifier(table string) (string, error) {
	if len(table) == 0 || len(table) > 128 {
		return "", fmt.Errorf("invalid table name %q", table)
	}
	for i := 0; i < len(table); i++ {
		ch := table[i]
		isLetter := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_'
		isDigit := ch >= '0' && ch <= '9'
		if i == 0 && !isLetter {
			return "", fmt.Errorf("invalid table name %q", table)
		}
		if i > 0 && !isLetter && !isDigit {
			return "", fmt.Errorf("invalid table name %q", table)
		}
	}
	return "`" + table + "`", nil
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
	if len(payload) > MaxPayloadLen {
		return fmt.Errorf("hpql frame payload %d exceeds limit %d", len(payload), MaxPayloadLen)
	}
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
	if payloadLen > MaxPayloadLen {
		return wireFrame{}, fmt.Errorf("hpql frame payload %d exceeds limit %d", payloadLen, MaxPayloadLen)
	}
	streamID := binary.LittleEndian.Uint32(hdr[4:8])
	opcode := hdr[8]
	flags := hdr[9]

	var payload []byte
	if payloadLen > 0 {
		initCap := int(payloadLen)
		if initCap > readChunkSize {
			initCap = readChunkSize
		}
		payload = make([]byte, 0, initCap)
		remaining := int(payloadLen)
		var chunk [8192]byte
		for remaining > 0 {
			toRead := remaining
			if toRead > len(chunk) {
				toRead = len(chunk)
			}
			n, err := r.Read(chunk[:toRead])
			if n > 0 {
				payload = append(payload, chunk[:n]...)
				remaining -= n
			}
			if err != nil {
				if err == io.EOF && remaining == 0 {
					break
				}
				return wireFrame{}, err
			}
		}
	}
	return wireFrame{
		streamID: streamID,
		opcode:   opcode,
		flags:    flags,
		payload:  payload,
	}, nil
}

func decodeJSONWithNumbers(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return dec.Decode(dst)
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
		if v <= math.MaxInt64 {
			return map[string]any{"I64": int64(v)}
		}
		return map[string]any{"Str": strconv.FormatUint(v, 10)}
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

func asInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return i, true
		}
		if f, err := n.Float64(); err == nil {
			return int64(f), true
		}
	case float64:
		return int64(n), true
	case int64:
		return n, true
	case int:
		return int64(n), true
	}
	return 0, false
}

func asFloat64(v any) (float64, bool) {
	switch n := v.(type) {
	case json.Number:
		if f, err := n.Float64(); err == nil {
			return f, true
		}
	case float64:
		return n, true
	case int64:
		return float64(n), true
	}
	return 0, false
}

func formatDecimalDigits(mantissa string, scale int) string {
	mantissa = strings.TrimSpace(mantissa)
	if scale <= 0 {
		return mantissa
	}
	neg := strings.HasPrefix(mantissa, "-")
	digits := strings.TrimPrefix(mantissa, "-")
	digits = strings.TrimPrefix(digits, "+")
	sign := ""
	if neg {
		sign = "-"
	}
	if len(digits) <= scale {
		return sign + "0." + strings.Repeat("0", scale-len(digits)) + digits
	}
	split := len(digits) - scale
	return sign + digits[:split] + "." + digits[split:]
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
		if i, ok := asInt64(v); ok {
			return int32(i)
		}
		return v
	}
	if v, exists := m["I64"]; exists {
		if i, ok := asInt64(v); ok {
			return i
		}
		return v
	}
	if v, exists := m["Timestamp"]; exists {
		if i, ok := asInt64(v); ok {
			return i
		}
		return v
	}
	if v, exists := m["Date"]; exists {
		if i, ok := asInt64(v); ok {
			return int32(i)
		}
		return v
	}
	if v, exists := m["Decimal"]; exists {
		if dm, ok := v.(map[string]any); ok {
			scale, _ := asInt64(dm["scale"])
			var mantissa string
			switch mv := dm["mantissa"].(type) {
			case json.Number:
				mantissa = mv.String()
			case string:
				mantissa = mv
			case float64:
				mantissa = strconv.FormatInt(int64(mv), 10)
			}
			if mantissa != "" {
				return formatDecimalDigits(mantissa, int(scale))
			}
		}
		return v
	}
	if v, exists := m["F64"]; exists {
		if f, ok := asFloat64(v); ok {
			return f
		}
		return v
	}
	if v, exists := m["Str"]; exists {
		return v
	}
	if v, exists := m["Uuid"]; exists {
		return v
	}
	if v, exists := m["VecF32"]; exists {
		if arr, ok := v.([]any); ok {
			out := make([]float64, len(arr))
			for i, el := range arr {
				if f, ok := asFloat64(el); ok {
					out[i] = f
				}
			}
			return out
		}
		return v
	}
	if v, exists := m["Bytes"]; exists {
		if arr, ok := v.([]any); ok {
			out := make([]byte, len(arr))
			for i, el := range arr {
				if iVal, ok := asInt64(el); ok {
					out[i] = byte(iVal)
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
