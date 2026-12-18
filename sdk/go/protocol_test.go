package hpql

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func TestReadFrameRejectsOversizedHeaderWithoutOOM(t *testing.T) {
	var hdr [frameHeaderLen]byte
	binary.LittleEndian.PutUint32(hdr[0:4], 0xFFFFFFFF) // 4 GiB header
	binary.LittleEndian.PutUint32(hdr[4:8], 1)
	hdr[8] = opResultSet
	hdr[9] = 0

	_, err := readFrame(bytes.NewReader(hdr[:]))
	if err == nil || !strings.Contains(err.Error(), "exceeds limit") {
		t.Fatalf("expected oversized frame error, got %v", err)
	}
}

func TestDecodeValuePreservesInt64AndDecimalPrecision(t *testing.T) {
	raw := []byte(`{"Rows":{"columns":["id","amt"],"rows":[{"values":[{"I64":9007199254740993},{"Decimal":{"mantissa":-123456789012345678901234,"scale":6}}]}]}}`)
	var body map[string]any
	if err := decodeJSONWithNumbers(raw, &body); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	rowsObj := body["Rows"].(map[string]any)
	vals := rowsObj["rows"].([]any)[0].(map[string]any)["values"].([]any)

	if got := DecodeValue(vals[0]); got != int64(9007199254740993) {
		t.Fatalf("expected exact int64 9007199254740993, got %T %v", got, got)
	}
	if got := DecodeValue(vals[1]); got != "-123456789012345678.901234" {
		t.Fatalf("expected exact decimal string, got %T %v", got, got)
	}
}
