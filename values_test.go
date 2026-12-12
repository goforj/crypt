package crypt

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// TestNewRotation checks both key sizes and ensures old keys never write new data.
func TestNewRotation(t *testing.T) {
	current, encoded := generatedKeyPair(t)
	_, previous := generatedKeyPair(t)
	old := "base64:" + base64.StdEncoding.EncodeToString(fixedKey(t, key128Hex))
	c, err := New(encoded, previous, old)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{previous, old} {
		writer, err := New(key)
		if err != nil {
			t.Fatal(err)
		}
		token, err := writer.Encrypt(`{"mode":"pickup"}`)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := c.Decrypt[map[string]string](token); err != nil || got["mode"] != "pickup" {
			t.Fatalf("previous key read: %v", err)
		}
	}
	token, err := c.Encrypt(map[string]string{"mode": "pickup"})
	if err != nil {
		t.Fatal(err)
	}
	requireHexMACEnvelope(t, token)
	reader, err := New(current)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := reader.Decrypt[string](token); err != nil || got != `{"mode":"pickup"}` {
		t.Fatalf("current key read: %v", err)
	}
}

// TestNewErrors keeps the failing key identifiable without exposing it.
func TestNewErrors(t *testing.T) {
	_, key := generatedKeyPair(t)
	const bad = "base64:private!"
	for _, tc := range []struct {
		current  string
		previous []string
		want     string
	}{
		{bad, nil, "current key"},
		{key, []string{key, bad}, "index 1"},
		{key, []string{""}, "index 0"},
	} {
		c, err := New(tc.current, tc.previous...)
		if c != nil || !errors.Is(err, ErrInvalidKey) || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), bad) {
			t.Fatalf("unexpected constructor result for %s", tc.want)
		}
	}
}

// TestEnvironmentJSON protects the package helpers' distinct read and write key requirements.
func TestEnvironmentJSON(t *testing.T) {
	_, old := generatedKeyPair(t)
	_, current := generatedKeyPair(t)
	t.Setenv("APP_KEY", "")
	t.Setenv("APP_PREVIOUS_KEYS", "invalid")
	if _, err := Encrypt(nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("missing key: %v", err)
	}
	t.Setenv("APP_KEY", old)
	type preferences struct {
		Delivery string `json:"delivery"`
	}
	want := preferences{Delivery: "pickup"}
	token, err := Encrypt(want)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt[preferences](token); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("invalid previous key: %v", err)
	}
	t.Setenv("APP_KEY", current)
	t.Setenv("APP_PREVIOUS_KEYS", "")
	if got, err := Decrypt[preferences](token); !errors.Is(err, ErrAuthentication) || got != (preferences{}) {
		t.Fatalf("wrong key: %v", err)
	}
	t.Setenv("APP_PREVIOUS_KEYS", old)
	if got, err := Decrypt[preferences](token); err != nil || got != want {
		t.Fatalf("rotated read: %v", err)
	}
	c, err := FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := c.Decrypt[string](token); err != nil || raw != `{"delivery":"pickup"}` {
		t.Fatalf("JSON tags: %v", err)
	}
	token, err = Encrypt(nil)
	if err != nil {
		t.Fatal(err)
	}
	if ptr, err := Decrypt[*preferences](token); err != nil || ptr != nil {
		t.Fatalf("JSON null: %v", err)
	}
}

type privateValue struct{}

type privateError string

// Error simulates a value error whose Go representation contains sensitive input.
func (e privateError) Error() string { return string(e) }

const errPrivate = privateError("private field contents")

// MarshalJSON simulates a codec that includes private input in its error.
func (privateValue) MarshalJSON() ([]byte, error) { return nil, errPrivate }

// UnmarshalJSON detects calls to user code before authentication.
func (*privateValue) UnmarshalJSON([]byte) error { return errPrivate }

// TestJSONErrors verifies that JSON failures and envelope failures stay distinguishable.
func TestJSONErrors(t *testing.T) {
	var c *Cipher
	var dst privateValue
	if _, err := c.Encrypt(nil); !errors.Is(err, errNilCipher) {
		t.Fatalf("nil cipher: %v", err)
	}
	if _, err := c.Decrypt[privateValue](""); !errors.Is(err, errNilCipher) {
		t.Fatalf("nil cipher: %v", err)
	}
	c = &Cipher{}
	if _, err := c.Encrypt(nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("zero cipher: %v", err)
	}
	if _, err := c.Decrypt[privateValue](""); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("zero cipher: %v", err)
	}
	_, encoded := generatedKeyPair(t)
	c, err := New(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if token, err := c.Encrypt(dst); token != "" || !errors.Is(err, errPrivate) || strings.Contains(err.Error(), errPrivate.Error()) {
		t.Fatal("marshal error should preserve the cause and hide its text")
	}
	if _, err := c.Decrypt[privateValue]("invalid"); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("invalid envelope: %v", err)
	}
	token, err := c.Encrypt(`"pickup"`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Decrypt[privateValue](token)
	if !errors.Is(err, errPrivate) || strings.Contains(err.Error(), errPrivate.Error()) {
		t.Fatal("unmarshal error should preserve the cause and hide its text")
	}
	if strings.Contains(fmt.Sprintf("%#v", err), errPrivate.Error()) {
		t.Fatal("debug formatting exposed the JSON decoder error")
	}
	token, err = c.Encrypt("invalid JSON")
	if err != nil {
		t.Fatal(err)
	}
	var syntax *json.SyntaxError
	if _, err := c.Decrypt[privateValue](token); !errors.As(err, &syntax) {
		t.Fatalf("invalid JSON: %v", err)
	}
}

// TestRawValues protects binary payloads, quoted text, and caller-owned spare capacity.
func TestRawValues(t *testing.T) {
	_, key := generatedKeyPair(t)
	t.Setenv("APP_KEY", key)
	t.Setenv("APP_PREVIOUS_KEYS", "")
	for _, raw := range []string{"", "\xff\x00\x80", "null", `"pickup"`, `{"delivery":"pickup"}`, "  a\n"} {
		storage := append([]byte(raw), bytes.Repeat([]byte{42}, 32)...)
		before := bytes.Clone(storage)
		for _, value := range []any{raw, storage[:len(raw)]} {
			token, err := Encrypt(value)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, storage) {
				t.Fatal("padding changed caller's buffer")
			}
			if got, err := Decrypt[string](token); err != nil || got != raw {
				t.Fatalf("raw string: %v", err)
			}
			got, err := Decrypt[[]byte](token)
			if err != nil || string(got) != raw || cap(got) != len(got) {
				t.Fatalf("raw bytes: %v", err)
			}
		}
	}
}

// TestDefinedTypesUseJSON keeps encoding rules symmetric for types with custom behavior.
func TestDefinedTypesUseJSON(t *testing.T) {
	type label string
	type digest []byte
	type rawKey []byte
	type encodedKey string
	raw, encoded := generatedKeyPair(t)
	writer, err := New(rawKey(raw))
	if err != nil {
		t.Fatal(err)
	}
	reader, err := New(encodedKey(encoded))
	if err != nil {
		t.Fatal(err)
	}
	checkRoundTrip(t, writer, reader, label("pickup"))
	checkRoundTrip(t, writer, reader, digest{0, 255})
	checkRoundTrip(t, writer, reader, json.RawMessage(`{"id":42}`))
	checkRoundTrip(t, writer, reader, map[string]int{"count": 2})
	checkRoundTrip(t, writer, reader, []bool{false, true})
	checkRoundTrip(t, writer, reader, 42)
	checkRoundTrip(t, writer, reader, (*int)(nil))
	checkRoundTrip(t, writer, reader, []int(nil))
	token, err := writer.Encrypt(label("pickup"))
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := reader.Decrypt[string](token); err != nil || raw != `"pickup"` {
		t.Fatalf("defined string must use JSON: %v", err)
	}
}

// checkRoundTrip uses the same static type for the typed read as the write.
func checkRoundTrip[T any](t *testing.T, writer, reader *Cipher, want T) {
	t.Helper()
	token, err := writer.Encrypt(want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := reader.Decrypt[T](token)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip for %T: %v", want, err)
	}
}

// TestDecodeFailureDiscardsPartialData prevents a partially populated map or struct escaping.
func TestDecodeFailureDiscardsPartialData(t *testing.T) {
	_, key := generatedKeyPair(t)
	t.Setenv("APP_KEY", key)
	t.Setenv("APP_PREVIOUS_KEYS", "")
	token, err := Encrypt(`{"First":"pickup","Last":42}`)
	if err != nil {
		t.Fatal(err)
	}
	type record struct{ First, Last string }
	var mismatch *json.UnmarshalTypeError
	if result, err := Decrypt[record](token); !errors.As(err, &mismatch) || result != (record{}) {
		t.Fatal("partial struct escaped")
	}
	if result, err := Decrypt[map[string]string](token); !errors.As(err, &mismatch) || result != nil {
		t.Fatal("partial map escaped")
	}
	if result, err := Decrypt[*record](token); !errors.As(err, &mismatch) || result != nil {
		t.Fatal("partial pointer escaped")
	}
}

// TestLegacyJSONScalars documents how to preserve v1 EncryptJSON's top-level encoding.
func TestLegacyJSONScalars(t *testing.T) {
	type jsonString string
	type jsonBytes []byte
	_, key := generatedKeyPair(t)
	c, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	text, err := c.Encrypt(`"pickup"`)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := c.Decrypt[jsonString](text); err != nil || got != "pickup" {
		t.Fatal("JSON string did not decode")
	}
	binary, err := c.Encrypt(`"AAH/"`)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := c.Decrypt[jsonBytes](binary); err != nil || !bytes.Equal(got, []byte{0, 1, 255}) {
		t.Fatal("JSON bytes did not decode")
	}
	raw, err := c.Encrypt([]byte(nil))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := c.Decrypt[[]byte](raw); err != nil || len(got) != 0 {
		t.Fatal("nil byte slice should produce empty plaintext")
	}
}
