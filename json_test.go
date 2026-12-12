package crypt

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// TestNewFromKeyRotation checks both key sizes and ensures old keys never write new data.
func TestNewFromKeyRotation(t *testing.T) {
	current, encoded := generatedKeyPair(t)
	_, previous := generatedKeyPair(t)
	old := "base64:" + base64.StdEncoding.EncodeToString(fixedKey(t, key128Hex))
	c, err := NewFromKey(encoded, previous, old)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{previous, old} {
		writer, err := NewFromKey(key)
		if err != nil {
			t.Fatal(err)
		}
		token, err := writer.Encrypt(`{"mode":"pickup"}`)
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]string
		if err := c.DecryptJSON(token, &got); err != nil || got["mode"] != "pickup" {
			t.Fatalf("previous key read: %v", err)
		}
	}
	token, err := c.EncryptJSON(map[string]string{"mode": "pickup"})
	if err != nil {
		t.Fatal(err)
	}
	requireHexMACEnvelope(t, token)
	reader, err := New(current)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := reader.Decrypt(token); err != nil || got != `{"mode":"pickup"}` {
		t.Fatalf("current key read: %v", err)
	}
}

// TestNewFromKeyErrors keeps the failing key identifiable without exposing it.
func TestNewFromKeyErrors(t *testing.T) {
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
		c, err := NewFromKey(tc.current, tc.previous...)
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
	if _, err := EncryptJSON(nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("missing key: %v", err)
	}
	t.Setenv("APP_KEY", old)
	type preferences struct {
		Delivery string `json:"delivery"`
	}
	want := preferences{Delivery: "pickup"}
	token, err := EncryptJSON(want)
	if err != nil {
		t.Fatal(err)
	}
	var got preferences
	if err := DecryptJSON(token, &got); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("invalid previous key: %v", err)
	}
	t.Setenv("APP_KEY", current)
	t.Setenv("APP_PREVIOUS_KEYS", "")
	if err := DecryptJSON(token, &got); !errors.Is(err, ErrAuthentication) || got != (preferences{}) {
		t.Fatalf("wrong key: %v", err)
	}
	t.Setenv("APP_PREVIOUS_KEYS", old)
	if err := DecryptJSON(token, &got); err != nil || got != want {
		t.Fatalf("rotated read: %v", err)
	}
	c, err := NewFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := c.Decrypt(token); err != nil || raw != `{"delivery":"pickup"}` {
		t.Fatalf("JSON tags: %v", err)
	}
	token, err = EncryptJSON(nil)
	if err != nil {
		t.Fatal(err)
	}
	ptr := &got
	if err := DecryptJSON(token, &ptr); err != nil || ptr != nil {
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
	if _, err := c.EncryptJSON(nil); !errors.Is(err, errNilCipher) {
		t.Fatalf("nil cipher: %v", err)
	}
	if err := c.DecryptJSON("", &dst); !errors.Is(err, errNilCipher) {
		t.Fatalf("nil cipher: %v", err)
	}
	c = &Cipher{}
	if _, err := c.EncryptJSON(nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("zero cipher: %v", err)
	}
	if err := c.DecryptJSON("", &dst); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("zero cipher: %v", err)
	}
	_, encoded := generatedKeyPair(t)
	c, err := NewFromKey(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if token, err := c.EncryptJSON(dst); token != "" || !errors.Is(err, errPrivate) || strings.Contains(err.Error(), errPrivate.Error()) {
		t.Fatal("marshal error should preserve the cause and hide its text")
	}
	if err := c.DecryptJSON("invalid", &dst); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("invalid envelope: %v", err)
	}
	token, err := c.EncryptJSON("pickup")
	if err != nil {
		t.Fatal(err)
	}
	err = c.DecryptJSON(token, &dst)
	if !errors.Is(err, errPrivate) || strings.Contains(err.Error(), errPrivate.Error()) {
		t.Fatal("unmarshal error should preserve the cause and hide its text")
	}
	if strings.Contains(fmt.Sprintf("%#v", err), errPrivate.Error()) {
		t.Fatal("debug formatting exposed the JSON decoder error")
	}
	var target *json.InvalidUnmarshalError
	if err := c.DecryptJSON(token, "value"); !errors.As(err, &target) || !strings.Contains(err.Error(), "non-nil pointer") {
		t.Fatalf("invalid destination: %v", err)
	}
	token, err = c.Encrypt("invalid JSON")
	if err != nil {
		t.Fatal(err)
	}
	var syntax *json.SyntaxError
	if err := c.DecryptJSON(token, &dst); !errors.As(err, &syntax) {
		t.Fatalf("invalid JSON: %v", err)
	}
}
