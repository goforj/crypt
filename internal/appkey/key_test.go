package appkey

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
)

// TestParse accepts generated keys and preserves the original decoder's base64 tolerance.
func TestParse(t *testing.T) {
	encoded, err := Generate(bytes.NewReader(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := Parse(encoded); err != nil || len(raw) != 32 {
		t.Fatalf("generated key: %v", err)
	}
	key128 := bytes.Repeat([]byte{42}, 16)
	parsed, err := Parse("base64:" + base64.StdEncoding.EncodeToString(key128))
	if err != nil || !bytes.Equal(parsed, key128) {
		t.Fatalf("Parse AES-128 = %x, %v", parsed, err)
	}
	nonCanonical := "base64:AAAAAAAAAAAAAAAAAAAAAB=="
	parsed, err = Parse(nonCanonical)
	if err != nil || !bytes.Equal(parsed, make([]byte, 16)) {
		t.Fatalf("Parse historical base64 tolerance = %x, %v", parsed, err)
	}
}

// TestParseRejectsInvalidInputWithoutLeakingIt guards invalid-key errors against secret disclosure.
func TestParseRejectsInvalidInputWithoutLeakingIt(t *testing.T) {
	secret := "DO-NOT-LEAK-this-secret"
	tests := []string{
		secret,
		"base64:" + secret,
		"base64:" + base64.StdEncoding.EncodeToString(make([]byte, 24)),
	}
	for _, input := range tests {
		_, err := Parse(input)
		if !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("Parse(%q) error = %v", input, err)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("Parse error leaked key input: %v", err)
		}
	}
}

// TestGenerateKeyEntropyFailure guards propagation of cryptographic entropy failures.
func TestGenerateKeyEntropyFailure(t *testing.T) {
	if _, err := Generate(strings.NewReader("short")); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("Generate error = %v", err)
	}
}

// TestSplit preserves rotation order while ignoring whitespace and empty segments.
func TestSplit(t *testing.T) {
	if !slices.Equal(Split(" a, ,b , c "), []string{"a", "b", "c"}) || Split("") != nil {
		t.Fatal("unexpected previous key list")
	}
}
