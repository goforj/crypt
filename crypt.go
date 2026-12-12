package crypt

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"

	"goforj.dev/crypt/v2/internal/appkey"
)

// ErrInvalidKey indicates that a key is missing, malformed, or has an unsupported length.
var ErrInvalidKey = appkey.ErrInvalidKey

// ErrInvalidPayload indicates that a ciphertext envelope is malformed or cannot be safely decrypted.
var ErrInvalidPayload = errors.New("crypt: invalid payload")

// ErrAuthentication indicates that no configured key authenticated a well-formed ciphertext.
var ErrAuthentication = errors.New("crypt: authentication failed")

var errNilCipher = errors.New("crypt: nil cipher")

type payloadFormat uint8

const (
	payloadFormatBase64MAC payloadFormat = iota
	payloadFormatHexMAC
)

// Cipher provides instance-based encryption and decryption with injected keys.
// Its key material is copied during construction, and a Cipher is safe for concurrent use.
// @group Encryption
// @behavior readonly
type Cipher struct {
	key          []byte
	previousKeys [][]byte
}

// Format redacts both current and previous keys when fmt prints a Cipher or *Cipher.
// @group Logging
// @behavior readonly
func (Cipher) Format(state fmt.State, verb rune) {
	_, _ = io.WriteString(state, "crypt.Cipher[redacted]")
}

// encryptedPayloadEnvelope defers validation of the optional CBC tag until after JSON decoding.
type encryptedPayloadEnvelope struct {
	IV    string          `json:"iv"`
	Value string          `json:"value"`
	MAC   string          `json:"mac"`
	Tag   json.RawMessage `json:"tag"`
}

// hexMACEncryptedPayload preserves the current envelope's field order and explicit empty CBC tag.
type hexMACEncryptedPayload struct {
	IV    string `json:"iv"`
	Value string `json:"value"`
	MAC   string `json:"mac"`
	Tag   string `json:"tag"`
}

// parsedEncryptedPayload holds the one-time validated envelope shared by all key attempts.
type parsedEncryptedPayload struct {
	format       payloadFormat
	iv           []byte
	ciphertext   []byte
	mac          []byte
	encodedIV    string
	encodedValue string
}

// New accepts base64-prefixed strings or raw AES key bytes. Supply all keys
// in the same form. Only the first key encrypts new values.
// @group Key management
// @behavior readonly
//
// Example: read a note after key rotation
//
//	previous, err := crypt.GenerateKey()
//	if err != nil {
//		panic(err)
//	}
//	writer, err := crypt.New(previous)
//	if err != nil {
//		panic(err)
//	}
//	note, err := writer.Encrypt("leave at reception")
//	if err != nil {
//		panic(err)
//	}
//	current, err := crypt.GenerateKey()
//	if err != nil {
//		panic(err)
//	}
//	reader, err := crypt.New(current, previous)
//	if err != nil {
//		panic(err)
//	}
//	plaintext, err := reader.Decrypt[string](note)
//	if err != nil {
//		panic(err)
//	}
//	fmt.Println(plaintext)
//	// leave at reception
func New[K ~string | ~[]byte](key K, previous ...K) (*Cipher, error) {
	current, err := parseKey(key)
	if err != nil {
		return nil, fmt.Errorf("invalid current key: %w", err)
	}
	keys := make([][]byte, len(previous))
	for i, old := range previous {
		keys[i], err = parseKey(old)
		if err != nil {
			return nil, fmt.Errorf("invalid previous key at index %d: %w", i, err)
		}
	}
	return &Cipher{key: current, previousKeys: keys}, nil
}

// parseKey distinguishes the representation by type, including defined string and slice types.
func parseKey[K ~string | ~[]byte](key K) ([]byte, error) {
	if reflect.TypeFor[K]().Kind() == reflect.String {
		return appkey.Parse(string(key))
	}
	if err := validateAESKey([]byte(key)); err != nil {
		return nil, err
	}
	return bytes.Clone([]byte(key)), nil
}

// FromEnv captures APP_KEY and APP_PREVIOUS_KEYS for reuse across goroutines.
// @group Key management
// @behavior readonly
func FromEnv() (*Cipher, error) {
	key, err := currentKey()
	if err != nil {
		return nil, err
	}

	old, err := previousKeys()
	if err != nil {
		return nil, err
	}

	return &Cipher{key: key, previousKeys: old}, nil
}

// GenerateKey returns a random AES-256 key in the base64-prefixed application format.
// @group Key management
// @behavior readonly
//
// Example: check the format without printing the key
//
//	key, err := crypt.GenerateKey()
//	if err != nil {
//		panic(err)
//	}
//	fmt.Println(strings.HasPrefix(key, "base64:"))
//	// true
func GenerateKey() (string, error) { return appkey.Generate(rand.Reader) }

// currentKey reads only the write key so previous keys cannot block encryption.
func currentKey() ([]byte, error) {
	key := os.Getenv("APP_KEY")
	if key == "" {
		return nil, fmt.Errorf("%w: APP_KEY is not set", ErrInvalidKey)
	}
	return appkey.Parse(key)
}

// previousKeys accepts comma-separated keys and ignores blank entries.
func previousKeys() ([][]byte, error) {
	var keys [][]byte
	for i, part := range appkey.Split(os.Getenv("APP_PREVIOUS_KEYS")) {
		key, err := appkey.Parse(part)
		if err != nil {
			return nil, fmt.Errorf("invalid APP_PREVIOUS_KEYS entry at index %d: %w", i, err)
		}
		keys = append(keys, key)
	}
	return keys, nil
}

// validateAESKey rejects zero-value and manually assembled Cipher key states deterministically.
func validateAESKey(key []byte) error {
	if len(key) != 16 && len(key) != 32 {
		return fmt.Errorf("%w: key must be 16 or 32 bytes", ErrInvalidKey)
	}
	return nil
}

// pkcs7Pad always adds padding so a block-aligned plaintext remains unambiguous.
func pkcs7Pad(data []byte, blockSize int) []byte {
	padding := blockSize - len(data)%blockSize
	return append(data[:len(data):len(data)], bytes.Repeat([]byte{byte(padding)}, padding)...)
}

// pkcs7Unpad rejects every malformed padding shape before returning plaintext bytes.
func pkcs7Unpad(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("%w: empty padded plaintext", ErrInvalidPayload)
	}
	padding := data[len(data)-1]
	if padding == 0 || int(padding) > len(data) {
		return nil, fmt.Errorf("%w: invalid padding", ErrInvalidPayload)
	}
	for _, value := range data[len(data)-int(padding):] {
		if value != padding {
			return nil, fmt.Errorf("%w: invalid padding", ErrInvalidPayload)
		}
	}
	return data[:len(data)-int(padding)], nil
}

// encryptWithKey emits the current hex-MAC CBC envelope.
func encryptWithKey(key, plaintext []byte) (string, error) {
	return encryptWithKeyAndReader(key, plaintext, rand.Reader)
}

// encryptWithKeyAndReader accepts an entropy source so exact wire fixtures remain reproducible.
func encryptWithKeyAndReader(key, plaintext []byte, random io.Reader) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("%w: key must be 16 or 32 bytes", ErrInvalidKey)
	}

	iv := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(random, iv); err != nil {
		return "", fmt.Errorf("generate initialization vector: %w", err)
	}

	padded := pkcs7Pad(plaintext, aes.BlockSize)
	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)

	encodedIV := base64.StdEncoding.EncodeToString(iv)
	encodedValue := base64.StdEncoding.EncodeToString(ciphertext)

	mac := computeHMACSHA256([]byte(encodedIV+encodedValue), key)
	payload := hexMACEncryptedPayload{
		IV:    encodedIV,
		Value: encodedValue,
		MAC:   hex.EncodeToString(mac),
		Tag:   "",
	}
	jsonData, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("encode encrypted payload: %w", err)
	}
	return base64.StdEncoding.EncodeToString(jsonData), nil
}

// decryptWithCandidateKeys parses once so malformed envelopes do not create key-loop-dependent errors.
func decryptWithCandidateKeys(currentKey []byte, previousKeys [][]byte, encodedPayload string) ([]byte, error) {
	if err := validateAESKey(currentKey); err != nil {
		return nil, fmt.Errorf("invalid current key: %w", err)
	}
	for index, key := range previousKeys {
		if err := validateAESKey(key); err != nil {
			return nil, fmt.Errorf("invalid previous key at index %d: %w", index, err)
		}
	}

	payload, err := parseEncryptedPayload(encodedPayload)
	if err != nil {
		return nil, err
	}

	if payload.authenticates(currentKey) {
		return decryptAuthenticatedPayload(currentKey, payload)
	}
	for _, key := range previousKeys {
		if !payload.authenticates(key) {
			continue
		}
		return decryptAuthenticatedPayload(key, payload)
	}
	return nil, ErrAuthentication
}

// parseEncryptedPayload validates all envelope structure before any key is attempted.
func parseEncryptedPayload(encodedPayload string) (parsedEncryptedPayload, error) {
	jsonBytes, err := base64.StdEncoding.DecodeString(encodedPayload)
	if err != nil {
		return parsedEncryptedPayload{}, fmt.Errorf("%w: malformed outer base64", ErrInvalidPayload)
	}

	var envelope encryptedPayloadEnvelope
	if err := json.Unmarshal(jsonBytes, &envelope); err != nil {
		return parsedEncryptedPayload{}, fmt.Errorf("%w: malformed JSON envelope", ErrInvalidPayload)
	}
	if err := validateCBCTag(envelope.Tag); err != nil {
		return parsedEncryptedPayload{}, err
	}

	iv, err := base64.StdEncoding.DecodeString(envelope.IV)
	if err != nil || len(iv) != aes.BlockSize {
		return parsedEncryptedPayload{}, fmt.Errorf("%w: IV must be base64 for 16 bytes", ErrInvalidPayload)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(envelope.Value)
	if err != nil || len(ciphertext) == 0 || len(ciphertext)%aes.BlockSize != 0 {
		return parsedEncryptedPayload{}, fmt.Errorf("%w: ciphertext must be non-empty base64 for complete AES blocks", ErrInvalidPayload)
	}

	format, mac, err := parsePayloadMAC(envelope.MAC)
	if err != nil {
		return parsedEncryptedPayload{}, err
	}
	return parsedEncryptedPayload{
		format:       format,
		iv:           iv,
		ciphertext:   ciphertext,
		mac:          mac,
		encodedIV:    envelope.IV,
		encodedValue: envelope.Value,
	}, nil
}

// validateCBCTag accepts empty or omitted CBC tags but rejects AEAD data under CBC.
func validateCBCTag(raw json.RawMessage) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}

	var tag string
	if err := json.Unmarshal(trimmed, &tag); err != nil {
		return fmt.Errorf("%w: CBC tag must be a string", ErrInvalidPayload)
	}
	if tag != "" {
		return fmt.Errorf("%w: CBC payloads cannot contain an authentication tag", ErrInvalidPayload)
	}
	return nil
}

// parsePayloadMAC identifies formats only from each format's canonical, non-overlapping MAC shape.
func parsePayloadMAC(encodedMAC string) (payloadFormat, []byte, error) {
	if len(encodedMAC) == sha256.Size*2 && isLowerHex(encodedMAC) {
		mac, err := hex.DecodeString(encodedMAC)
		if err == nil {
			return payloadFormatHexMAC, mac, nil
		}
	}

	mac, err := base64.StdEncoding.Strict().DecodeString(encodedMAC)
	if err == nil && len(mac) == sha256.Size && base64.StdEncoding.EncodeToString(mac) == encodedMAC {
		return payloadFormatBase64MAC, mac, nil
	}
	return 0, nil, fmt.Errorf("%w: MAC has an unsupported encoding", ErrInvalidPayload)
}

// isLowerHex enforces canonical lowercase hexadecimal MAC output rather than accepting ambiguous variants.
func isLowerHex(value string) bool {
	for _, char := range value {
		if (char < '0' || char > '9') && (char < 'a' || char > 'f') {
			return false
		}
	}
	return true
}

// authenticates checks the selected format's exact signed byte sequence in constant time.
func (p parsedEncryptedPayload) authenticates(key []byte) bool {
	var expected []byte
	switch p.format {
	case payloadFormatBase64MAC:
		expected = computeHMACSHA256Parts(key, p.iv, p.ciphertext)
	case payloadFormatHexMAC:
		expected = computeHMACSHA256([]byte(p.encodedIV+p.encodedValue), key)
	default:
		return false
	}
	return hmac.Equal(expected, p.mac)
}

// decryptAuthenticatedPayload performs CBC only after length checks and successful authentication.
func decryptAuthenticatedPayload(key []byte, payload parsedEncryptedPayload) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("%w: key must be 16 or 32 bytes", ErrInvalidKey)
	}

	plaintext := append([]byte(nil), payload.ciphertext...)
	cipher.NewCBCDecrypter(block, payload.iv).CryptBlocks(plaintext, plaintext)
	unpadded, err := pkcs7Unpad(plaintext)
	if err != nil {
		return nil, err
	}
	return unpadded, nil
}

// computeHMACSHA256 computes HMAC-SHA256 over one byte slice.
func computeHMACSHA256(data []byte, key []byte) []byte {
	return computeHMACSHA256Parts(key, data)
}

// computeHMACSHA256Parts avoids temporary concatenation while preserving byte-for-byte MAC input.
func computeHMACSHA256Parts(key []byte, parts ...[]byte) []byte {
	hash := hmac.New(sha256.New, key)
	for _, part := range parts {
		_, _ = hash.Write(part)
	}
	return hash.Sum(nil)
}
