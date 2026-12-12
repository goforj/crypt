// Package appkey shares the encoded key format with the envfile helpers.
package appkey

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
)

// ErrInvalidKey identifies invalid keys across the two public packages.
var ErrInvalidKey = errors.New("crypt: invalid key")

// Generate accepts an entropy source for deterministic failure tests.
func Generate(random io.Reader) (string, error) {
	key := make([]byte, 32)
	if _, err := io.ReadFull(random, key); err != nil {
		return "", fmt.Errorf("generate application key: %w", err)
	}
	return "base64:" + base64.StdEncoding.EncodeToString(key), nil
}

// Parse accepts the same encoded AES keys as earlier releases.
func Parse(key string) ([]byte, error) {
	const prefix = "base64:"
	if !strings.HasPrefix(key, prefix) {
		return nil, fmt.Errorf("%w: unsupported or missing key prefix", ErrInvalidKey)
	}

	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(key, prefix))
	if err != nil {
		return nil, fmt.Errorf("%w: malformed base64", ErrInvalidKey)
	}
	if len(decoded) != 16 && len(decoded) != 32 {
		return nil, fmt.Errorf("%w: key must decode to 16 or 32 bytes", ErrInvalidKey)
	}
	return decoded, nil
}

// Split keeps file rotation and process configuration consistent about blank entries.
func Split(previous string) []string {
	var keys []string
	for part := range strings.SplitSeq(previous, ",") {
		if key := strings.TrimSpace(part); key != "" {
			keys = append(keys, key)
		}
	}
	return keys
}
