//go:build ignore
// +build ignore

// Package main demonstrates the crypt API.
package main

import (
	"fmt"

	"goforj.dev/crypt/v2"

	"os"
)

// main runs the documented example.
func main() {
	// Decrypt authenticates with APP_KEY or a previous key and returns the requested type.
	// Use string or []byte for the raw plaintext. Other types use json.Unmarshal.
	// On failure the result is the zero value of T.

	// Example: read an encrypted note
	key, err := crypt.GenerateKey()
	if err != nil {
		panic(err)
	}
	if err := os.Setenv("APP_KEY", key); err != nil {
		panic(err)
	}
	encrypted, err := crypt.Encrypt("delivery note")
	if err != nil {
		panic(err)
	}
	note, err := crypt.Decrypt[string](encrypted)
	if err != nil {
		panic(err)
	}
	fmt.Println(note)
	// delivery note
}
