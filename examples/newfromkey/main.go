//go:build ignore
// +build ignore

// Package main demonstrates the crypt API.
package main

import (
	"fmt"

	"goforj.dev/crypt"
)

// main runs the documented example.
func main() {
	// NewFromKey accepts a base64-prefixed application key and optional previous
	// keys in the same format. Only the current key encrypts new values.
	// Use New for raw key bytes or NewFromEnv for APP_KEY and APP_PREVIOUS_KEYS.

	// Example: read a note after key rotation
	previous, err := crypt.GenerateAppKey()
	if err != nil {
		panic(err)
	}
	writer, err := crypt.NewFromKey(previous)
	if err != nil {
		panic(err)
	}
	note, err := writer.Encrypt("leave at reception")
	if err != nil {
		panic(err)
	}
	current, err := crypt.GenerateAppKey()
	if err != nil {
		panic(err)
	}
	reader, err := crypt.NewFromKey(current, previous)
	if err != nil {
		panic(err)
	}
	plaintext, err := reader.Decrypt(note)
	if err != nil {
		panic(err)
	}
	fmt.Println(plaintext)
	// leave at reception
}
