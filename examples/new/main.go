//go:build ignore
// +build ignore

// Package main demonstrates the crypt API.
package main

import (
	"fmt"

	"goforj.dev/crypt/v2"
)

// main runs the documented example.
func main() {
	// New accepts base64-prefixed strings or raw AES key bytes. Supply all keys
	// in the same form. Only the first key encrypts new values.

	// Example: read a note after key rotation
	previous, err := crypt.GenerateKey()
	if err != nil {
		panic(err)
	}
	writer, err := crypt.New(previous)
	if err != nil {
		panic(err)
	}
	note, err := writer.Encrypt("leave at reception")
	if err != nil {
		panic(err)
	}
	current, err := crypt.GenerateKey()
	if err != nil {
		panic(err)
	}
	reader, err := crypt.New(current, previous)
	if err != nil {
		panic(err)
	}
	plaintext, err := reader.Decrypt[string](note)
	if err != nil {
		panic(err)
	}
	fmt.Println(plaintext)
	// leave at reception
}
