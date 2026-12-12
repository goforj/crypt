//go:build ignore
// +build ignore

// Package main demonstrates the crypt API.
package main

import (
	"fmt"

	"goforj.dev/crypt"

	"os"
)

// main runs the documented example.
func main() {
	// Encrypt encrypts plaintext with APP_KEY using the hex-MAC CBC envelope.
	// The envelope signs the base64 IV and ciphertext, encodes the MAC as lowercase hex, and includes an empty tag.

	// Example: encrypt a note with APP_KEY
	key, err := crypt.GenerateAppKey()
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
	fmt.Println(encrypted != "")
	// true
}
