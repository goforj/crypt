//go:build ignore
// +build ignore

// Package main demonstrates the crypt API.
package main

import (
	"crypto/rand"
	"fmt"

	"goforj.dev/crypt"
)

// main runs the documented example.
func main() {
	// Encrypt encrypts plaintext with the Cipher's current key using the hex-MAC CBC envelope.
	// The envelope signs the base64 IV and ciphertext, encodes the MAC as lowercase hex, and includes an empty tag.

	// Example: encrypt with raw key bytes
	key := make([]byte, 32)
	_, err := rand.Read(key)
	if err != nil {
		panic(err)
	}
	c, err := crypt.New(key)
	if err != nil {
		panic(err)
	}
	encrypted, err := c.Encrypt("delivery note")
	if err != nil {
		panic(err)
	}
	fmt.Println(encrypted != "")
	// true
}
