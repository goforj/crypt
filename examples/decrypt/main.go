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
	// Decrypt decrypts either supported payload format using APP_KEY and APP_PREVIOUS_KEYS.

	// Example: read an encrypted note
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
	note, err := crypt.Decrypt(encrypted)
	if err != nil {
		panic(err)
	}
	fmt.Println(note)
	// delivery note
}
