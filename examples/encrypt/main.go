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
	// Encrypt uses APP_KEY to encrypt a string, a byte slice, or a JSON value.
	// Built-in strings and byte slices are stored verbatim. Other types, including
	// defined types, use encoding/json.

	// Example: encrypt a note with APP_KEY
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
	fmt.Println(encrypted != "")
	// true
}
