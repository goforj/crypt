//go:build ignore
// +build ignore

// Package main demonstrates the crypt API.
package main

import (
	"fmt"

	"goforj.dev/crypt/v2"

	"strings"
)

// main runs the documented example.
func main() {
	// GenerateKey returns a random AES-256 key in the base64-prefixed application format.

	// Example: check the format without printing the key
	key, err := crypt.GenerateKey()
	if err != nil {
		panic(err)
	}
	fmt.Println(strings.HasPrefix(key, "base64:"))
	// true
}
