//go:build ignore
// +build ignore

// Package main demonstrates the crypt API.
package main

import (
	"fmt"

	"goforj.dev/crypt"

	"strings"
)

// main runs the documented example.
func main() {
	// GenerateAppKey generates a random AES-256 key using the base64-prefixed APP_KEY syntax.

	// Example: check the format without printing the key
	key, err := crypt.GenerateAppKey()
	if err != nil {
		panic(err)
	}
	fmt.Println(strings.HasPrefix(key, "base64:"))
	// true
}
