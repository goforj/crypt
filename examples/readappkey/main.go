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
	// ReadAppKey parses a base64-prefixed AES-128 or AES-256 application key.

	// Example: decode an application key
	key, err := crypt.GenerateAppKey()
	if err != nil {
		panic(err)
	}
	raw, err := crypt.ReadAppKey(key)
	if err != nil {
		panic(err)
	}
	fmt.Println(len(raw))
	// 32
}
