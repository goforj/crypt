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
	// GetAppKey retrieves the APP_KEY from the environment and parses it.

	// Example: read the decoded key length
	key, err := crypt.GenerateAppKey()
	if err != nil {
		panic(err)
	}
	if err := os.Setenv("APP_KEY", key); err != nil {
		panic(err)
	}
	raw, err := crypt.GetAppKey()
	if err != nil {
		panic(err)
	}
	fmt.Println(len(raw))
	// 32
}
