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
	// GetPreviousAppKeys retrieves and parses APP_PREVIOUS_KEYS from the environment.
	// Keys are expected to be comma-delimited and prefixed with "base64:".

	// Example: read two previous keys
	key, err := crypt.GenerateAppKey()
	if err != nil {
		panic(err)
	}
	older, err := crypt.GenerateAppKey()
	if err != nil {
		panic(err)
	}
	if err := os.Setenv("APP_PREVIOUS_KEYS", key+","+older); err != nil {
		panic(err)
	}
	keys, err := crypt.GetPreviousAppKeys()
	if err != nil {
		panic(err)
	}
	fmt.Println(len(keys))
	// 2
}
