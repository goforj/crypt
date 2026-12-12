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
	// Encrypt writes the same format as the package function using this cipher's current key.

	// Example: store and recover a delivery preference
	key, err := crypt.GenerateKey()
	if err != nil {
		panic(err)
	}
	c, err := crypt.New(key)
	if err != nil {
		panic(err)
	}
	encrypted, err := c.Encrypt(map[string]string{"delivery": "pickup"})
	if err != nil {
		panic(err)
	}
	preferences, err := c.Decrypt[map[string]string](encrypted)
	if err != nil {
		panic(err)
	}
	fmt.Println(preferences["delivery"])
	// pickup
}
