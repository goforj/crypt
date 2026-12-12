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
	// EncryptJSON encodes value with encoding/json and encrypts it with the current key.

	// Example: store and recover a delivery preference
	key, err := crypt.GenerateAppKey()
	if err != nil {
		panic(err)
	}
	c, err := crypt.NewFromKey(key)
	if err != nil {
		panic(err)
	}
	encrypted, err := c.EncryptJSON(map[string]string{"delivery": "pickup"})
	if err != nil {
		panic(err)
	}
	var preferences map[string]string
	if err := c.DecryptJSON(encrypted, &preferences); err != nil {
		panic(err)
	}
	fmt.Println(preferences["delivery"])
	// pickup
}
