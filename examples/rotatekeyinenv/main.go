//go:build ignore
// +build ignore

// Package main demonstrates the crypt API.
package main

import (
	"fmt"

	"goforj.dev/crypt"

	"os"
	"path/filepath"
)

// main runs the documented example.
func main() {
	// RotateKeyInEnv writes a new APP_KEY and prepends the old key to APP_PREVIOUS_KEYS.

	// Same-path calls are serialized within this process so concurrent rotations retain
	// every key. Atomic replacement prevents partial files, but unrelated processes must
	// still coordinate their read-modify-write operations with the caller. If the atomic
	// rename commits but syncing its directory fails, the installed key is returned with
	// the error so callers do not lose track of active key material.

	// Example: rotate an application key in a temporary file
	dir, err := os.MkdirTemp("", "crypt-example-*")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	envPath := filepath.Join(dir, ".env")
	key, err := crypt.GenerateKeyToEnv(envPath)
	if err != nil {
		panic(err)
	}
	next, err := crypt.RotateKeyInEnv(envPath)
	if err != nil {
		panic(err)
	}
	fmt.Println(next != key)
	// true
}
