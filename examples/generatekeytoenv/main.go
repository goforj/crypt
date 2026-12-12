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
	// GenerateKeyToEnv creates a new APP_KEY and destructively clears APP_PREVIOUS_KEYS.

	// This operation is a reset, not a graceful rotation. Existing ciphertext that
	// requires a cleared previous key becomes unreadable; use RotateKeyInEnv to retain
	// decryption history. New files use mode 0600, while existing file permissions are
	// preserved. Final-component symlinks are rejected. If the atomic rename commits but
	// syncing its directory fails, the installed key is returned together with the error.

	// Example: initialize a new temporary file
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
	fmt.Println(key != "")
	// true
}
