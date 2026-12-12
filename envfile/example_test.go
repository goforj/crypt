package envfile_test

import (
	"fmt"
	"os"
	"path/filepath"

	"goforj.dev/crypt/v2"
	"goforj.dev/crypt/v2/envfile"
)

// ExampleRotate shows how to keep old ciphertext readable after changing keys.
func ExampleRotate() {
	dir, err := os.MkdirTemp("", "crypt-example-*")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, ".env")
	previous, err := envfile.Reset(path)
	if err != nil {
		panic(err)
	}
	writer, err := crypt.New(previous)
	if err != nil {
		panic(err)
	}
	encrypted, err := writer.Encrypt("delivery note")
	if err != nil {
		panic(err)
	}
	current, err := envfile.Rotate(path)
	if err != nil {
		panic(err)
	}
	reader, err := crypt.New(current, previous)
	if err != nil {
		panic(err)
	}
	note, err := reader.Decrypt[string](encrypted)
	if err != nil {
		panic(err)
	}
	fmt.Println(note)
	// Output: delivery note
}
