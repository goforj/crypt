// Package crypt encrypts strings, byte slices, and JSON values with authenticated AES-CBC.
//
// [Encrypt] and [Decrypt] read APP_KEY from the process environment. For rotation,
// list older keys in APP_PREVIOUS_KEYS. Only the current key encrypts new data.
//
// Use Decrypt[string] or Decrypt[[]byte] to read the raw plaintext. For a struct,
// map, or other JSON value, pass its type to Decrypt. Failed reads return the
// zero value of the requested type.
//
// [New] and [FromEnv] construct a reusable [Cipher]. Its methods follow the
// same encoding rules as the package functions.
package crypt
