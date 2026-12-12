// Package crypt encrypts strings and JSON values with authenticated AES-CBC.
//
// [Encrypt] and [Decrypt] use APP_KEY. [EncryptJSON] and [DecryptJSON] use
// the same ciphertext format for values encoded with encoding/json.
// For key rotation, set APP_PREVIOUS_KEYS to a comma-separated list of old
// application keys. Only the current key encrypts new values.
//
// To reuse a [Cipher], call [NewFromEnv] at startup, [NewFromKey] with
// base64-prefixed application keys, or [New] with raw key bytes.
package crypt
