package crypt

import "encoding/json"

// Encrypt uses APP_KEY to encrypt a string, a byte slice, or a JSON value.
// Built-in strings and byte slices are stored verbatim. Other types, including
// defined types, use encoding/json.
// @group Encryption
// @behavior readonly
//
// Example: encrypt a note with APP_KEY
//
//	key, err := crypt.GenerateKey()
//	if err != nil {
//		panic(err)
//	}
//	if err := os.Setenv("APP_KEY", key); err != nil {
//		panic(err)
//	}
//	encrypted, err := crypt.Encrypt("delivery note")
//	if err != nil {
//		panic(err)
//	}
//	fmt.Println(encrypted != "")
//	// true
func Encrypt(value any) (string, error) {
	key, err := currentKey()
	if err != nil {
		return "", err
	}
	return encryptValue(key, value)
}

// Decrypt authenticates with APP_KEY or a previous key and returns the requested type.
// Use string or []byte for the raw plaintext. Other types use json.Unmarshal.
// On failure the result is the zero value of T.
// @group Encryption
// @behavior readonly
//
// Example: read an encrypted note
//
//	key, err := crypt.GenerateKey()
//	if err != nil {
//		panic(err)
//	}
//	if err := os.Setenv("APP_KEY", key); err != nil {
//		panic(err)
//	}
//	encrypted, err := crypt.Encrypt("delivery note")
//	if err != nil {
//		panic(err)
//	}
//	note, err := crypt.Decrypt[string](encrypted)
//	if err != nil {
//		panic(err)
//	}
//	fmt.Println(note)
//	// delivery note
func Decrypt[T any](ciphertext string) (T, error) {
	c, err := FromEnv()
	if err != nil {
		var zero T
		return zero, err
	}
	return c.Decrypt[T](ciphertext)
}

// Encrypt writes the same format as the package function using this cipher's current key.
// @group Encryption
// @behavior readonly
//
// Example: store and recover a delivery preference
//
//	key, err := crypt.GenerateKey()
//	if err != nil {
//		panic(err)
//	}
//	c, err := crypt.New(key)
//	if err != nil {
//		panic(err)
//	}
//	encrypted, err := c.Encrypt(map[string]string{"delivery": "pickup"})
//	if err != nil {
//		panic(err)
//	}
//	preferences, err := c.Decrypt[map[string]string](encrypted)
//	if err != nil {
//		panic(err)
//	}
//	fmt.Println(preferences["delivery"])
//	// pickup
func (c *Cipher) Encrypt(value any) (string, error) {
	if c == nil {
		return "", errNilCipher
	}
	return encryptValue(c.key, value)
}

// Decrypt authenticates before decoding. On failure it discards any partial result.
// @group Encryption
// @behavior readonly
func (c *Cipher) Decrypt[T any](ciphertext string) (T, error) {
	var zero T
	if c == nil {
		return zero, errNilCipher
	}
	data, err := decryptWithCandidateKeys(c.key, c.previousKeys, ciphertext)
	if err != nil {
		return zero, err
	}
	var value T
	switch dst := any(&value).(type) {
	case *string:
		*dst = string(data)
	case *[]byte:
		*dst = data[:len(data):len(data)]
	default:
		if err := json.Unmarshal(data, &value); err != nil {
			return zero, &jsonError{operation: "decode", cause: err}
		}
	}
	return value, nil
}

// encryptValue preserves raw strings and bytes without guessing whether they contain JSON.
func encryptValue(key []byte, value any) (string, error) {
	switch v := value.(type) {
	case string:
		return encryptWithKey(key, []byte(v))
	case []byte:
		return encryptWithKey(key, v)
	default:
		data, err := json.Marshal(value)
		if err != nil {
			return "", &jsonError{operation: "encode", cause: err}
		}
		return encryptWithKey(key, data)
	}
}

// jsonError keeps values from custom JSON codecs out of ordinary error messages.
type jsonError struct {
	operation string
	cause     error
}

// Error identifies the failed operation without including the underlying data.
func (e *jsonError) Error() string {
	return "crypt: cannot " + e.operation + " JSON"
}

// Unwrap lets callers inspect the original JSON error with errors.Is and errors.As.
func (e *jsonError) Unwrap() error { return e.cause }

// GoString prevents %#v from expanding the private codec error stored in cause.
func (e *jsonError) GoString() string { return e.Error() }
