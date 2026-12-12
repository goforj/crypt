package crypt

import "encoding/json"

// EncryptJSON encodes value with encoding/json and encrypts it with APP_KEY.
// The result uses the same envelope as Encrypt.
// @group Encryption
// @behavior readonly
func EncryptJSON(value any) (string, error) {
	key, err := GetAppKey()
	if err != nil {
		return "", err
	}
	return encryptJSON(key, value)
}

// DecryptJSON authenticates the ciphertext with APP_KEY or a previous key
// and decodes the plaintext into dst using json.Unmarshal. Pass a non-nil pointer.
// @group Encryption
// @behavior readonly
func DecryptJSON(ciphertext string, dst any) error {
	c, err := NewFromEnv()
	if err != nil {
		return err
	}
	return c.DecryptJSON(ciphertext, dst)
}

// EncryptJSON encodes value with encoding/json and encrypts it with the current key.
// @group Encryption
// @behavior readonly
//
// Example: store and recover a delivery preference
//
//	key, err := crypt.GenerateAppKey()
//	if err != nil {
//		panic(err)
//	}
//	c, err := crypt.NewFromKey(key)
//	if err != nil {
//		panic(err)
//	}
//	encrypted, err := c.EncryptJSON(map[string]string{"delivery": "pickup"})
//	if err != nil {
//		panic(err)
//	}
//	var preferences map[string]string
//	if err := c.DecryptJSON(encrypted, &preferences); err != nil {
//		panic(err)
//	}
//	fmt.Println(preferences["delivery"])
//	// pickup
func (c *Cipher) EncryptJSON(value any) (string, error) {
	if c == nil {
		return "", errNilCipher
	}
	return encryptJSON(c.key, value)
}

// DecryptJSON authenticates and decrypts the ciphertext before calling
// json.Unmarshal. Pass a non-nil pointer. As with json.Unmarshal, decoding
// errors may leave dst partially populated.
// @group Encryption
// @behavior readonly
func (c *Cipher) DecryptJSON(ciphertext string, dst any) error {
	if c == nil {
		return errNilCipher
	}
	data, err := decryptWithCandidateKeys(c.key, c.previousKeys, ciphertext)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, dst); err != nil {
		return &jsonError{operation: "decode", cause: err}
	}
	return nil
}

// encryptJSON shares the string API's envelope without copying JSON through a string.
func encryptJSON(key []byte, value any) (string, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return "", &jsonError{operation: "encode", cause: err}
	}
	return encryptWithKey(key, data)
}

// jsonError keeps values from custom JSON codecs out of ordinary error messages.
type jsonError struct {
	operation string
	cause     error
}

// Error identifies the failed operation without including the underlying data.
func (e *jsonError) Error() string {
	if _, ok := e.cause.(*json.InvalidUnmarshalError); ok {
		return "crypt: JSON destination must be a non-nil pointer"
	}
	return "crypt: cannot " + e.operation + " JSON"
}

// Unwrap lets callers inspect the original JSON error with errors.Is and errors.As.
func (e *jsonError) Unwrap() error { return e.cause }

// GoString prevents %#v from expanding the private codec error stored in cause.
func (e *jsonError) GoString() string { return e.Error() }
