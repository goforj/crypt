<p align="center">
  <img src="https://raw.githubusercontent.com/goforj/crypt/main/docs/images/logo.png" width="300" alt="crypt logo">
</p>

<p align="center">
    Encrypt strings and JSON in Go with authenticated AES-CBC and key rotation.
</p>

<p align="center">
    <a href="https://pkg.go.dev/goforj.dev/crypt"><img src="https://pkg.go.dev/badge/goforj.dev/crypt.svg" alt="Go Reference"></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
    <a href="https://github.com/goforj/crypt/actions"><img src="https://github.com/goforj/crypt/actions/workflows/test.yml/badge.svg" alt="Go Test"></a>
    <a href="https://golang.org"><img src="https://img.shields.io/badge/go-1.24+-blue?logo=go" alt="Go version"></a>
    <!-- goforj:release-badges:start -->
<img src="https://img.shields.io/github/v/tag/goforj/crypt?label=version&sort=semver" alt="Latest tag">
  <a href="https://github.com/goforj/crypt/releases"><img src="https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2Fgoforj%2Fcrypt%2Frelease-badges%2Frelease.json&amp;query=%24.count&amp;label=releases&amp;color=blue" alt="Published GitHub release count"></a>
<!-- goforj:release-badges:end -->
    <a href="https://codecov.io/gh/goforj/crypt" ><img src="https://codecov.io/github/goforj/crypt/graph/badge.svg?token=Z8NM86Q50C"/></a>

</p>

<!-- goforj:navigation:start -->
<p align="center">
  <a href="#quickstart">Quick Start</a> ·
  <a href="#security-and-error-handling">Security</a> ·
  <a href="#runnable-examples">Examples</a> ·
  <a href="#api-index">API</a>
</p>
<!-- goforj:navigation:end -->

## Install

```bash
go get goforj.dev/crypt
```

## Quickstart

Use `crypt` to store small strings or JSON values and read them again after a key rotation. The package uses only the Go standard library.

If your application already sets `APP_KEY`, import `goforj.dev/crypt` and call the package functions directly.

```go
encrypted, err := crypt.Encrypt("delivery note")
if err != nil {
	return err
}

note, err := crypt.Decrypt(encrypted)
if err != nil {
	return err
}
fmt.Println(note)
// delivery note
```

For a new application, generate a key once with `crypt.GenerateAppKey()` and store it in your secret manager. Load the same key on every restart. The package reads the process environment, so load any `.env` file before calling it.

### Encrypt a JSON value

Pass a struct, map, or slice directly. To read it, pass a pointer to the destination.

```go
type Preferences struct {
	Delivery string `json:"delivery"`
}

encrypted, err := crypt.EncryptJSON(Preferences{Delivery: "pickup"})
if err != nil {
	return err
}

var preferences Preferences
if err := crypt.DecryptJSON(encrypted, &preferences); err != nil {
	return err
}
fmt.Println(preferences.Delivery)
// pickup
```

`EncryptJSON` uses `json.Marshal`. If you already encrypt JSON with `crypt.Encrypt(string(data))`, you can read those values with `DecryptJSON`. Use `Encrypt` for an existing JSON string to avoid encoding it twice.

### Reuse a cipher

Construct a cipher at startup to validate the keys once. You can share it across goroutines. Its `Encrypt`, `Decrypt`, `EncryptJSON`, and `DecryptJSON` methods use the keys you supplied at construction.

| Where your keys live | Constructor |
| --- | --- |
| `APP_KEY` and optional `APP_PREVIOUS_KEYS` | `crypt.NewFromEnv()` |
| A secret manager with `base64:` strings | `crypt.NewFromKey(current, previous...)` |
| Raw key bytes | `crypt.New(key, previousKeys...)` |

For a standalone example with a temporary key, run `go run ./cipher_encryptjson/main.go` from the [examples module](./examples).

## Key format & rotation

An application key starts with `base64:` and decodes to 16 bytes for AES-128 or 32 bytes for AES-256. `GenerateAppKey` returns a 32-byte key in this format.

To rotate keys, set `APP_KEY` to the new key and keep the old keys in `APP_PREVIOUS_KEYS` as a comma-separated list. Rebuild any long-lived ciphers after changing the configuration. Package functions read the environment on each call.

With keys from a secret manager, pass each previous key as a separate argument.

```go
c, err := crypt.NewFromKey(current, previous)
if err != nil {
	return "", err
}
note, err := c.Decrypt(encrypted)
if err != nil {
	return "", err
}
return c.Encrypt(note)
```

Decryption tries the current key first, then each previous key. Encryption always uses the current key. Keep each previous key until all values that depend on it have expired or been encrypted again.

## Wire-format compatibility

| Operation | crypt original format | Laravel 12 CBC `encryptString` |
|---|---:|---:|
| `Encrypt` / `(*Cipher).Encrypt` writes | No | Yes |
| `Decrypt` / `(*Cipher).Decrypt` reads | Yes | Yes |

`Encrypt` writes the compatible CBC envelope: outer-base64 JSON containing
`iv`, `value`, lowercase hexadecimal `mac`, and an explicit empty `tag`. It signs
the base64 IV and ciphertext strings, matching Laravel's
[`Encrypter`](https://github.com/laravel/framework/blob/12.x/src/Illuminate/Encryption/Encrypter.php).
A 16-byte key selects AES-128-CBC and a 32-byte key selects AES-256-CBC.

Compatibility is intentionally limited to Laravel's string API. `crypt` does not
produce or consume PHP-serialized values from Laravel's generic `encrypt` method,
and it does not support Laravel's GCM ciphers. See Laravel's
[encryption documentation](https://laravel.com/docs/12.x/encryption) for the upstream model.

## Wire-format migration

The string and JSON helpers write the same hex-MAC envelope. Both can read the original envelope. The JSON helpers expect JSON in the decrypted plaintext.

Older crypt releases and external consumers that only understand the original MAC
encoding cannot read new writes. Mixed-version deployments must either release the
dual-format reader before switching writers or pause writes during a coordinated
upgrade. Existing ciphertext does not need re-encryption unless a consumer that only
accepts the hex-MAC envelope must read it. Keep required old keys in `APP_PREVIOUS_KEYS` until dependent
ciphertext expires or is migrated.

`EncryptedPayload` retains its original three-field Go shape for source compatibility,
but ciphertext envelopes should be treated as opaque.

## Security and error handling

- A fresh cryptographic IV is generated for every write. Payloads are authenticated before CBC decryption or padding inspection.
- `ErrInvalidKey`, `ErrInvalidPayload`, and `ErrAuthentication` support `errors.Is`. Their messages omit keys, plaintext, and ciphertext.
- JSON helpers authenticate the payload before decoding. For JSON failures, use `errors.As` to inspect the cause. Avoid logging unwrapped errors because custom codecs can include private data. As with `json.Unmarshal`, discard the destination after a decoding error.
- The library deliberately imposes no arbitrary payload-size cap. Encryption buffers the payload in memory, so callers should apply limits appropriate to their trust boundary.
- Formatting a `Cipher` or `*Cipher` with `fmt` prints `crypt.Cipher[redacted]`. Avoid dumping structs that contain secrets. Tools that inspect fields directly can bypass formatting methods.
- Treat `APP_KEY` and `APP_PREVIOUS_KEYS` as secrets. Do not log them, embed them in source, or remove a previous key while live ciphertext still depends on it.

## Mutating `.env` files

> **Warning:** `GenerateKeyToEnv` is a destructive reset. It replaces `APP_KEY` and
> removes every active `APP_PREVIOUS_KEYS` assignment. Existing ciphertext may become
> permanently unreadable. Use `RotateKeyInEnv` when retaining decryption history.

Both helpers preserve comments, unrelated formatting, quote style, CRLF/LF endings,
and an existing file's permission mode. New files are created with mode `0600`.
Audit older files and restrict them to `0600` when deployment requirements allow;
the library does not silently change an existing explicit mode. Replacement files
remain `0600` while secret bytes are prepared, then receive the preserved final mode
immediately before the synced rename.

Writes use a synced same-directory temporary file and atomic rename. Final-component
symlinks are rejected, and same-path mutations are serialized within one process.
Unrelated processes must coordinate their read-modify-write operations separately.
Atomic replacement creates an inode owned by the writing process, so run these helpers
under the account that should own the resulting file. If rename commits but directory
sync reports a durability error, the helper returns both the installed key and the error.

Encryption and both read formats can be benchmarked with `go test -bench=. -benchmem`.

## Runnable examples

Runnable examples for the documented workflows live under [`./examples`](./examples).

Examples are generated directly from function doc comments, and the same snippets power the README and GoDoc examples.

The example tests run each program and compare its output with the documented result.

<!-- api:embed:start -->

## <a id="api-index"></a>API Index

| Group | API | Functions |
|------:|-----------|-----------|
| **Encryption** | Package functions | [Decrypt](#decrypt) · [DecryptJSON](#decryptjson) · [Encrypt](#encrypt) · [EncryptJSON](#encryptjson) |
| **Encryption** | Cipher methods | [Cipher.Decrypt](#cipher-decrypt) · [Cipher.DecryptJSON](#cipher-decryptjson) · [Cipher.Encrypt](#cipher-encrypt) · [Cipher.EncryptJSON](#cipher-encryptjson) |
| **Key management** | Package functions | [GenerateAppKey](#generateappkey) · [GenerateKeyToEnv](#generatekeytoenv) · [GetAppKey](#getappkey) · [GetPreviousAppKeys](#getpreviousappkeys) · [New](#new) · [NewFromEnv](#newfromenv) · [NewFromKey](#newfromkey) · [ReadAppKey](#readappkey) · [RotateKeyInEnv](#rotatekeyinenv) |
| **Logging** | Cipher methods | [Cipher.Format](#cipher-format) |


## Encryption

### Package functions

#### <a id="decrypt"></a>Decrypt

```go
func Decrypt(encodedPayload string) (string, error)
```

Decrypt decrypts either supported payload format using APP_KEY and APP_PREVIOUS_KEYS.

```go
key, err := crypt.GenerateAppKey()
if err != nil {
	panic(err)
}
if err := os.Setenv("APP_KEY", key); err != nil {
	panic(err)
}
encrypted, err := crypt.Encrypt("delivery note")
if err != nil {
	panic(err)
}
note, err := crypt.Decrypt(encrypted)
if err != nil {
	panic(err)
}
fmt.Println(note)
// delivery note
```

#### <a id="decryptjson"></a>DecryptJSON

```go
func DecryptJSON(ciphertext string, dst any) error
```

DecryptJSON authenticates the ciphertext with APP_KEY or a previous key
and decodes the plaintext into dst using json.Unmarshal. Pass a non-nil pointer.

#### <a id="encrypt"></a>Encrypt

```go
func Encrypt(plaintext string) (string, error)
```

Encrypt encrypts plaintext with APP_KEY using the hex-MAC CBC envelope.
The envelope signs the base64 IV and ciphertext, encodes the MAC as lowercase hex, and includes an empty tag.

```go
key, err := crypt.GenerateAppKey()
if err != nil {
	panic(err)
}
if err := os.Setenv("APP_KEY", key); err != nil {
	panic(err)
}
encrypted, err := crypt.Encrypt("delivery note")
if err != nil {
	panic(err)
}
fmt.Println(encrypted != "")
// true
```

#### <a id="encryptjson"></a>EncryptJSON

```go
func EncryptJSON(value any) (string, error)
```

EncryptJSON encodes value with encoding/json and encrypts it with APP_KEY.
The result uses the same envelope as Encrypt.

### Cipher methods

#### <a id="cipher-decrypt"></a>Cipher.Decrypt

```go
func (c *Cipher) Decrypt(encodedPayload string) (string, error)
```

Decrypt decrypts current and historical CBC envelopes.
It authenticates with the current key first, followed by configured previous keys.

#### <a id="cipher-decryptjson"></a>Cipher.DecryptJSON

```go
func (c *Cipher) DecryptJSON(ciphertext string, dst any) error
```

DecryptJSON authenticates and decrypts the ciphertext before calling
json.Unmarshal. Pass a non-nil pointer. As with json.Unmarshal, decoding
errors may leave dst partially populated.

#### <a id="cipher-encrypt"></a>Cipher.Encrypt

```go
func (c *Cipher) Encrypt(plaintext string) (string, error)
```

Encrypt encrypts plaintext with the Cipher's current key using the hex-MAC CBC envelope.
The envelope signs the base64 IV and ciphertext, encodes the MAC as lowercase hex, and includes an empty tag.

```go
key := make([]byte, 32)
_, err := rand.Read(key)
if err != nil {
	panic(err)
}
c, err := crypt.New(key)
if err != nil {
	panic(err)
}
encrypted, err := c.Encrypt("delivery note")
if err != nil {
	panic(err)
}
fmt.Println(encrypted != "")
// true
```

#### <a id="cipher-encryptjson"></a>Cipher.EncryptJSON

```go
func (c *Cipher) EncryptJSON(value any) (string, error)
```

EncryptJSON encodes value with encoding/json and encrypts it with the current key.

```go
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
```

## Key management

### Package functions

#### <a id="generateappkey"></a>GenerateAppKey

```go
func GenerateAppKey() (string, error)
```

GenerateAppKey generates a random AES-256 key using the base64-prefixed APP_KEY syntax.

```go
key, err := crypt.GenerateAppKey()
if err != nil {
	panic(err)
}
fmt.Println(strings.HasPrefix(key, "base64:"))
// true
```

#### <a id="generatekeytoenv"></a>GenerateKeyToEnv

```go
func GenerateKeyToEnv(envPath string) (string, error)
```

GenerateKeyToEnv creates a new APP_KEY and destructively clears APP_PREVIOUS_KEYS.

This operation is a reset, not a graceful rotation. Existing ciphertext that
requires a cleared previous key becomes unreadable; use RotateKeyInEnv to retain
decryption history. New files use mode 0600, while existing file permissions are
preserved. Final-component symlinks are rejected. If the atomic rename commits but
syncing its directory fails, the installed key is returned together with the error.

```go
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
```

#### <a id="getappkey"></a>GetAppKey

```go
func GetAppKey() ([]byte, error)
```

GetAppKey retrieves the APP_KEY from the environment and parses it.

```go
key, err := crypt.GenerateAppKey()
if err != nil {
	panic(err)
}
if err := os.Setenv("APP_KEY", key); err != nil {
	panic(err)
}
raw, err := crypt.GetAppKey()
if err != nil {
	panic(err)
}
fmt.Println(len(raw))
// 32
```

#### <a id="getpreviousappkeys"></a>GetPreviousAppKeys

```go
func GetPreviousAppKeys() ([][]byte, error)
```

GetPreviousAppKeys retrieves and parses APP_PREVIOUS_KEYS from the environment.
Keys are expected to be comma-delimited and prefixed with "base64:".

```go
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
```

#### <a id="new"></a>New

```go
func New(key []byte, previousKeys ...[]byte) (*Cipher, error)
```

New constructs a Cipher with an injected current key and optional previous keys.
Keys must be 16 bytes (AES-128) or 32 bytes (AES-256). Inputs are copied.

#### <a id="newfromenv"></a>NewFromEnv

```go
func NewFromEnv() (*Cipher, error)
```

NewFromEnv constructs a Cipher from APP_KEY and APP_PREVIOUS_KEYS.

#### <a id="newfromkey"></a>NewFromKey

```go
func NewFromKey(key string, previousKeys ...string) (*Cipher, error)
```

NewFromKey accepts a base64-prefixed application key and optional previous
keys in the same format. Only the current key encrypts new values.
Use New for raw key bytes or NewFromEnv for APP_KEY and APP_PREVIOUS_KEYS.

```go
previous, err := crypt.GenerateAppKey()
if err != nil {
	panic(err)
}
writer, err := crypt.NewFromKey(previous)
if err != nil {
	panic(err)
}
note, err := writer.Encrypt("leave at reception")
if err != nil {
	panic(err)
}
current, err := crypt.GenerateAppKey()
if err != nil {
	panic(err)
}
reader, err := crypt.NewFromKey(current, previous)
if err != nil {
	panic(err)
}
plaintext, err := reader.Decrypt(note)
if err != nil {
	panic(err)
}
fmt.Println(plaintext)
// leave at reception
```

#### <a id="readappkey"></a>ReadAppKey

```go
func ReadAppKey(key string) ([]byte, error)
```

ReadAppKey parses a base64-prefixed AES-128 or AES-256 application key.

```go
key, err := crypt.GenerateAppKey()
if err != nil {
	panic(err)
}
raw, err := crypt.ReadAppKey(key)
if err != nil {
	panic(err)
}
fmt.Println(len(raw))
// 32
```

#### <a id="rotatekeyinenv"></a>RotateKeyInEnv

```go
func RotateKeyInEnv(envPath string) (string, error)
```

RotateKeyInEnv writes a new APP_KEY and prepends the old key to APP_PREVIOUS_KEYS.

Same-path calls are serialized within this process so concurrent rotations retain
every key. Atomic replacement prevents partial files, but unrelated processes must
still coordinate their read-modify-write operations with the caller. If the atomic
rename commits but syncing its directory fails, the installed key is returned with
the error so callers do not lose track of active key material.

```go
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
```

## Logging

### Cipher methods

#### <a id="cipher-format"></a>Cipher.Format

```go
func (Cipher) Format(state fmt.State, verb rune)
```

Format redacts both current and previous keys when fmt prints a Cipher or *Cipher.
<!-- api:embed:end -->

## Development

Use `make test` for the root module, `make vet` for static checks, and `make generate` to refresh generated documentation. Run `make docs-watch` to regenerate documentation as source files change. The `examples` directory is a separate Go module and can be tested from that directory when changed.
