<p align="center">
  <img src="https://raw.githubusercontent.com/goforj/crypt/main/docs/images/logo.png" width="300" alt="crypt logo">
</p>

<p align="center">
    Encrypt strings, bytes, and typed values in Go with authenticated AES-CBC and key rotation.
</p>

<p align="center">
    <a href="https://pkg.go.dev/goforj.dev/crypt/v2"><img src="https://pkg.go.dev/badge/goforj.dev/crypt/v2.svg" alt="Go Reference"></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
    <a href="https://github.com/goforj/crypt/actions"><img src="https://github.com/goforj/crypt/actions/workflows/test.yml/badge.svg" alt="Go Test"></a>
    <a href="https://golang.org"><img src="https://img.shields.io/badge/go-1.27+-blue?logo=go" alt="Go version"></a>
    <!-- goforj:release-badges:start -->
<img src="https://img.shields.io/github/v/tag/goforj/crypt?label=version&sort=semver" alt="Latest tag">
  <a href="https://github.com/goforj/crypt/releases"><img src="https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2Fgoforj%2Fcrypt%2Frelease-badges%2Frelease.json&amp;query=%24.count&amp;label=releases&amp;color=blue" alt="Published GitHub release count"></a>
<!-- goforj:release-badges:end -->
    <a href="https://codecov.io/gh/goforj/crypt" ><img src="https://codecov.io/github/goforj/crypt/graph/badge.svg?token=Z8NM86Q50C"/></a>

</p>

<!-- goforj:navigation:start -->
<p align="center">
  <a href="#quickstart">Quick Start</a> ·
  <a href="#upgrade-from-v1">Upgrade</a> ·
  <a href="#security-and-error-handling">Security</a> ·
  <a href="#runnable-examples">Examples</a> ·
  <a href="#api-index">API</a>
</p>
<!-- goforj:navigation:end -->

## Install

Version 2 requires Go 1.27 for generic methods. Projects on older Go versions can keep using [v1.4](https://github.com/goforj/crypt/tree/v1.4.0).

```sh
go get goforj.dev/crypt/v2
```

## Quickstart

Import `goforj.dev/crypt/v2`. If your application sets `APP_KEY`, pass a value to `Encrypt` and specify the type you want back in `Decrypt[T]`.

```go
type Preferences struct {
	Delivery string `json:"delivery"`
}

encrypted, err := crypt.Encrypt(Preferences{Delivery: "pickup"})
if err != nil {
	return err
}

prefs, err := crypt.Decrypt[Preferences](encrypted)
if err != nil {
	return err
}
fmt.Println(prefs.Delivery)
// pickup
```

For a new application, generate a key once with `crypt.GenerateKey()`. Store it in your secret manager and load the same key on every restart. The package reads the process environment. Load any `.env` file before calling it.

### Choose a type

| Value passed to `Encrypt` | Read it with | Plaintext format |
| --- | --- | --- |
| `"pickup"` | `crypt.Decrypt[string](token)` | Original text |
| `[]byte{0, 1, 255}` | `crypt.Decrypt[[]byte](token)` | Original bytes |
| `Preferences{Delivery: "pickup"}` | `crypt.Decrypt[Preferences](token)` | JSON object |
| `[]int{1, 2}` | `crypt.Decrypt[[]int](token)` | JSON array |

Only the built-in `string` and `[]byte` types and their aliases bypass JSON. All other types follow `encoding/json`, including defined types, pointers, and values with custom codecs. For example, `type Label string` uses JSON quotes. A nil `[]byte` and an empty `[]byte` both produce empty plaintext.

The ciphertext carries no Go type. Choose the expected type from your application schema. `Decrypt[string]` and `Decrypt[[]byte]` always return the raw plaintext, even when it looks like JSON. On any error, `Decrypt[T]` returns the zero value of `T`.

### Reuse a cipher

Call `crypt.FromEnv()` at startup to validate the environment once. If your keys come from another source, pass them directly to `crypt.New`. You can share a cipher across goroutines.

```go
c, err := crypt.New(current, previous)
if err != nil {
	return err
}

encrypted, err := c.Encrypt("delivery note")
if err != nil {
	return err
}
note, err := c.Decrypt[string](encrypted)
if err != nil {
	return err
}
fmt.Println(note)
// delivery note
```

## Key format & rotation

`New` accepts either `base64:` strings or raw key bytes. Use the same type for all arguments. A decoded key must be 16 or 32 bytes. `GenerateKey` returns a fresh 32-byte key encoded as a `base64:` string.

Set `APP_KEY` to the current key. Put older keys in `APP_PREVIOUS_KEYS` as a comma-separated list. Package functions read the environment on each call. Rebuild long-lived ciphers after changing the configuration.

Only the current key encrypts new data. Decryption tries the current key first and then each previous key. Keep old keys until the values that depend on them expire or you encrypt them again.

## Upgrade from v1

Change the import to `goforj.dev/crypt/v2`. Existing keys and ciphertext remain usable. Test representative stored values before switching writers.

| v1 | v2 |
| --- | --- |
| `crypt.Decrypt(token)` | `crypt.Decrypt[string](token)` |
| `crypt.EncryptJSON(prefs)` | `crypt.Encrypt(prefs)` for a struct or map |
| `crypt.DecryptJSON(token, &prefs)` | `prefs, err := crypt.Decrypt[Preferences](token)` |
| `crypt.NewFromKey(key)` or `crypt.New(raw)` | `crypt.New(key)` or `crypt.New(raw)` |
| `crypt.NewFromEnv()` | `crypt.FromEnv()` |
| `crypt.GenerateAppKey()` | `crypt.GenerateKey()` |
| `crypt.GenerateKeyToEnv(path)` | `envfile.Reset(path)` |
| `crypt.RotateKeyInEnv(path)` | `envfile.Rotate(path)` |

**Check top-level strings and byte slices written with v1 `EncryptJSON`.** Those values contain JSON quotes or base64 encoding. Use a defined type to preserve that representation on reads and writes. Fields inside structs already follow JSON rules.

```go
type JSONString string
type JSONBytes []byte
```

For example, `crypt.Decrypt[JSONString](token)` decodes a JSON string. Use `crypt.Encrypt(JSONString(note))` while older readers still expect that encoding.

`FromEnv` and `New` handle key parsing internally. They replace the setup work previously done with `GetAppKey`, `GetPreviousAppKeys`, and `ReadAppKey`. The historical `EncryptedPayload` struct is now private to compatibility tests. Store the returned ciphertext string intact.

Generic methods cannot implement an interface method. If a repository needs a decoder callback, pass a concrete method value such as `c.Decrypt[Preferences]` with the signature `func(string) (Preferences, error)`.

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

Readers that only understand the original MAC encoding cannot read new writes. Upgrade those readers before switching writers.

## Security and error handling

- A fresh cryptographic IV is generated for every write. Payloads are authenticated before CBC decryption or padding inspection.
- `ErrInvalidKey`, `ErrInvalidPayload`, and `ErrAuthentication` support `errors.Is`. Their messages omit keys, plaintext, and ciphertext.
- Decryption authenticates the payload before decoding. For JSON failures, use `errors.As` to inspect the cause. Avoid logging unwrapped errors because custom codecs can include private data.
- The library deliberately imposes no arbitrary payload-size cap. Encryption buffers the payload in memory, so callers should apply limits appropriate to their trust boundary.
- Formatting a `Cipher` or `*Cipher` with `fmt` prints `crypt.Cipher[redacted]`. Avoid dumping structs that contain secrets. Tools that inspect fields directly can bypass formatting methods.
- Treat `APP_KEY` and `APP_PREVIOUS_KEYS` as secrets. Do not log them, embed them in source, or remove a previous key while live ciphertext still depends on it.

## Mutating `.env` files

Import `goforj.dev/crypt/v2/envfile` for local file operations. Reload the environment after changing the file.

> **Warning:** `envfile.Reset` is a destructive reset. It replaces `APP_KEY` and
> removes every active `APP_PREVIOUS_KEYS` assignment. Existing ciphertext may become
> permanently unreadable. Use `envfile.Rotate` when retaining decryption history.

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

Run `go run ./cipher_encrypt/main.go` from [the examples module](./examples) to try typed encryption with a temporary key.

Examples are generated directly from function doc comments, and the same snippets power the README and GoDoc examples.

The example tests run each program and compare its output with the documented result.

<!-- api:embed:start -->

## <a id="api-index"></a>API Index

| Group | API | Functions |
|------:|-----------|-----------|
| **Encryption** | Package functions | [Decrypt](#decrypt) · [Encrypt](#encrypt) |
| **Encryption** | Cipher methods | [Cipher.Decrypt](#cipher-decrypt) · [Cipher.Encrypt](#cipher-encrypt) |
| **Key management** | Package functions | [FromEnv](#fromenv) · [GenerateKey](#generatekey) · [New](#new) |
| **Logging** | Cipher methods | [Cipher.Format](#cipher-format) |


## Encryption

### Package functions

#### <a id="decrypt"></a>Decrypt

```go
func Decrypt[T any](ciphertext string) (T, error)
```

Decrypt authenticates with APP_KEY or a previous key and returns the requested type.
Use string or []byte for the raw plaintext. Other types use json.Unmarshal.
On failure the result is the zero value of T.

```go
key, err := crypt.GenerateKey()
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
note, err := crypt.Decrypt[string](encrypted)
if err != nil {
	panic(err)
}
fmt.Println(note)
// delivery note
```

#### <a id="encrypt"></a>Encrypt

```go
func Encrypt(value any) (string, error)
```

Encrypt uses APP_KEY to encrypt a string, a byte slice, or a JSON value.
Built-in strings and byte slices are stored verbatim. Other types, including
defined types, use encoding/json.

```go
key, err := crypt.GenerateKey()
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

### Cipher methods

#### <a id="cipher-decrypt"></a>Cipher.Decrypt

```go
func (c *Cipher) Decrypt[T any](ciphertext string) (T, error)
```

Decrypt authenticates before decoding. On failure it discards any partial result.

#### <a id="cipher-encrypt"></a>Cipher.Encrypt

```go
func (c *Cipher) Encrypt(value any) (string, error)
```

Encrypt writes the same format as the package function using this cipher's current key.

```go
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
```

## Key management

### Package functions

#### <a id="fromenv"></a>FromEnv

```go
func FromEnv() (*Cipher, error)
```

FromEnv captures APP_KEY and APP_PREVIOUS_KEYS for reuse across goroutines.

#### <a id="generatekey"></a>GenerateKey

```go
func GenerateKey() (string, error)
```

GenerateKey returns a random AES-256 key in the base64-prefixed application format.

```go
key, err := crypt.GenerateKey()
if err != nil {
	panic(err)
}
fmt.Println(strings.HasPrefix(key, "base64:"))
// true
```

#### <a id="new"></a>New

```go
func New[K ~string | ~[]byte](key K, previous ...K) (*Cipher, error)
```

New accepts base64-prefixed strings or raw AES key bytes. Supply all keys
in the same form. Only the first key encrypts new values.

```go
previous, err := crypt.GenerateKey()
if err != nil {
	panic(err)
}
writer, err := crypt.New(previous)
if err != nil {
	panic(err)
}
note, err := writer.Encrypt("leave at reception")
if err != nil {
	panic(err)
}
current, err := crypt.GenerateKey()
if err != nil {
	panic(err)
}
reader, err := crypt.New(current, previous)
if err != nil {
	panic(err)
}
plaintext, err := reader.Decrypt[string](note)
if err != nil {
	panic(err)
}
fmt.Println(plaintext)
// leave at reception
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
