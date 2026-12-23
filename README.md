# easyaes

[![Go Reference](https://pkg.go.dev/badge/github.com/jncss/easyaes.svg)](https://pkg.go.dev/github.com/jncss/easyaes)

Easy AES encryption/decryption library for Go. Simplified interface for encrypting and decrypting strings and files using AES (Advanced Encryption Standard).

## Features

- 🛡️ Authenticated encryption with AES-256-GCM and key derivation (recommended)
- 🔒 AES-CFB encryption with 128, 192 and 256-bit keys
- 📝 String encryption/decryption
- 📁 File encryption/decryption
- 🔤 Base64 (URL-safe variant) and hexadecimal encoding
- 🎲 Optional random initialization vector (IV)
- ⚡ Simple, easy-to-use API

## Installation

```bash
go get github.com/jncss/easyaes
```

Requires Go 1.24 or later.

## Authenticated encryption (recommended)

For new data, use the `GCM` functions: they detect a wrong key or tampered data, and accept passwords of any length.

```go
encrypted, err := easyaes.EncryptStringGCM("my password", "Text to encrypt")
if err != nil {
    panic(err)
}

decrypted, err := easyaes.DecryptStringGCM("my password", encrypted)
if errors.Is(err, easyaes.ErrAuthentication) {
    // Wrong key or modified data
}
```

| Functions | Encrypted format |
|---|---|
| `EncryptStringGCM` / `DecryptStringGCM` | Base64 (URL-safe) |
| `EncryptStringGCMHex` / `DecryptStringGCMHex` | Hexadecimal |
| `EncryptFileGCM` / `DecryptFileGCM` | Base64 (URL-safe) |
| `EncryptFileGCMHex` / `DecryptFileGCMHex` | Hexadecimal |
| `EncryptGCM` / `DecryptGCM` | Binary (`[]byte`) |

They have the same parameters and return types as their counterparts without `GCM`, except `EncryptGCM` and `DecryptGCM`, which work with `[]byte`. The `UseIV` variable does not affect them.

- **Cost:** key derivation is slow on purpose (tens of milliseconds or more per call). To encrypt many small pieces of data, group them into a single call.
- **Compatibility:** data encrypted with the CFB functions cannot be decrypted with the GCM ones, or vice versa. To migrate it, decrypt it with the old function and encrypt it again with the new one.

## Basic usage (CFB)

### Encrypting and decrypting strings

```go
package main

import (
    "fmt"
    "github.com/jncss/easyaes"
)

func main() {
    key := "This is the key"
    text := "This is the text to encrypt"

    // Encrypt text
    encryptedText, err := easyaes.EncryptString(key, text)
    if err != nil {
        panic(err)
    }
    fmt.Println("Encrypted text:", encryptedText)

    // Decrypt text
    decryptedText, err := easyaes.DecryptString(key, encryptedText)
    if err != nil {
        panic(err)
    }
    fmt.Println("Decrypted text:", decryptedText)
}
```

### Encrypting and decrypting files

```go
package main

import (
    "fmt"
    "os"
    "github.com/jncss/easyaes"
)

func main() {
    key := "This is the key"

    // Encrypt file
    encryptedData, err := easyaes.EncryptFile(key, "/path/to/file.txt")
    if err != nil {
        panic(err)
    }

    // Save encrypted data
    err = os.WriteFile("./file.encrypted", []byte(*encryptedData), 0644)
    if err != nil {
        panic(err)
    }

    // Decrypt file
    decryptedData, err := easyaes.DecryptFile(key, "./file.encrypted")
    if err != nil {
        panic(err)
    }

    fmt.Println(string(*decryptedData))
}
```

## API reference

### Global variables

#### `UseIV`
```go
var UseIV = true
```
Controls whether a random initialization vector (IV) is used. Defaults to `true`.
- `true`: Uses a random IV (more secure)
- `false`: Uses an all-zero IV (deterministic, and insecure if the key is reused)

It must have the same value when encrypting and when decrypting. It is a global variable: do not change it while other goroutines are using the library.

### String encryption functions

#### `EncryptString(key, text string) (string, error)`
Encrypts a string using AES and returns the result encoded as Base64.

**Parameters:**
- `key`: Encryption key (automatically adjusted to 16, 24 or 32 bytes)
- `text`: Text to encrypt

**Returns:** Encrypted string in Base64

#### `EncryptStringB64(key, text string) (string, error)`
Equivalent to `EncryptString`. Encrypts and encodes as Base64.

#### `EncryptStringHex(key, text string) (string, error)`
Encrypts a string using AES and returns the result encoded as hexadecimal.

**Parameters:**
- `key`: Encryption key
- `text`: Text to encrypt

**Returns:** Encrypted string in hexadecimal

### String decryption functions

#### `DecryptString(key, cryptoText string) (string, error)`
Decrypts a Base64/AES encrypted string.

**Parameters:**
- `key`: Decryption key (must match the key used to encrypt)
- `cryptoText`: Encrypted text in Base64

**Returns:** Decrypted text

#### `DecryptStringB64(key, cryptoText string) (string, error)`
Equivalent to `DecryptString`. Decrypts from Base64.

#### `DecryptStringHex(key, cryptoText string) (string, error)`
Decrypts a hexadecimal/AES encrypted string.

**Parameters:**
- `key`: Decryption key
- `cryptoText`: Encrypted text in hexadecimal

**Returns:** Decrypted text

### File encryption functions

#### `EncryptFile(key, filename string) (*string, error)`
Encrypts the contents of a file and returns the result in Base64.

**Parameters:**
- `key`: Encryption key
- `filename`: Path to the file to encrypt

**Returns:** Pointer to a string with the encrypted data in Base64

#### `EncryptFileB64(key, filename string) (*string, error)`
Equivalent to `EncryptFile`.

#### `EncryptFileHex(key, filename string) (*string, error)`
Encrypts the contents of a file and returns the result in hexadecimal.

**Parameters:**
- `key`: Encryption key
- `filename`: Path to the file to encrypt

**Returns:** Pointer to a string with the encrypted data in hexadecimal

### File decryption functions

#### `DecryptFile(key, filename string) (*[]byte, error)`
Decrypts a Base64/AES encrypted file.

**Parameters:**
- `key`: Decryption key
- `filename`: Path to the encrypted file

**Returns:** Pointer to a byte slice with the decrypted data

#### `DecryptFileB64(key, filename string) (*[]byte, error)`
Equivalent to `DecryptFile`.

#### `DecryptFileHex(key, filename string) (*[]byte, error)`
Decrypts a hexadecimal/AES encrypted file.

**Parameters:**
- `key`: Decryption key
- `filename`: Path to the encrypted file

**Returns:** Pointer to a byte slice with the decrypted data

### Generic decryption function

#### `Decrypt(key, cryptoText string, b64 bool) ([]byte, error)`
Low-level function to decrypt data.

**Parameters:**
- `key`: Decryption key
- `cryptoText`: Encrypted text
- `b64`: `true` for Base64, `false` for hexadecimal

**Returns:** Decrypted byte slice

### Errors

The decryption functions return an error if the data is not validly encoded, and `ErrCiphertextTooShort` if it is too short.

The GCM functions also return `ErrAuthentication` if the key is wrong or the data has been modified, and `ErrEmptyKey` if the key is empty. The CFB functions do **not** detect a wrong key (see [Security](#security)).

## Technical details

### GCM format

`version (1 byte) | salt (16) | nonce (12) | ciphertext | tag (16)`

The AES-256 key is derived with PBKDF2-HMAC-SHA256 (600,000 iterations) and a random salt per call. The version, salt and nonce are also authenticated.

### Key adjustment (CFB)

The library automatically adjusts the given key to the appropriate size:
- Keys ≤ 16 bytes → AES-128 (16 bytes)
- Keys > 16 and ≤ 24 bytes → AES-192 (24 bytes)
- Keys > 24 bytes → AES-256 (32 bytes)

If the key is shorter than the required size, it is padded with zeros. If it is longer, it is truncated.

### CFB mode

The functions without `GCM` use AES in CFB (Cipher Feedback) mode with:
- A random 16-byte initialization vector (IV) (when `UseIV = true`)
- The IV is prepended to the encrypted data and extracted automatically during decryption

### Security

⚠️ **CFB encryption is not authenticated.** It detects neither a wrong key nor tampered data: in both cases you get incorrect data without any error. Use the `GCM` functions whenever you can.

⚠️ **In CFB mode the key is not derived.** It is padded with zeros or truncated, so a short password results in a weak key.

**Recommendations:**
- ✅ Keep `UseIV = true` for better security
- ✅ Use long, random keys
- ✅ Do not reuse the same key for different purposes
- ✅ Store keys securely (environment variables, secret managers, etc.)
- ⚠️ Do not include keys in source code

## Examples

See the `examples/` directory for complete examples:
- [`examples/crypto_string/`](examples/crypto_string/crypto_string.go) - String encryption
- [`examples/crypto_file/`](examples/crypto_file/crypto_file.go) - File encryption

## Credits

Based on [this gist](https://gist.github.com/manishtpatel/8222606) by manishtpatel.

## License

Distributed under the [MIT](LICENSE) license.
