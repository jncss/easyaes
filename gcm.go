package easyaes

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Format of the data returned by EncryptGCM:
//
//	version (1 byte) | salt (16 bytes) | nonce (12 bytes) | ciphertext | tag (16 bytes)
//
// The AES-256 key is PBKDF2-HMAC-SHA256(key, salt, gcmIterations). Everything
// before the ciphertext is authenticated as additional data. Changing any of
// these parameters requires a new version number.
const (
	gcmVersion    = 1
	gcmSaltSize   = 16
	gcmNonceSize  = 12
	gcmTagSize    = 16
	gcmKeySize    = 32
	gcmIterations = 600000

	gcmHeaderSize = 1 + gcmSaltSize + gcmNonceSize
)

var (
	// ErrAuthentication is returned by the GCM functions when the key is wrong
	// or the encrypted data has been modified.
	ErrAuthentication = errors.New("easyaes: wrong key or modified data")

	// ErrEmptyKey is returned by the GCM functions when the key is empty.
	ErrEmptyKey = errors.New("easyaes: empty key")
)

func newGCM(key string, salt []byte) (cipher.AEAD, error) {
	if key == "" {
		return nil, ErrEmptyKey
	}

	k, err := pbkdf2.Key(sha256.New, key, salt, gcmIterations, gcmKeySize)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}

	return cipher.NewGCM(block)
}

// EncryptGCM encrypts and authenticates data with AES-256-GCM and returns the
// result in binary form. It must be decrypted with DecryptGCM.
//
// The AES key is derived from key with PBKDF2 and a random salt, so key can be
// a password of any length, but not empty. The derivation is slow on purpose
// (tens of milliseconds or more per call). UseIV has no effect.
func EncryptGCM(key string, data []byte) ([]byte, error) {
	out := make([]byte, gcmHeaderSize, gcmHeaderSize+len(data)+gcmTagSize)
	out[0] = gcmVersion
	if _, err := rand.Read(out[1:]); err != nil {
		return nil, err
	}

	aead, err := newGCM(key, out[1:1+gcmSaltSize])
	if err != nil {
		return nil, err
	}

	return aead.Seal(out, out[1+gcmSaltSize:], data, out), nil
}

// DecryptGCM decrypts data encrypted with EncryptGCM. It returns
// ErrAuthentication, and no data, if the key is wrong or the data has been
// modified.
func DecryptGCM(key string, data []byte) ([]byte, error) {
	if len(data) < gcmHeaderSize+gcmTagSize {
		return nil, ErrCiphertextTooShort
	}
	if data[0] != gcmVersion {
		return nil, fmt.Errorf("easyaes: unsupported GCM format version %d", data[0])
	}

	header := data[:gcmHeaderSize]
	aead, err := newGCM(key, header[1:1+gcmSaltSize])
	if err != nil {
		return nil, err
	}

	decrypted, err := aead.Open(nil, header[1+gcmSaltSize:], data[gcmHeaderSize:], header)
	if err != nil {
		return nil, ErrAuthentication
	}

	return decrypted, nil
}

// EncryptStringGCM encrypts text like EncryptGCM and encodes the result as
// URL-safe Base64.
func EncryptStringGCM(key string, text string) (string, error) {
	encrypted, err := EncryptGCM(key, []byte(text))
	if err != nil {
		return "", err
	}

	return base64.URLEncoding.EncodeToString(encrypted), nil
}

// EncryptStringGCMHex encrypts text like EncryptGCM and encodes the result as
// hexadecimal.
func EncryptStringGCMHex(key string, text string) (string, error) {
	encrypted, err := EncryptGCM(key, []byte(text))
	if err != nil {
		return "", err
	}

	return hex.EncodeToString(encrypted), nil
}

// DecryptStringGCM decrypts the result of EncryptStringGCM. Errors are those of
// DecryptGCM, plus invalid Base64.
func DecryptStringGCM(key string, cryptoText string) (string, error) {
	data, err := base64.URLEncoding.DecodeString(strings.TrimSpace(cryptoText))
	if err != nil {
		return "", fmt.Errorf("easyaes: invalid encoding: %w", err)
	}

	decrypted, err := DecryptGCM(key, data)
	return string(decrypted), err
}

// DecryptStringGCMHex decrypts the result of EncryptStringGCMHex. Errors are
// those of DecryptGCM, plus invalid hexadecimal.
func DecryptStringGCMHex(key string, cryptoText string) (string, error) {
	data, err := hex.DecodeString(strings.TrimSpace(cryptoText))
	if err != nil {
		return "", fmt.Errorf("easyaes: invalid encoding: %w", err)
	}

	decrypted, err := DecryptGCM(key, data)
	return string(decrypted), err
}

// EncryptFileGCM encrypts the content of a file like EncryptStringGCM.
func EncryptFileGCM(key string, filename string) (*string, error) {
	return encryptFileGCM(key, filename, EncryptStringGCM)
}

// EncryptFileGCMHex encrypts the content of a file like EncryptStringGCMHex.
func EncryptFileGCMHex(key string, filename string) (*string, error) {
	return encryptFileGCM(key, filename, EncryptStringGCMHex)
}

// DecryptFileGCM decrypts a file containing the result of EncryptFileGCM.
func DecryptFileGCM(key string, filename string) (*[]byte, error) {
	return decryptFileGCM(key, filename, DecryptStringGCM)
}

// DecryptFileGCMHex decrypts a file containing the result of EncryptFileGCMHex.
func DecryptFileGCMHex(key string, filename string) (*[]byte, error) {
	return decryptFileGCM(key, filename, DecryptStringGCMHex)
}

func encryptFileGCM(key, filename string, encrypt func(key, text string) (string, error)) (*string, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}

	encrypted, err := encrypt(key, string(data))
	if err != nil {
		return nil, err
	}

	return &encrypted, nil
}

func decryptFileGCM(key, filename string, decrypt func(key, cryptoText string) (string, error)) (*[]byte, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}

	text, err := decrypt(key, string(data))
	if err != nil {
		return nil, err
	}

	decrypted := []byte(text)
	return &decrypted, nil
}
