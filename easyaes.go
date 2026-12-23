// Based on https://gist.github.com/manishtpatel/8222606

// Package easyaes provides a simple interface to encrypt and decrypt strings
// and files with AES, encoded as URL-safe Base64 or hexadecimal.
//
// Use the functions with GCM in their name, such as [EncryptStringGCM], for new
// data. They use AES-256-GCM, which detects wrong keys and modified data, and
// derive the AES key from the given key with PBKDF2, so it can be a password.
//
// The other functions use AES in CFB mode and are kept for compatibility. Their
// encryption is not authenticated: decrypting with a wrong key, or decrypting
// data that has been tampered with, returns garbage instead of an error. Their
// keys are zero-padded or truncated to 16, 24 or 32 bytes without derivation.
//
// Data encrypted in one mode cannot be decrypted with the functions of the other.
package easyaes

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// ErrCiphertextTooShort is returned when the encrypted data is too short to
// be valid.
var ErrCiphertextTooShort = errors.New("easyaes: ciphertext too short")

func adjustKey(key string) []byte {
	var k []byte

	if len(key) <= 16 {
		k = make([]byte, 16)
	} else if len(key) <= 24 {
		k = make([]byte, 24)
	} else {
		k = make([]byte, 32)
	}

	copy(k, []byte(key))

	return k
}

// UseIV controls whether a random initialization vector is generated and
// prepended to the encrypted data. It must have the same value when encrypting
// and when decrypting. Setting it to false makes the encryption deterministic
// and insecure when a key is used more than once. It only affects the functions
// that use CFB mode.
//
// It is a package-wide setting: do not change it while other goroutines are
// using the package.
var UseIV = true

// encrypt encrypts using AES
func encrypt(key string, data []byte, b64 bool) (string, error) {
	k := adjustKey(key)

	block, err := aes.NewCipher(k)
	if err != nil {
		return "", err
	}

	var cipheredData []byte
	if UseIV {
		cipheredData = make([]byte, aes.BlockSize+len(data))
		iv := cipheredData[:aes.BlockSize]
		if _, err = io.ReadFull(rand.Reader, iv); err != nil {
			return "", err
		}

		stream := cipher.NewCFBEncrypter(block, iv)
		stream.XORKeyStream(cipheredData[aes.BlockSize:], data)

	} else {
		cipheredData = make([]byte, len(data))
		iv := make([]byte, aes.BlockSize)
		stream := cipher.NewCFBEncrypter(block, iv)
		stream.XORKeyStream(cipheredData, data)
	}

	if b64 {
		return base64.URLEncoding.EncodeToString(cipheredData), nil
	}

	return hex.EncodeToString(cipheredData), nil
}

// EncryptString encrypts string to AES/Base64 string
func EncryptString(key string, text string) (string, error) {
	return encrypt(key, []byte(text), true)
}

// EncryptStringB64 encrypts string to AES/Base64 string
func EncryptStringB64(key string, text string) (string, error) {
	return encrypt(key, []byte(text), true)
}

// EncryptStringHex encrypts string to AES/Hex string
func EncryptStringHex(key string, text string) (string, error) {
	return encrypt(key, []byte(text), false)
}

// EncryptFile encrypts file to AES/Base64 string
func EncryptFile(key string, filename string) (*string, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}

	encrypted, err := encrypt(key, data, true)
	if err != nil {
		return nil, err
	}

	return &encrypted, nil
}

// EncryptFileB64 encrypts file to AES/Base64 string
func EncryptFileB64(key string, filename string) (*string, error) {
	return EncryptFile(key, filename)
}

// EncryptFileHex encrypts file to AES/Hex string
func EncryptFileHex(key string, filename string) (*string, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}

	encrypted, err := encrypt(key, data, false)
	if err != nil {
		return nil, err
	}

	return &encrypted, nil
}

// Decrypt decrypts cryptoText, encoded as URL-safe Base64 if b64 is true or as
// hexadecimal otherwise. Surrounding white space is ignored.
func Decrypt(key string, cryptoText string, b64 bool) ([]byte, error) {
	var ciphertext []byte
	var err error

	cryptoText = strings.TrimSpace(cryptoText)
	if b64 {
		ciphertext, err = base64.URLEncoding.DecodeString(cryptoText)
	} else {
		ciphertext, err = hex.DecodeString(cryptoText)
	}
	if err != nil {
		return nil, fmt.Errorf("easyaes: invalid encoding: %w", err)
	}

	k := adjustKey(key)

	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}

	var iv []byte
	if UseIV {
		if len(ciphertext) < aes.BlockSize {
			return nil, ErrCiphertextTooShort
		}
		iv = ciphertext[:aes.BlockSize]
		ciphertext = ciphertext[aes.BlockSize:]
	} else {
		iv = make([]byte, aes.BlockSize)
	}

	stream := cipher.NewCFBDecrypter(block, iv)

	// XORKeyStream can work in-place if the two arguments are the same.
	stream.XORKeyStream(ciphertext, ciphertext)

	return ciphertext, nil
}

// DecryptString decrypts from Base64/AES to decrypted string
func DecryptString(key string, cryptoText string) (string, error) {
	decryptedData, err := Decrypt(key, cryptoText, true)
	return string(decryptedData), err
}

// DecryptStringB64 decrypts from Base64/AES to decrypted string
func DecryptStringB64(key string, cryptoText string) (string, error) {
	decryptedData, err := Decrypt(key, cryptoText, true)
	return string(decryptedData), err
}

// DecryptStringHex decrypts from Hex/AES to decrypted string
func DecryptStringHex(key string, cryptoText string) (string, error) {
	decryptedData, err := Decrypt(key, cryptoText, false)
	return string(decryptedData), err
}

// DecryptFile decrypts from Base64/AES file to decrypted byte array
func DecryptFile(key string, filename string) (*[]byte, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}

	decrypted, err := Decrypt(key, string(data), true)
	if err != nil {
		return nil, err
	}

	return &decrypted, nil
}

// DecryptFileB64 decrypts from Base64/AES file to decrypted byte array
func DecryptFileB64(key string, filename string) (*[]byte, error) {
	return DecryptFile(key, filename)
}

// DecryptFileHex decrypts from Hex/AES file to decrypted byte array
func DecryptFileHex(key string, filename string) (*[]byte, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}

	decrypted, err := Decrypt(key, string(data), false)
	if err != nil {
		return nil, err
	}

	return &decrypted, nil
}
