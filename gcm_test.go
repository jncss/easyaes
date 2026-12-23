package easyaes

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Generated with an independent implementation (Node.js crypto), to make sure
// that the format is the documented one and does not change.
const gcmVector = "01000102030405060708090a0b0c0d0e0f6465666768696a6b6c6d6e6fbab5b477f5f8d0629b74cdd223a8589b1c160cdf8138c4c3ed402be8e6ac7588c35898c1c5bb95f83c91df"

func TestGCMVector(t *testing.T) {
	t.Parallel()
	got, err := DecryptStringGCMHex("This is the key", gcmVector)
	if err != nil || got != "This is the text to encrypt" {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestGCMStringRoundTrip(t *testing.T) {
	t.Parallel()
	codecs := []struct {
		name     string
		enc, dec func(string, string) (string, error)
	}{
		{"b64", EncryptStringGCM, DecryptStringGCM},
		{"hex", EncryptStringGCMHex, DecryptStringGCMHex},
	}

	for _, c := range codecs {
		for _, text := range testTexts {
			t.Run(fmt.Sprintf("%s/%d", c.name, len(text)), func(t *testing.T) {
				t.Parallel()
				encrypted, err := c.enc("a password", text)
				if err != nil {
					t.Fatalf("encrypt: %v", err)
				}
				got, err := c.dec("a password", encrypted)
				if err != nil {
					t.Fatalf("decrypt: %v", err)
				}
				if got != text {
					t.Errorf("got %q, want %q", got, text)
				}
			})
		}
	}
}

func TestGCMFileRoundTrip(t *testing.T) {
	t.Parallel()
	codecs := []struct {
		name string
		enc  func(string, string) (*string, error)
		dec  func(string, string) (*[]byte, error)
	}{
		{"b64", EncryptFileGCM, DecryptFileGCM},
		{"hex", EncryptFileGCMHex, DecryptFileGCMHex},
	}

	const text = "file content\x00\xff\n"
	dir := t.TempDir()
	plain := filepath.Join(dir, "plain")
	if err := os.WriteFile(plain, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}

	for _, c := range codecs {
		encrypted, err := c.enc("key", plain)
		if err != nil {
			t.Fatalf("%s: encrypt: %v", c.name, err)
		}
		file := filepath.Join(dir, c.name)
		if err := os.WriteFile(file, []byte(*encrypted+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		got, err := c.dec("key", file)
		if err != nil {
			t.Fatalf("%s: decrypt: %v", c.name, err)
		}
		if string(*got) != text {
			t.Errorf("%s: got %q, want %q", c.name, *got, text)
		}
		if got, err := c.dec("wrong", file); got != nil || !errors.Is(err, ErrAuthentication) {
			t.Errorf("%s: wrong key: got %v, %v", c.name, got, err)
		}
		missing := filepath.Join(dir, "missing")
		if got, err := c.enc("key", missing); got != nil || !os.IsNotExist(err) {
			t.Errorf("%s: encrypt missing file: got %v, %v", c.name, got, err)
		}
		if got, err := c.dec("key", missing); got != nil || !os.IsNotExist(err) {
			t.Errorf("%s: decrypt missing file: got %v, %v", c.name, got, err)
		}
	}
}

func TestGCMRandomized(t *testing.T) {
	t.Parallel()
	a, errA := EncryptGCM("key", []byte("text"))
	b, errB := EncryptGCM("key", []byte("text"))
	if errA != nil || errB != nil {
		t.Fatal(errA, errB)
	}
	saltA, saltB := a[1:1+gcmSaltSize], b[1:1+gcmSaltSize]
	nonceA, nonceB := a[1+gcmSaltSize:gcmHeaderSize], b[1+gcmSaltSize:gcmHeaderSize]
	if bytes.Equal(saltA, saltB) || bytes.Equal(nonceA, nonceB) {
		t.Error("salt or nonce reused")
	}
}

func TestGCMDetectsChanges(t *testing.T) {
	t.Parallel()
	encrypted, err := EncryptGCM("key", []byte("some text"))
	if err != nil {
		t.Fatal(err)
	}

	check := func(name, key string, data []byte) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got, err := DecryptGCM(key, data); got != nil || !errors.Is(err, ErrAuthentication) {
				t.Errorf("got %q, %v", got, err)
			}
		})
	}

	check("wrong key", "wrong", encrypted)
	check("truncated", "key", encrypted[:len(encrypted)-1])
	for name, i := range map[string]int{
		"salt":       1,
		"nonce":      1 + gcmSaltSize,
		"ciphertext": gcmHeaderSize,
		"tag":        len(encrypted) - 1,
	} {
		modified := bytes.Clone(encrypted)
		modified[i] ^= 1
		check(name, "key", modified)
	}
}

func TestGCMInvalidInput(t *testing.T) {
	t.Parallel()
	if _, err := EncryptGCM("", []byte("text")); !errors.Is(err, ErrEmptyKey) {
		t.Errorf("encrypt with empty key: got %v", err)
	}
	if _, err := DecryptStringGCMHex("", gcmVector); !errors.Is(err, ErrEmptyKey) {
		t.Errorf("decrypt with empty key: got %v", err)
	}
	if _, err := DecryptGCM("key", make([]byte, gcmHeaderSize+gcmTagSize-1)); !errors.Is(err, ErrCiphertextTooShort) {
		t.Errorf("too short: got %v", err)
	}
	if _, err := DecryptStringGCMHex("This is the key", "02"+gcmVector[2:]); err == nil || !strings.Contains(err.Error(), "version 2") {
		t.Errorf("unknown version: got %v", err)
	}
	if _, err := DecryptStringGCM("key", "not base64!"); err == nil {
		t.Error("invalid base64: no error")
	}
	if _, err := DecryptStringGCMHex("key", "zz"); err == nil {
		t.Error("invalid hex: no error")
	}
}
