package easyaes

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var testKeys = []string{
	"",
	"short key",
	"exactly 16 bytes",
	"a key of twenty bytes",
	"a key that is longer than thirty-two bytes",
}

var testTexts = []string{
	"",
	"hello",
	"exactly 16 bytes",
	"Text amb accents i emojis: àéíòú ç 🔒",
	strings.Repeat("long text ", 1000),
}

func setUseIV(t *testing.T, v bool) {
	t.Helper()
	old := UseIV
	UseIV = v
	t.Cleanup(func() { UseIV = old })
}

func TestStringRoundTrip(t *testing.T) {
	type fn func(string, string) (string, error)
	codecs := []struct {
		name     string
		enc, dec fn
	}{
		{"default", EncryptString, DecryptString},
		{"b64", EncryptStringB64, DecryptStringB64},
		{"hex", EncryptStringHex, DecryptStringHex},
	}

	for _, useIV := range []bool{true, false} {
		setUseIV(t, useIV)
		for _, c := range codecs {
			for _, key := range testKeys {
				for _, text := range testTexts {
					encrypted, err := c.enc(key, text)
					if err != nil {
						t.Fatalf("%s UseIV=%v key=%q: encrypt: %v", c.name, useIV, key, err)
					}
					got, err := c.dec(key, encrypted)
					if err != nil {
						t.Fatalf("%s UseIV=%v key=%q: decrypt: %v", c.name, useIV, key, err)
					}
					if got != text {
						t.Errorf("%s UseIV=%v key=%q: got %q, want %q", c.name, useIV, key, got, text)
					}
				}
			}
		}
	}
}

func TestFileRoundTrip(t *testing.T) {
	codecs := []struct {
		name string
		enc  func(string, string) (*string, error)
		dec  func(string, string) (*[]byte, error)
	}{
		{"default", EncryptFile, DecryptFile},
		{"b64", EncryptFileB64, DecryptFileB64},
		{"hex", EncryptFileHex, DecryptFileHex},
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
		// Editors usually append a newline: it must not prevent decryption.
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
	}
}

// Generated with v1.0.0.
const (
	v100B64 = "ljLyj7x1HdbzPLWqExz2i6aKCsbLlr-W0i6jExyN2Qp_2UtXvruvTHaQGg=="
	v100Hex = "4b9ad49a3eb60bf229328c407bde525e50f8921bd26da61af0d0b0a609ca1e93e632d3bd40fa74d10f0b5c"
)

// Data encrypted with v1.0.0 must remain readable.
func TestDecryptV100(t *testing.T) {
	got, err := DecryptString("This is the key", v100B64)
	if err != nil || got != "This is the text to encrypt" {
		t.Errorf("b64: got %q, %v", got, err)
	}
	got, err = DecryptStringHex("This is the key", v100Hex)
	if err != nil || got != "This is the text to encrypt" {
		t.Errorf("hex: got %q, %v", got, err)
	}
}

func TestRandomIV(t *testing.T) {
	for _, useIV := range []bool{true, false} {
		setUseIV(t, useIV)
		a, errA := EncryptString("key", "text")
		b, errB := EncryptString("key", "text")
		if errA != nil || errB != nil {
			t.Fatal(errA, errB)
		}
		if (a == b) == useIV {
			t.Errorf("UseIV=%v: equal outputs = %v", useIV, a == b)
		}
	}
}

func TestDecryptErrors(t *testing.T) {
	for _, in := range []string{"", "YWJj"} {
		if _, err := DecryptString("key", in); !errors.Is(err, ErrCiphertextTooShort) {
			t.Errorf("DecryptString(%q): got %v, want ErrCiphertextTooShort", in, err)
		}
	}

	valid, err := EncryptString("key", "some longer text to corrupt")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DecryptString("key", valid[:30]+"!"+valid[31:]); err == nil {
		t.Errorf("corrupted base64: got %q and no error", got)
	}
	if got, err := DecryptStringHex("key", strings.Repeat("00", 20)+"zz"); err == nil {
		t.Errorf("corrupted hex: got %q and no error", got)
	}
}

func TestFileErrors(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	if got, err := EncryptFile("key", missing); got != nil || !os.IsNotExist(err) {
		t.Errorf("EncryptFile: got %v, %v", got, err)
	}
	if got, err := DecryptFile("key", missing); got != nil || !os.IsNotExist(err) {
		t.Errorf("DecryptFile: got %v, %v", got, err)
	}

	invalid := filepath.Join(t.TempDir(), "invalid")
	if err := os.WriteFile(invalid, []byte("not encrypted!"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := DecryptFile("key", invalid); got != nil || err == nil {
		t.Errorf("DecryptFile invalid: got %v, %v", got, err)
	}
	if got, err := DecryptFileHex("key", invalid); got != nil || err == nil {
		t.Errorf("DecryptFileHex invalid: got %v, %v", got, err)
	}
}
