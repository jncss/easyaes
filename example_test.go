package easyaes_test

import (
	"errors"
	"fmt"

	"github.com/jncss/easyaes"
)

func Example() {
	key := "This is the key"

	encrypted, err := easyaes.EncryptString(key, "This is the text to encrypt")
	if err != nil {
		panic(err)
	}

	decrypted, err := easyaes.DecryptString(key, encrypted)
	if err != nil {
		panic(err)
	}

	fmt.Println(decrypted)
	// Output: This is the text to encrypt
}

func ExampleEncryptStringGCM() {
	encrypted, err := easyaes.EncryptStringGCM("my password", "This is the text to encrypt")
	if err != nil {
		panic(err)
	}

	decrypted, err := easyaes.DecryptStringGCM("my password", encrypted)
	fmt.Println(decrypted, err)

	_, err = easyaes.DecryptStringGCM("wrong password", encrypted)
	fmt.Println(errors.Is(err, easyaes.ErrAuthentication))
	// Output:
	// This is the text to encrypt <nil>
	// true
}
