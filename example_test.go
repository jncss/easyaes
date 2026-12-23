package easyaes_test

import (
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
