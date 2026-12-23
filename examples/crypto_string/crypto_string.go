package main

import (
	"fmt"

	"github.com/jncss/easyaes"
)

func main() {

	key := "This is the key"
	text := "This is the text to encrypt"

	encryptedText, err := easyaes.EncryptString(key, text)
	if err != nil {
		panic(err)
	}
	fmt.Println("Encrypted text: ", encryptedText)

	decryptedText, err := easyaes.DecryptString(key, encryptedText)
	if err != nil {
		panic(err)
	}
	fmt.Println("Decrypted text: ", decryptedText)
}
