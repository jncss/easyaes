# easyaes

[![Go Reference](https://pkg.go.dev/badge/github.com/jncss/easyaes.svg)](https://pkg.go.dev/github.com/jncss/easyaes)

Easy AES encryption/decryption library for Go. Simplified interface for encrypting and decrypting strings and files using AES (Advanced Encryption Standard).

## Característiques

- 🔒 Xifratge AES amb suport per claus de 128, 192 i 256 bits
- 📝 Xifratge/desxifratge de strings
- 📁 Xifratge/desxifratge de fitxers
- 🔤 Suport per codificació Base64 (variant URL-safe) i Hexadecimal
- 🎲 Vector d'inicialització aleatori (IV) opcional
- ⚡ API simple i fàcil d'utilitzar

## Instal·lació

```bash
go get github.com/jncss/easyaes
```

## Ús bàsic

### Xifratge i desxifratge de strings

```go
package main

import (
    "fmt"
    "github.com/jncss/easyaes"
)

func main() {
    key := "This is the key"
    text := "This is the text to encrypt"

    // Xifrar text
    encryptedText, err := easyaes.EncryptString(key, text)
    if err != nil {
        panic(err)
    }
    fmt.Println("Text xifrat:", encryptedText)

    // Desxifrar text
    decryptedText, err := easyaes.DecryptString(key, encryptedText)
    if err != nil {
        panic(err)
    }
    fmt.Println("Text desxifrat:", decryptedText)
}
```

### Xifratge i desxifratge de fitxers

```go
package main

import (
    "fmt"
    "os"
    "github.com/jncss/easyaes"
)

func main() {
    key := "This is the key"

    // Xifrar fitxer
    encryptedData, err := easyaes.EncryptFile(key, "/path/to/file.txt")
    if err != nil {
        panic(err)
    }

    // Guardar dades xifrades
    err = os.WriteFile("./file.encrypted", []byte(*encryptedData), 0644)
    if err != nil {
        panic(err)
    }

    // Desxifrar fitxer
    decryptedData, err := easyaes.DecryptFile(key, "./file.encrypted")
    if err != nil {
        panic(err)
    }

    fmt.Println(string(*decryptedData))
}
```

## Referència de l'API

### Variables globals

#### `UseIV`
```go
var UseIV = true
```
Controla si s'utilitza un vector d'inicialització (IV) aleatori. Per defecte és `true`.
- `true`: Utilitza un IV aleatori (més segur)
- `false`: Utilitza un IV de zeros (determinista, i insegur si la clau es reutilitza)

Ha de tenir el mateix valor en xifrar i en desxifrar. És una variable global: no la canviïs mentre altres goroutines utilitzen la llibreria.

### Funcions de xifratge de strings

#### `EncryptString(key, text string) (string, error)`
Xifra un string utilitzant AES i retorna el resultat codificat en Base64.

**Paràmetres:**
- `key`: Clau de xifratge (s'ajustarà automàticament a 16, 24 o 32 bytes)
- `text`: Text a xifrar

**Retorna:** String xifrat en Base64

#### `EncryptStringB64(key, text string) (string, error)`
Equivalent a `EncryptString`. Xifra i codifica en Base64.

#### `EncryptStringHex(key, text string) (string, error)`
Xifra un string utilitzant AES i retorna el resultat codificat en hexadecimal.

**Paràmetres:**
- `key`: Clau de xifratge
- `text`: Text a xifrar

**Retorna:** String xifrat en hexadecimal

### Funcions de desxifratge de strings

#### `DecryptString(key, cryptoText string) (string, error)`
Desxifra un string xifrat amb Base64/AES.

**Paràmetres:**
- `key`: Clau de desxifratge (ha de coincidir amb la clau usada per xifrar)
- `cryptoText`: Text xifrat en Base64

**Retorna:** Text desxifrat

#### `DecryptStringB64(key, cryptoText string) (string, error)`
Equivalent a `DecryptString`. Desxifra des de Base64.

#### `DecryptStringHex(key, cryptoText string) (string, error)`
Desxifra un string xifrat amb hexadecimal/AES.

**Paràmetres:**
- `key`: Clau de desxifratge
- `cryptoText`: Text xifrat en hexadecimal

**Retorna:** Text desxifrat

### Funcions de xifratge de fitxers

#### `EncryptFile(key, filename string) (*string, error)`
Xifra el contingut d'un fitxer i retorna el resultat en Base64.

**Paràmetres:**
- `key`: Clau de xifratge
- `filename`: Ruta al fitxer a xifrar

**Retorna:** Punter a string amb les dades xifrades en Base64

#### `EncryptFileB64(key, filename string) (*string, error)`
Equivalent a `EncryptFile`.

#### `EncryptFileHex(key, filename string) (*string, error)`
Xifra el contingut d'un fitxer i retorna el resultat en hexadecimal.

**Paràmetres:**
- `key`: Clau de xifratge
- `filename`: Ruta al fitxer a xifrar

**Retorna:** Punter a string amb les dades xifrades en hexadecimal

### Funcions de desxifratge de fitxers

#### `DecryptFile(key, filename string) (*[]byte, error)`
Desxifra un fitxer xifrat amb Base64/AES.

**Paràmetres:**
- `key`: Clau de desxifratge
- `filename`: Ruta al fitxer xifrat

**Retorna:** Punter a array de bytes amb les dades desxifrades

#### `DecryptFileB64(key, filename string) (*[]byte, error)`
Equivalent a `DecryptFile`.

#### `DecryptFileHex(key, filename string) (*[]byte, error)`
Desxifra un fitxer xifrat amb hexadecimal/AES.

**Paràmetres:**
- `key`: Clau de desxifratge
- `filename`: Ruta al fitxer xifrat

**Retorna:** Punter a array de bytes amb les dades desxifrades

### Funció de desxifratge genèrica

#### `Decrypt(key, cryptoText string, b64 bool) ([]byte, error)`
Funció de baix nivell per desxifrar dades.

**Paràmetres:**
- `key`: Clau de desxifratge
- `cryptoText`: Text xifrat
- `b64`: `true` per Base64, `false` per hexadecimal

**Retorna:** Array de bytes desxifrats

### Errors

Les funcions de desxifratge retornen un error si les dades no tenen una codificació vàlida, i `ErrCiphertextTooShort` si són massa curtes per contenir l'IV. Una clau incorrecta **no** es detecta (vegeu [Seguretat](#seguretat)).

## Detalls tècnics

### Ajust de la clau

La biblioteca ajusta automàticament la clau proporcionada a la mida adequada:
- Claus ≤ 16 bytes → AES-128 (16 bytes)
- Claus > 16 i ≤ 24 bytes → AES-192 (24 bytes)
- Claus > 24 bytes → AES-256 (32 bytes)

Si la clau és més curta que la mida requerida, s'omple amb zeros. Si és més llarga, es trunca.

### Mode de xifratge

La biblioteca utilitza AES en mode CFB (Cipher Feedback) amb:
- Vector d'inicialització (IV) aleatori de 16 bytes (quan `UseIV = true`)
- El IV es preposa a les dades xifrades i s'extreu automàticament durant el desxifratge

### Seguretat

⚠️ **El xifratge no és autenticat.** El mode CFB no detecta ni una clau incorrecta ni dades manipulades: en tots dos casos s'obtenen dades incorrectes sense cap error. Si necessites garantir la integritat, utilitza un mode autenticat com AES-GCM (`crypto/cipher`).

⚠️ **La clau no es deriva.** S'omple amb zeros o es trunca, de manera que una contrasenya curta dona una clau feble.

**Recomanacions:**
- ✅ Mantenir `UseIV = true` per a millor seguretat
- ✅ Utilitzar claus llargues i aleatòries
- ✅ No reutilitzar la mateixa clau per a diferents propòsits
- ✅ Emmagatzemar les claus de forma segura (variables d'entorn, gestors de secrets, etc.)
- ⚠️ No incloure claus en el codi font

## Exemples

Consulta el directori `examples/` per a exemples complets:
- [`examples/crypto_string/`](examples/crypto_string/crypto_string.go) - Xifratge de strings
- [`examples/crypto_file/`](examples/crypto_file/crypto_file.go) - Xifratge de fitxers

## Crèdits

Basat en [aquest gist](https://gist.github.com/manishtpatel/8222606) de manishtpatel.

## Llicència

Distribuït sota la llicència [MIT](LICENSE).
