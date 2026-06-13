// Binding Go de pqc-vault-tfm via cgo. Sin dependencias externas.
//
// Compilar y ejecutar (con la libreria nativa ya compilada):
//   CGO_LDFLAGS="-L../../target/release -lpqc_vault_ffi" go run .
// En Windows, copia pqc_vault_ffi.dll junto al ejecutable o anade
// target/release al PATH.
package main

/*
#cgo LDFLAGS: -L../../target/release -lpqc_vault_ffi
#include <stdlib.h>
#include "../../include/pqc_vault.h"
*/
import "C"

import (
	"encoding/json"
	"fmt"
	"unsafe"
)

// envelope desempaqueta el sobre {"ok": ...} | {"err": ...} y libera la cadena.
func envelope(raw *C.char) (json.RawMessage, error) {
	defer C.pqc_free(raw)
	var env struct {
		Ok  json.RawMessage `json:"ok"`
		Err *string         `json:"err"`
	}
	if err := json.Unmarshal([]byte(C.GoString(raw)), &env); err != nil {
		return nil, err
	}
	if env.Err != nil {
		return nil, fmt.Errorf("pqc-vault: %s", *env.Err)
	}
	return env.Ok, nil
}

func cstr(s string) *C.char { return C.CString(s) }

// KeypairGenerate crea un par de claves ML-KEM-768 (JSON con secret_seed).
func KeypairGenerate() (json.RawMessage, error) {
	return envelope(C.pqc_keypair_generate())
}

// KeypairPublicKey extrae la clave publica (base64) de un KeyPair JSON.
func KeypairPublicKey(keypair json.RawMessage) (string, error) {
	ck := cstr(string(keypair))
	defer C.free(unsafe.Pointer(ck))
	raw, err := envelope(C.pqc_keypair_public_key(ck))
	if err != nil {
		return "", err
	}
	var pk string
	return pk, json.Unmarshal(raw, &pk)
}

// Seal cifra hacia una clave publica. El emisor no necesita secretos.
func Seal(publicKeyB64, plaintext string) (json.RawMessage, error) {
	cpk, cpt := cstr(publicKeyB64), cstr(plaintext)
	defer C.free(unsafe.Pointer(cpk))
	defer C.free(unsafe.Pointer(cpt))
	return envelope(C.pqc_seal(cpk, cpt))
}

// Open descifra un blob sellado con el par de claves del destinatario.
func Open(keypair, sealed json.RawMessage) (string, error) {
	ckp, cs := cstr(string(keypair)), cstr(string(sealed))
	defer C.free(unsafe.Pointer(ckp))
	defer C.free(unsafe.Pointer(cs))
	raw, err := envelope(C.pqc_open(ckp, cs))
	if err != nil {
		return "", err
	}
	var pt string
	return pt, json.Unmarshal(raw, &pt)
}

// SignerGenerate crea una identidad de firma ML-DSA-65 (semilla base64).
func SignerGenerate() (string, error) {
	raw, err := envelope(C.pqc_signer_generate())
	if err != nil {
		return "", err
	}
	var seed string
	return seed, json.Unmarshal(raw, &seed)
}

// Sign firma un mensaje; el resultado incluye la clave publica.
func Sign(seedB64, message string) (json.RawMessage, error) {
	cs, cm := cstr(seedB64), cstr(message)
	defer C.free(unsafe.Pointer(cs))
	defer C.free(unsafe.Pointer(cm))
	return envelope(C.pqc_sign(cs, cm))
}

// Verify comprueba la firma con la clave publica embebida.
func Verify(message string, signed json.RawMessage) (bool, error) {
	cm, csg := cstr(message), cstr(string(signed))
	defer C.free(unsafe.Pointer(cm))
	defer C.free(unsafe.Pointer(csg))
	raw, err := envelope(C.pqc_verify(cm, csg))
	if err != nil {
		return false, err
	}
	var ok bool
	return ok, json.Unmarshal(raw, &ok)
}

// Bb84 ejecuta la simulacion QKD; devuelve error si se detecta espionaje.
func Bb84(qubits uint32, bitFlip, eavesdrop, threshold float64) (json.RawMessage, error) {
	return envelope(C.pqc_bb84(C.uint32_t(qubits), C.double(bitFlip),
		C.double(eavesdrop), C.double(threshold)))
}

func main() {
	fmt.Println("== pqc-vault-tfm desde Go ==")

	// 1) Cifrado de clave publica: Alice cifra hacia Bob.
	bob, _ := KeypairGenerate() // Bob guarda esto (secreto)
	bobPk, _ := KeypairPublicKey(bob)
	sealed, _ := Seal(bobPk, "transferencia 1000 EUR") // Alice, sin secretos
	plaintext, _ := Open(bob, sealed)
	fmt.Println("[1] cifrado :", plaintext)

	// 2) Firma digital con verificacion independiente.
	identidad, _ := SignerGenerate()
	firmado, _ := Sign(identidad, "tx: A paga 50 a B")
	ok, _ := Verify("tx: A paga 50 a B", firmado)
	bad, _ := Verify("tx: A paga 9999 a B", firmado)
	fmt.Println("[2] firma OK:", ok, "| tamper:", bad)

	// 3) BB84: canal limpio vs espia.
	r, _ := Bb84(2000, 0.02, 0, 0.11)
	fmt.Println("[3] BB84    :", string(r))
	if _, err := Bb84(2000, 0, 1.0, 0.11); err != nil {
		fmt.Println("    espia detectado:", err)
	}
}
