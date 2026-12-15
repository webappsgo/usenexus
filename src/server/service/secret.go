package service

import "github.com/webappsgo/usenexus/src/secret"

func EncryptSecret(key, plaintext []byte) ([]byte, error) {
	return secret.Encrypt(key, plaintext)
}

func DecryptSecret(key, ciphertext []byte) ([]byte, error) {
	return secret.Decrypt(key, ciphertext)
}
