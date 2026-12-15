package secret

import (
	"bytes"
	"testing"
)

func TestEncryptDecryptAndAuthentication(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	plaintext := []byte("database credential")
	ciphertext, err := Encrypt(key, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(ciphertext, plaintext) {
		t.Fatal("ciphertext matched the plaintext")
	}
	decrypted, err := Decrypt(key, ciphertext)
	if err != nil || !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("decrypted secret = %q, %v", decrypted, err)
	}
	if _, err := Decrypt(bytes.Repeat([]byte{8}, 32), ciphertext); err == nil {
		t.Fatal("decrypt accepted ciphertext authenticated by a different key")
	}
	if _, err := Decrypt(key, ciphertext[:4]); err == nil {
		t.Fatal("decrypt accepted truncated ciphertext")
	}
}

func TestEncryptAndDecryptRejectInvalidKeys(t *testing.T) {
	for _, key := range [][]byte{nil, []byte("too short")} {
		if _, err := Encrypt(key, []byte("secret")); err == nil {
			t.Errorf("Encrypt accepted a %d-byte key", len(key))
		}
		if _, err := Decrypt(key, []byte("ciphertext")); err == nil {
			t.Errorf("Decrypt accepted a %d-byte key", len(key))
		}
	}
}
