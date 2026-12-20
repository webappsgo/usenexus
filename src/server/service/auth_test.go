package service

import (
	"errors"
	"testing"
	"time"
)

func TestPasswordHashRoundTrip(t *testing.T) {
	hash, err := HashPassword("CorrectHorseBattery9")
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPassword(hash, "CorrectHorseBattery9") {
		t.Fatal("the correct password was rejected")
	}
	if VerifyPassword(hash, "incorrect password") {
		t.Fatal("an incorrect password was accepted")
	}
	if VerifyPassword(hash, " CorrectHorseBattery9") || VerifyPassword(hash, "CorrectHorseBattery9 ") {
		t.Fatal("a password with surrounding whitespace was accepted")
	}
	if VerifyPassword("malformed", "CorrectHorseBattery9") {
		t.Fatal("a malformed password hash was accepted")
	}
}

func TestHashPasswordRejectsSurroundingWhitespace(t *testing.T) {
	for _, password := range []string{
		" CorrectHorseBattery9",
		"CorrectHorseBattery9 ",
		"\tCorrectHorseBattery9",
		"CorrectHorseBattery9\n",
	} {
		if _, err := HashPassword(password); !errors.Is(err, ErrPasswordSurroundingWhitespace) {
			t.Errorf("HashPassword error = %v, want surrounding-whitespace validation error", err)
		}
	}
}

func TestVerifyTOTP(t *testing.T) {
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if !VerifyTOTP(secret, "287082", time.Unix(59, 0)) {
		t.Fatal("RFC 6238 test vector was rejected")
	}
	if VerifyTOTP(secret, "287083", time.Unix(59, 0)) {
		t.Fatal("an incorrect TOTP was accepted")
	}
}

func TestEncryptSecretRoundTrip(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	ciphertext, err := EncryptSecret(key, []byte("sensitive value"))
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := DecryptSecret(key, ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if string(plaintext) != "sensitive value" {
		t.Fatalf("unexpected plaintext %q", plaintext)
	}
	if _, err := DecryptSecret(key, ciphertext[:len(ciphertext)-1]); err == nil {
		t.Fatal("truncated ciphertext was accepted")
	}
}
