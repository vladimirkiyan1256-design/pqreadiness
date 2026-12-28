package benchmark

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
)

func randomKey() []byte {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic(err)
	}
	return key
}

func digest(data []byte) [32]byte {
	return sha256.Sum256(data)
}

func mac(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}
