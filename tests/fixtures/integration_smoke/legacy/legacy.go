package legacy

import (
	"crypto/md5"
	"crypto/sha256"
)

const iv = "fixed-fixed-fixed-fixed"

func LegacyHash(key []byte) []byte {
	nonce := []byte(iv)
	sum := md5.Sum(append(key, nonce...))
	return sum[:]
}

func Seal(key []byte, data []byte) []byte {
	sum := sha256.Sum256(append(append(key, data...), []byte(iv)...))
	return sum[:]
}
