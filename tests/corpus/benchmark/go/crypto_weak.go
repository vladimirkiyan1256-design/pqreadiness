package benchmark

import (
	"crypto/md5"
)

func weakDigest(data []byte) []byte {
	h := md5.New()
	h.Write(data)
	return h.Sum(nil)
}
