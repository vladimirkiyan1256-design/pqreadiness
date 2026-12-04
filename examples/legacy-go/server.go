package server

import (
	"crypto/md5"
	"crypto/des"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
)

func legacyConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS10}
}

func legacyHash(data []byte) []byte {
	sum := md5.Sum(data)
	return sum[:]
}

func legacyCipher(key []byte) (interface{}, error) {
	return des.NewTripleDESCipher(key)
}

func legacyKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(nil, 2048)
}

func legacySignature() x509.SignatureAlgorithm {
	return x509.SHA1WithRSA
}
