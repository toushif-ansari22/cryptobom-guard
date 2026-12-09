package main

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
)

func newKey() {
	_, _ = rsa.GenerateKey(rand.Reader, 1024)
	_ = md5.Sum([]byte("x"))
}
