package snmptest

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des" //nolint:gosec // old devices have nothing better
	"crypto/hmac"
	"crypto/md5"  //nolint:gosec // the same
	"crypto/sha1" //nolint:gosec // the same
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"hash"
	"sync"
)

// This file is the agent's side of SNMPv3's user-based security: RFC 3414 (MD5, SHA and
// DES), RFC 3826 (AES), RFC 7860 (SHA-2), and the two ways that vendors stretch a key for the
// longer kinds of AES.

// The authentication protocols of a User.
const (
	MD5    = "MD5"
	SHA1   = "SHA1"
	SHA224 = "SHA224"
	SHA256 = "SHA256"
	SHA384 = "SHA384"
	SHA512 = "SHA512"
)

// The privacy protocols of a User. The ones that end in a C stretch the key the way Cisco
// does.
const (
	DES     = "DES"
	AES128  = "AES128"
	AES192  = "AES192"
	AES256  = "AES256"
	AES192C = "AES192C"
	AES256C = "AES256C"
)

// User is an SNMPv3 user of an agent. Without Priv, what it reads isn't encrypted.
type User struct {
	Name           string
	Auth           string
	AuthPassphrase string
	Priv           string
	PrivPassphrase string
}

var authKinds = map[string]struct {
	hash func() hash.Hash
	size int // of the code in a message
}{
	MD5: {md5.New, 12}, SHA1: {sha1.New, 12}, SHA224: {sha256.New224, 16}, SHA256: {sha256.New, 24},
	SHA384: {sha512.New384, 32}, SHA512: {sha512.New, 48},
}

var privKinds = map[string]struct {
	keySize int
	stretch func(func() hash.Hash, []byte, []byte) []byte
}{
	DES: {16, nil}, AES128: {16, nil},
	AES192: {24, stretchBlumenthal}, AES256: {32, stretchBlumenthal},
	AES192C: {24, stretchReeder}, AES256C: {32, stretchReeder},
}

// localized turns a passphrase into the key for one agent: the hash of a megabyte of it,
// hashed again with the agent's ID.
func localized(newHash func() hash.Hash, passphrase, engineID []byte) []byte {
	h := newHash()
	chunk := make([]byte, 0, 1<<20+len(passphrase))
	for len(chunk) < 1<<20 {
		chunk = append(chunk, passphrase...)
	}
	h.Write(chunk[:1<<20])
	key := h.Sum(nil)
	h.Reset()
	h.Write(key)
	h.Write(engineID)
	h.Write(key)
	return h.Sum(nil)
}

func stretchBlumenthal(newHash func() hash.Hash, key, _ []byte) []byte {
	h := newHash()
	h.Write(key)
	return h.Sum(key)
}

func stretchReeder(newHash func() hash.Hash, key, engineID []byte) []byte {
	return append(key[:len(key):len(key)], localized(newHash, key, engineID)...)
}

type userKeys struct {
	user  User
	auth  []byte
	priv  []byte
	mutex sync.Mutex
	salt  uint64
}

func newUserKeys(u User, engineID []byte) *userKeys {
	k := &userKeys{user: u}
	auth, ok := authKinds[u.Auth]
	if !ok {
		panic("snmptest: a user needs an authentication protocol")
	}
	k.auth = localized(auth.hash, []byte(u.AuthPassphrase), engineID)
	if u.Priv != "" {
		priv, ok := privKinds[u.Priv]
		if !ok {
			panic("snmptest: there's no privacy protocol " + u.Priv)
		}
		k.priv = localized(auth.hash, []byte(u.PrivPassphrase), engineID)
		if len(k.priv) < priv.keySize {
			k.priv = priv.stretch(auth.hash, k.priv, engineID)
		}
		k.priv = k.priv[:priv.keySize]
	}
	return k
}

// code authenticates a message in which the place for the code is all zeros.
func (k *userKeys) code(msg []byte) []byte {
	kind := authKinds[k.user.Auth]
	h := hmac.New(kind.hash, k.auth)
	h.Write(msg)
	return h.Sum(nil)[:kind.size]
}

// encrypt returns the salt that goes with the message too.
func (k *userKeys) encrypt(plain []byte, boots, seconds uint32) (out, salt []byte) {
	k.mutex.Lock()
	k.salt++
	salt = binary.BigEndian.AppendUint64(nil, k.salt)
	k.mutex.Unlock()
	if k.user.Priv == DES {
		if rest := len(plain) % des.BlockSize; rest != 0 {
			plain = append(plain[:len(plain):len(plain)], make([]byte, des.BlockSize-rest)...)
		}
		out = make([]byte, len(plain))
		block, iv := k.des(salt)
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, plain)
		return out, salt
	}
	return k.feedback(plain, salt, boots, seconds, true), salt
}

func (k *userKeys) decrypt(data, salt []byte, boots, seconds uint32) ([]byte, error) {
	if len(salt) != 8 {
		return nil, errors.New("the salt isn't 8 bytes long")
	}
	if k.user.Priv == DES {
		if len(data)%des.BlockSize != 0 {
			return nil, errors.New("the message isn't in whole blocks")
		}
		out := make([]byte, len(data))
		block, iv := k.des(salt)
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, data)
		return out, nil
	}
	return k.feedback(data, salt, boots, seconds, false), nil
}

func (k *userKeys) des(salt []byte) (cipher.Block, []byte) {
	block, err := des.NewCipher(k.priv[:8]) //nolint:gosec // old devices have nothing better
	if err != nil {
		panic(err)
	}
	iv := make([]byte, 8)
	for i := range iv {
		iv[i] = k.priv[8+i] ^ salt[i]
	}
	return block, iv
}

// feedback is AES in cipher feedback mode, with segments of a whole block.
func (k *userKeys) feedback(in, salt []byte, boots, seconds uint32, encrypting bool) []byte {
	block, err := aes.NewCipher(k.priv)
	if err != nil {
		panic(err)
	}
	last := binary.BigEndian.AppendUint32(nil, boots)
	last = binary.BigEndian.AppendUint32(last, seconds)
	last = append(last, salt...)
	out := make([]byte, len(in))
	pad := make([]byte, aes.BlockSize)
	for i := range in {
		at := i % aes.BlockSize
		if at == 0 {
			if i > 0 {
				copy(last, out[i-aes.BlockSize:i])
				if !encrypting {
					copy(last, in[i-aes.BlockSize:i])
				}
			}
			block.Encrypt(pad, last)
		}
		out[i] = in[i] ^ pad[at]
	}
	return out
}
