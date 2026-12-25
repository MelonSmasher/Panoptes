package snmp

import (
	"errors"
	"fmt"
	"io"
	"log/slog"

	"github.com/gosnmp/gosnmp"
)

// Secret is text that never shows up in logs or errors, however a value that contains it is
// printed.
type Secret struct {
	// A pointer, because fmt prints what's inside an unexported field without asking this
	// type how.
	text *string
}

// NewSecret returns a secret.
func NewSecret(text string) Secret { return Secret{&text} }

const hidden = "[secret]"

// String says that there's a secret, and not which.
func (Secret) String() string { return hidden }

// Format is String for every verb that package fmt has.
func (Secret) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, hidden) }

// MarshalText is String for JSON and the like.
func (Secret) MarshalText() ([]byte, error) { return []byte(hidden), nil }

// LogValue is String for package slog.
func (Secret) LogValue() slog.Value { return slog.StringValue(hidden) }

func (s Secret) reveal() string {
	if s.text == nil {
		return ""
	}
	return *s.text
}

// AuthProtocol is how SNMPv3 messages are authenticated.
type AuthProtocol int

// The authentication protocols. Old devices only have the first two.
const (
	AuthMD5 AuthProtocol = iota + 1
	AuthSHA1
	AuthSHA224
	AuthSHA256
	AuthSHA384
	AuthSHA512
)

// PrivProtocol is how SNMPv3 messages are encrypted.
type PrivProtocol int

// The privacy protocols. No standard says how to make the longer AES keys from a passphrase.
// The ones that end in Cisco do it like Cisco's devices and most others, and the ones without
// like the draft that few devices follow.
const (
	PrivNone PrivProtocol = iota
	PrivDES
	PrivAES128
	PrivAES192
	PrivAES256
	PrivAES192Cisco
	PrivAES256Cisco
)

var authProtocols = map[AuthProtocol]gosnmp.SnmpV3AuthProtocol{
	AuthMD5: gosnmp.MD5, AuthSHA1: gosnmp.SHA, AuthSHA224: gosnmp.SHA224,
	AuthSHA256: gosnmp.SHA256, AuthSHA384: gosnmp.SHA384, AuthSHA512: gosnmp.SHA512,
}

var privProtocols = map[PrivProtocol]gosnmp.SnmpV3PrivProtocol{
	PrivNone: gosnmp.NoPriv, PrivDES: gosnmp.DES, PrivAES128: gosnmp.AES,
	PrivAES192: gosnmp.AES192, PrivAES256: gosnmp.AES256,
	PrivAES192Cisco: gosnmp.AES192C, PrivAES256Cisco: gosnmp.AES256C,
}

// User is an SNMPv3 user. Every message is authenticated. It's encrypted too, unless Priv is
// PrivNone.
type User struct {
	Name           string
	Auth           AuthProtocol
	AuthPassphrase Secret
	Priv           PrivProtocol
	PrivPassphrase Secret
}

// Credentials are how a device lets the eye read. Exactly one of the two is set.
type Credentials struct {
	// Community is a community string, for SNMPv2c. Anyone who can see the traffic can read it.
	Community Secret
	// User is for SNMPv3.
	User *User
}

// minPassphrase is the shortest passphrase that the standard (RFC 3414) allows.
const minPassphrase = 8

func (c Credentials) validate() error {
	community := c.Community.reveal() != ""
	switch {
	case community && c.User != nil:
		return errors.New("it has both a community string and a user")
	case community:
		return nil
	case c.User == nil:
		return errors.New("it has neither a community string nor a user")
	}
	u := c.User
	var errs []error
	if u.Name == "" {
		errs = append(errs, errors.New("the user has no name"))
	}
	if _, ok := authProtocols[u.Auth]; !ok {
		errs = append(errs, errors.New("the user has no authentication protocol"))
	}
	if len(u.AuthPassphrase.reveal()) < minPassphrase {
		errs = append(errs, fmt.Errorf("the user's authentication passphrase is shorter than %d characters", minPassphrase))
	}
	if _, ok := privProtocols[u.Priv]; !ok {
		errs = append(errs, errors.New("the user's privacy protocol doesn't exist"))
	}
	if u.Priv != PrivNone && len(u.PrivPassphrase.reveal()) < minPassphrase {
		errs = append(errs, fmt.Errorf("the user's privacy passphrase is shorter than %d characters", minPassphrase))
	}
	return errors.Join(errs...)
}
