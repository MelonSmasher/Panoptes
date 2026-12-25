package indexer

import (
	"slices"
	"testing"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

func TestOutdatedAlgorithms(t *testing.T) {
	t.Parallel()
	// What OpenSSH 9.6 offers by itself.
	now := &enrichv1.Ssh{
		KexAlgorithms:     []string{"sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "ecdh-sha2-nistp256", "diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group14-sha256", "kex-strict-s-v00@openssh.com"},
		HostKeyAlgorithms: []string{"rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519"},
		Ciphers:           []string{"chacha20-poly1305@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com"},
		Macs:              []string{"umac-64-etm@openssh.com", "hmac-sha2-256-etm@openssh.com", "hmac-sha1-etm@openssh.com", "umac-64@openssh.com", "hmac-sha2-512", "hmac-sha1"},
	}
	if got := weakIn(now); len(got) != 0 {
		t.Errorf("a server of today has outdated algorithms: %q", got)
	}
	// What an old switch does.
	old := &enrichv1.Ssh{
		KexAlgorithms:     []string{"diffie-hellman-group-exchange-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1"},
		HostKeyAlgorithms: []string{"ssh-rsa", "ssh-dss"},
		Ciphers:           []string{"aes128-ctr", "aes128-cbc", "3des-cbc", "rijndael-cbc@lysator.liu.se", "arcfour256", "none"},
		Macs:              []string{"hmac-sha1", "hmac-sha1-96", "hmac-md5", "hmac-md5-96-etm@openssh.com", "hmac-ripemd160@openssh.com", "none"},
	}
	want := []string{"3des-cbc", "aes128-cbc", "arcfour256", "diffie-hellman-group-exchange-sha1", "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "hmac-md5", "hmac-md5-96-etm@openssh.com",
		"hmac-ripemd160@openssh.com", "hmac-sha1-96", "none", "rijndael-cbc@lysator.liu.se", "ssh-dss", "ssh-rsa"}
	if got := weakIn(old); !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	if got := weakIn(&enrichv1.Ssh{Hassh: "d41d"}); got != nil {
		t.Errorf("a result from before the algorithms were kept: %q", got)
	}
}
