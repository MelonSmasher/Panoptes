package probe

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // HASSH is defined with it
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/ssh"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
)

var sshServers = []software{
	sw(`^SSH-[\d.]+-OpenSSH_for_Windows_([0-9][0-9A-Za-z.]*)`, "OpenSSH", "openbsd", "openssh", "Windows"),
	sw(`^SSH-[\d.]+-OpenSSH[_-]([0-9][0-9A-Za-z.]*)`, "OpenSSH", "openbsd", "openssh", ""),
	sw(`^SSH-[\d.]+-dropbear(?:_([0-9][0-9A-Za-z.]*))?`, "Dropbear sshd", "dropbear_ssh_project", "dropbear_ssh", ""),
	sw(`^SSH-[\d.]+-Cisco-([0-9.]+)`, "Cisco SSH", "", "", "Cisco IOS"),
	sw(`^SSH-[\d.]+-ROSSSH`, "MikroTik RouterOS sshd", "", "", "MikroTik RouterOS"),
	sw(`^SSH-[\d.]+-libssh[_-]([0-9][0-9.]*)`, "libssh", "libssh", "libssh", ""),
	sw(`^SSH-[\d.]+-Go`, "Go x/crypto/ssh", "", "", ""),
	sw(`^SSH-[\d.]+-(?:AWS_)?SFTPGo(?:_([0-9][0-9.]*))?`, "SFTPGo", "sftpgo_project", "sftpgo", ""),
	sw(`^SSH-[\d.]+-Gitea`, "Gitea", "gitea", "gitea", ""),
	sw(`^SSH-[\d.]+-(?:APACHE-)?SSHD-(?:CORE-)?([0-9][0-9.]*)`, "Apache Mina sshd", "apache", "sshd", ""),
	sw(`^SSH-[\d.]+-HUAWEI-([0-9.]+)`, "Huawei VRP sshd", "", "", ""),
}

// hostKeys has the types of host keys in the order that they're asked for. It must stay the
// same: a server has several keys, and asking for another one would look as if it had changed.
var hostKeys = []string{
	ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
	ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA,
	ssh.InsecureKeyAlgoDSA, //nolint:staticcheck // old devices have nothing else
}

var errSeenEnough = errors.New("that's all")

// askSSH reads a server's banner, algorithms and host key. It hangs up when it has the key,
// before there would be any question of logging in.
func askSSH(_ context.Context, conn net.Conn) *enrichv1.Service {
	defer func() { _ = conn.Close() }()
	give(conn, 2*answerWait)
	r := &recorded{Conn: conn, limit: 64 << 10}
	out := &enrichv1.Service{Protocol: "ssh", Ssh: &enrichv1.Ssh{}}
	var key ssh.PublicKey
	supported, insecure := ssh.SupportedAlgorithms(), ssh.InsecureAlgorithms()
	c, _, _, err := ssh.NewClientConn(r, conn.RemoteAddr().String(), &ssh.ClientConfig{
		Config: ssh.Config{
			KeyExchanges: append(supported.KeyExchanges, insecure.KeyExchanges...),
			Ciphers:      append(supported.Ciphers, insecure.Ciphers...),
			MACs:         append(supported.MACs, insecure.MACs...),
		},
		User:              "none", // it's never sent
		ClientVersion:     "SSH-2.0-Panoptes",
		HostKeyAlgorithms: hostKeys,
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			key = k
			return errSeenEnough
		},
	})
	if err == nil {
		_ = c.Close() // it can't get here
	}
	line, rest := sshBanner(r.start)
	identify(out, line, sshServers)
	data := []string{line}
	if key != nil {
		out.Ssh.Type, out.Ssh.Fingerprint = key.Type(), ssh.FingerprintSHA256(key)
		data = append(data, "Key type: "+key.Type(), "Key: "+base64.StdEncoding.EncodeToString(key.Marshal()), "Fingerprint: "+ssh.FingerprintSHA256(key))
	}
	if offer := parseKexInit(rest); offer != nil {
		out.Ssh.Hassh = offer.hassh()
		out.Ssh.KexAlgorithms, out.Ssh.HostKeyAlgorithms = algorithms(offer.kex), algorithms(offer.hostKeys)
		out.Ssh.Ciphers, out.Ssh.Macs = algorithms(offer.ciphers, offer.ciphersIn), algorithms(offer.macs, offer.macsIn)
		for _, l := range []struct {
			name string
			list string
		}{
			{"Kex Algorithms", offer.kex}, {"Server Host Key Algorithms", offer.hostKeys},
			{"Encryption Algorithms", offer.ciphers}, {"MAC Algorithms", offer.macs}, {"Compression Algorithms", offer.compression},
		} {
			data = append(data, "", l.name+":")
			for _, a := range strings.Split(l.list, ",") {
				data = append(data, "\t"+a)
			}
		}
	}
	out.Data = strings.Join(data, "\n")
	return out
}

// sshBanner returns the line with the server's version, and what comes after it. A server may
// say other things first.
func sshBanner(b []byte) (line string, rest []byte) {
	for len(b) > 0 {
		l, after, ok := bytes.Cut(b, []byte("\n"))
		if bytes.HasPrefix(l, []byte("SSH-")) {
			return strings.TrimRight(string(l), "\r"), after
		}
		if !ok {
			break
		}
		b = after
	}
	return "", nil
}

// kexInit is what a server offers: for what it sends, and for what it gets.
type kexInit struct{ kex, hostKeys, ciphers, macs, compression, ciphersIn, macsIn string }

// algorithms puts lists together, each name once.
func algorithms(lists ...string) []string {
	var out []string
	for _, l := range lists {
		for _, a := range strings.Split(l, ",") {
			if a != "" && len(out) < contract.MaxItems && !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
	}
	return out
}

// parseKexInit reads the first packet after the banner. Nothing is encrypted yet.
func parseKexInit(b []byte) *kexInit {
	in := cryptobyte.String(b)
	var size uint32
	var padding, kind uint8
	if !in.ReadUint32(&size) || size > 35000 || !in.ReadUint8(&padding) || !in.ReadUint8(&kind) || kind != 20 || !in.Skip(16) {
		return nil
	}
	var lists [10]string
	for i := range lists {
		var n uint32
		var l []byte
		if !in.ReadUint32(&n) || n > size || !in.ReadBytes(&l, int(n)) {
			return nil
		}
		lists[i] = string(l)
	}
	// The ones from the server to the client are the second of each pair.
	return &kexInit{kex: lists[0], hostKeys: lists[1], ciphers: lists[3], macs: lists[5], compression: lists[7], ciphersIn: lists[2], macsIn: lists[4]}
}

// hassh returns the fingerprint of the server's offer, called hasshServer by the project that
// came up with it.
func (k *kexInit) hassh() string {
	sum := md5.Sum([]byte(k.kex + ";" + k.ciphers + ";" + k.macs + ";" + k.compression)) //nolint:gosec // see above
	return hex.EncodeToString(sum[:])
}

var sshStart = regexp.MustCompile(`(?m)^SSH-[\d.]+-`)
