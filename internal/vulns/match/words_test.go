package match

import (
	"fmt"
	"testing"
)

// The texts are from real records.
func TestInTheServerOrNot(t *testing.T) {
	t.Parallel()
	const ssh, bear, sql, maria = "openbsd:openssh:8.1", "dropbear_ssh_project:dropbear_ssh:0.52", "oracle:mysql:5.7.40", "mariadb:mariadb:10.1.26"
	for _, tt := range []struct{ product, id, says, want string }{
		{ssh, "CVE-2023-38408", "The PKCS#11 feature in ssh-agent in OpenSSH before 9.3p2 has an insufficiently trustworthy search path, leading to", "possible [client]"},
		{ssh, "CVE-2020-15778", "scp in OpenSSH through 8.3p1 allows command injection in the scp.c toremote function, as demonstrated by", "possible [client]"},
		{ssh, "CVE-2023-51385", "In ssh in OpenSSH before 9.6, OS command injection might occur if a user name or host name has shell metacharacters", "possible [client]"},
		{ssh, "CVE-2020-14145", "The client side in OpenSSH 5.7 through 8.4 has an Observable Discrepancy leading to an information leak", "possible [client]"},
		{ssh, "CVE-2020-12062", "The scp client in OpenSSH 8.2 incorrectly sends duplicate responses to the server", "possible [client]"},
		{ssh, "CVE-2016-0777", "The resend_bytes function in roaming_common.c in the client in OpenSSH 5.x, 6.x, and 7.x before 7.1p2 allows", "possible [client]"},
		{ssh, "CVE-2016-10009", "Untrusted search path vulnerability in ssh-agent.c in ssh-agent in OpenSSH before 7.4 allows", "possible [client]"},
		{ssh, "CVE-2025-26465", "A vulnerability was found in OpenSSH when the VerifyHostKeyDNS option is enabled.", "possible [client]"},

		{ssh, "CVE-2026-106585", "In sshd and ssh in OpenSSH before 10.6, there is no check for whether the maximum packet length is exceeded", "likely []"},
		{ssh, "CVE-2021-41617", "sshd in OpenSSH 6.2 through 8.x before 8.8, when certain non-default configurations are used, allows", "likely []"},
		{ssh, "CVE-2026-59997", "internal-sftp in sshd in OpenSSH before 10.4 recognizes only the first 9 command-line arguments", "likely []"},
		{ssh, "CVE-2017-15906", "The process_open function in sftp-server.c in OpenSSH before 7.6 does not properly prevent write operations", "likely []"},
		{ssh, "CVE-2023-48795", "The SSH transport protocol with certain OpenSSH extensions, found in OpenSSH before 9.6 and other products, allows", "likely []"},
		{ssh, "CVE-2018-15473", "OpenSSH through 7.7 is prone to a user enumeration vulnerability", "likely []"},
		{ssh, "CVE-2024-6387", "A security regression (CVE-2006-5051) was discovered in OpenSSH's server (sshd). There is a race condition", "likely []"},
		{ssh, "CVE-2099-0001", "The server crashes. It has nothing to do with the bug in ssh in OpenSSH before 9.6.", "likely []"}, // only the first sentence counts
		{ssh, "CVE-2099-0002", "", "likely []"},

		{bear, "CVE-2016-7408", "The dbclient in Dropbear SSH before 2016.74 allows remote attackers to execute arbitrary code", "possible [client]"},
		{bear, "CVE-2016-7407", "The dropbearconvert command in Dropbear SSH before 2016.74 allows attackers to", "possible [client]"},
		{bear, "CVE-2016-7409", "The dbclient and server in Dropbear SSH before 2016.74, when compiled with DEBUG_TRACE, allows", "likely []"},
		{bear, "CVE-2017-9078", "The server in Dropbear before 2017.75 might allow post-authentication root remote code execution", "likely []"},

		{sql, "CVE-2023-21980", "Vulnerability in the MySQL Server product of Oracle MySQL (component: Client programs).  Supported versions that", "possible [client]"},
		{sql, "CVE-2017-3600", "Vulnerability in the MySQL Server component of Oracle MySQL (subcomponent: Client mysqldump). Supported versions", "possible [client]"},
		{sql, "CVE-2023-21912", "Vulnerability in the MySQL Server product of Oracle MySQL (component: Server: Security: Privileges).  Supported", "likely []"},

		{sql, "CVE-2021-2011", "Vulnerability in the MySQL Client product of Oracle MySQL (component: C API). Supported versions that are affected", "possible [client]"},
		{sql, "CVE-2014-2440", "Unspecified vulnerability in the MySQL Client component in Oracle MySQL 5.5.36 and earlier and 5.6.16", "possible [client]"},
		{maria, "CVE-2020-14550", "Vulnerability in the MySQL Client product of Oracle MySQL (component: C API). Supported versions that are affected", "possible [client]"},
		{maria, "CVE-2018-2761", "Vulnerability in the MySQL Server component of Oracle MySQL (subcomponent: Client programs). Supported versions", "possible [client]"},
		{maria, "CVE-2023-21912", "Vulnerability in the MySQL Server product of Oracle MySQL (component: Server: Security: Privileges).  Supported", "likely []"},

		// Nobody has written these so far. If it's in both, it's the server's.
		{ssh, "CVE-2099-0004", "In sshd and in ssh in OpenSSH before 10.6, something can be exceeded", "likely []"},
		{ssh, "CVE-2099-0005", "The do_it function in channels.c in sshd and in the client in OpenSSH before 10.6 does something", "likely []"},
		{ssh, "CVE-2099-0006", "A flaw in sftp-server and in sftp in OpenSSH before 10.6 allows something", "likely []"},
		// It runs as root on the device itself.
		{ssh, "CVE-2011-4327", "ssh-keysign.c in ssh-keysign in OpenSSH before 5.8p2 on certain platforms executes ssh-rand-helper", "likely []"},

		// Other software can have the same words.
		{"example:server:1.0", "CVE-2099-0003", "ssh in OpenSSH before 10.1 allows control characters in usernames", "likely []"},
		{"example:server:1.0", "CVE-2025-26465", "Something else", "likely []"},
	} {
		s := New(Service{CPEs: names(tt.product)})
		m, ok := s.Evaluate(one(vulnerable(tt.product)))
		if !ok || m.Confidence != Likely {
			t.Fatalf("%s: %+v", tt.product, m)
		}
		m = m.Reconsider(Words{ID: tt.id, Description: tt.says})
		if got := fmt.Sprint(m.Confidence, " ", m.Caveats); got != tt.want {
			t.Errorf("%s, %q: %s, want %s", tt.id, tt.says, got, tt.want)
		}
	}

	// What speaks against it already stays.
	s := New(Service{CPEs: names("openbsd:openssh:9.2p1"), OS: "Debian"})
	m, _ := s.Evaluate(one(vulnerable("openbsd:openssh:9.2:p1")))
	if m = m.Reconsider(Words{Description: "In ssh in OpenSSH before 9.6, OS command injection"}); fmt.Sprint(m.Confidence, m.Caveats) != "possible[packaged client]" {
		t.Errorf("Debian's: %+v", m)
	}
}

// Those that say it in some other way are only known by their numbers.
func TestClientsByNumber(t *testing.T) {
	t.Parallel()
	const ssh, bear = "openbsd:openssh:8.1", "dropbear_ssh_project:dropbear_ssh:0.52"
	want := map[string]string{
		"CVE-2018-20685": ssh, "CVE-2019-6109": ssh, "CVE-2019-6110": ssh, "CVE-2019-6111": ssh, "CVE-2021-36368": ssh, "CVE-2025-26465": ssh, "CVE-2026-35385": ssh,
		"CVE-2026-35386": ssh, "CVE-2026-35388": ssh, "CVE-2026-55653": ssh, "CVE-2026-55655": ssh, "CVE-2024-39894": ssh, "CVE-2021-36369": bear, "CVE-2026-151151": bear,
	}
	if len(want) != len(clientsOnly) {
		t.Errorf("there are %d, want %d", len(clientsOnly), len(want))
	}
	for id, product := range want {
		m, ok := New(Service{CPEs: names(product)}).Evaluate(one(vulnerable(product)))
		if m = m.Reconsider(Words{ID: id, Description: "An issue was discovered."}); !ok || fmt.Sprint(m.Confidence, m.Caveats) != "possible[client]" {
			t.Errorf("%s: %+v", id, m)
		}
	}
}
