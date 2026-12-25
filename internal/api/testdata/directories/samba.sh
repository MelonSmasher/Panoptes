#!/bin/bash
# An Active Directory domain with a few people. /files has cert.pem and key.pem.
set -euo pipefail
install -m 0600 /files/key.pem /etc/samba/key.pem
# A container may not write the attributes that Samba usually keeps permissions in.
samba-tool domain provision --realm=EXAMPLE.TEST --domain=EXAMPLE --server-role=dc --dns-backend=NONE --adminpass='Only-for-tests-1' \
	--option='acl_xattr:security_acl_name=user.NTACL' --option='tls enabled=yes' --option='tls keyfile=/etc/samba/key.pem' \
	--option='tls certfile=/files/cert.pem' --option='tls cafile=/files/cert.pem' --option='server services=ldap, cldap, drepl, winbindd, ntp_signd, kcc, rpc, kdc' >/tmp/provision 2>&1 ||
	{ cat /tmp/provision; exit 1; }
samba-tool domain passwordsettings set --complexity=off --min-pwd-length=8 --account-lockout-threshold=5 --reset-account-lockout-after=15 --account-lockout-duration=15 >/dev/null
samba-tool ou create 'OU=Staff,DC=example,DC=test'
for name in sam robin kim; do samba-tool user create "$name" only-for-tests --userou=OU=Staff >/dev/null; done
samba-tool user create reader only-for-tests >/dev/null
samba-tool user disable kim
samba-tool user create must only-for-tests --userou=OU=Staff --must-change-at-next-login >/dev/null
samba-tool user create expired only-for-tests --userou=OU=Staff >/dev/null
samba-tool user setexpiry expired --days=-1
# Sam is in Inner, which is in Outer.
for name in Inner Outer Other; do samba-tool group add "$name" >/dev/null; done
samba-tool group add Mail --group-type=Distribution >/dev/null
samba-tool group addmembers Inner sam >/dev/null
samba-tool group addmembers Outer Inner >/dev/null
samba-tool group addmembers Other robin >/dev/null
exec samba --foreground --no-process-group --debug-stdout
