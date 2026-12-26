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
# Computers for computer-inventory tests, in an OU of their own so OU=Staff stays unchanged.
samba-tool ou create 'OU=Workstations,DC=example,DC=test' >/dev/null
for name in wkstn-01 srv-01 old-pc weird-pc; do
	samba-tool computer create "$name" --computerou=OU=Workstations >/dev/null
done
for name in wkstn-01 srv-01 weird-pc; do
	samba-tool user setpassword "${name}\$" --newpassword='Only-for-tests-1' >/dev/null
	samba-tool user enable "${name}\$" >/dev/null
done
samba-tool user disable 'old-pc$' >/dev/null
python3 - <<'PY'
import ldb
from samba.auth import system_session
from samba.param import LoadParm
from samba.samdb import SamDB

samdb = SamDB(url="/var/lib/samba/private/sam.ldb", session_info=system_session(), lp=LoadParm())
updates = [
    ("CN=wkstn-01,OU=Workstations,DC=example,DC=test", {
        "dNSHostName": "wkstn-01.example.test",
        "operatingSystem": "Windows 11 Pro",
        "operatingSystemVersion": "10.0 (26100)",
        "lastLogonTimestamp": "133790000000000000",
    }),
    ("CN=srv-01,OU=Workstations,DC=example,DC=test", {
        "dNSHostName": "srv-01.example.test",
        "operatingSystem": "Windows Server 2025 Standard",
        "operatingSystemVersion": "10.0 (26100)",
    }),
    ("CN=old-pc,OU=Workstations,DC=example,DC=test", {
        "operatingSystem": "Windows 10 Enterprise",
        "operatingSystemVersion": "10.0 (19045)",
    }),
    ("CN=sam,OU=Staff,DC=example,DC=test", {
        "displayName": "Sam Rivers",
        "department": "Library",
    }),
    ("CN=weird-pc,OU=Workstations,DC=example,DC=test", {
        "operatingSystem": "Windows 11 Enterprise " * 15,
    }),
]
for dn, attrs in updates:
    m = ldb.Message(ldb.Dn(samdb, dn))
    for k, v in attrs.items():
        m[k] = ldb.MessageElement(v, ldb.FLAG_MOD_REPLACE, k)
    samdb.modify(m)
PY
exec samba --foreground --no-process-group --debug-stdout
