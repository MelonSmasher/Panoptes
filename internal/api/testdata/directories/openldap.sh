#!/bin/bash
# OpenLDAP with its password policy, and a few people. /files has cert.pem and key.pem.
set -euo pipefail
rm -rf /srv/ldap && mkdir -p /srv/ldap/db && cd /srv/ldap
install -m 0600 /files/key.pem key.pem
cat >slapd.conf <<'CONF'
include /etc/ldap/schema/core.schema
include /etc/ldap/schema/cosine.schema
include /etc/ldap/schema/inetorgperson.schema
modulepath /usr/lib/ldap
moduleload back_mdb
moduleload ppolicy
TLSCertificateFile /files/cert.pem
TLSCertificateKeyFile /srv/ldap/key.pem
database mdb
maxsize 10485760
suffix "dc=example,dc=test"
rootdn "cn=admin,dc=example,dc=test"
rootpw only-for-tests
directory /srv/ldap/db
overlay ppolicy
ppolicy_default "cn=policy,dc=example,dc=test"
access to attrs=userPassword by anonymous auth by * none
access to * by dn.exact="cn=reader,dc=example,dc=test" read by dn.exact="cn=blind,dc=example,dc=test" none by * none
CONF
password=$(slappasswd -s only-for-tests)
{
	printf 'dn: dc=example,dc=test\nobjectClass: domain\ndc: example\n\n'
	printf 'dn: cn=policy,dc=example,dc=test\nobjectClass: device\nobjectClass: pwdPolicy\ncn: policy\npwdAttribute: userPassword\npwdLockout: TRUE\npwdMaxFailure: 5\npwdFailureCountInterval: 900\npwdMustChange: TRUE\n\n'
	for name in reader blind; do printf 'dn: cn=%s,dc=example,dc=test\nobjectClass: device\nobjectClass: simpleSecurityObject\ncn: %s\nuserPassword: %s\n\n' "$name" "$name" "$password"; done
	printf 'dn: ou=people,dc=example,dc=test\nobjectClass: organizationalUnit\nou: people\n\n'
	for name in sam robin; do printf 'dn: uid=%s,ou=people,dc=example,dc=test\nobjectClass: inetOrgPerson\nuid: %s\ncn: %s\nsn: Doe\nuserPassword: %s\n\n' "$name" "$name" "$name" "$password"; done
	printf 'dn: uid=kim,ou=people,dc=example,dc=test\nobjectClass: inetOrgPerson\nuid: kim\ncn: kim\nsn: Doe\nuserPassword: %s\npwdAccountLockedTime: 000001010000Z\n\n' "$password"
	printf 'dn: uid=must,ou=people,dc=example,dc=test\nobjectClass: inetOrgPerson\nuid: must\ncn: must\nsn: Doe\nuserPassword: %s\npwdReset: TRUE\n\n' "$password"
	# Sam is in Inner, which is in Outer, which is in Inner again. The seven others are in one another, and robin is in the first.
	group() { printf 'dn: cn=%s,dc=example,dc=test\nobjectClass: groupOfNames\ncn: %s\n' "$1" "$1"; shift; printf 'member: %s,dc=example,dc=test\n' "$@"; echo; }
	group Inner uid=sam,ou=people cn=Outer
	group Outer cn=Inner
	group Other uid=robin,ou=people
	group Deep1 uid=robin,ou=people
	for i in 2 3 4 5 6 7; do group "Deep$i" "cn=Deep$((i - 1))"; done
} >people.ldif
slapadd -f slapd.conf -l people.ldif
exec slapd -f slapd.conf -h 'ldap:/// ldaps:///' -d 0
