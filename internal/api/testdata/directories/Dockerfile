# Two real directories, for tests only: Samba as an Active Directory domain, and OpenLDAP with its password policy.
FROM debian:trixie-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends samba samba-ad-dc samba-ad-provision winbind krb5-user slapd ldap-utils \
	&& rm -rf /var/lib/apt/lists/* /etc/samba/smb.conf
COPY samba.sh openldap.sh /
