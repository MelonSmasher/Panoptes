/** What people call a protocol. One that isn't here goes by the server's name for it. */
const names: Record<string, string> = {
  rdp: "Remote Desktop", smb: "SMB", ssh: "SSH", http: "Web", https: "Web", ftp: "FTP", telnet: "Telnet", dns: "DNS", ipp: "Printing", jetdirect: "Printing", rtsp: "Video",
  redis: "Redis", mysql: "MySQL", postgresql: "PostgreSQL", mssql: "SQL Server", mongodb: "MongoDB", memcached: "Memcached", elasticsearch: "Elasticsearch", vnc: "VNC", snmp: "SNMP",
  netbios: "NetBIOS", mdns: "mDNS", upnp: "UPnP", ssdp: "UPnP", ntp: "NTP", smtp: "Mail", imap: "Mail", pop3: "Mail", ldap: "LDAP", mqtt: "MQTT", winrm: "WinRM", sip: "Telephony", nfs: "NFS", ike: "VPN",
};

export const protocolName = (protocol: string): string => names[protocol] ?? (protocol || "Something unknown");
