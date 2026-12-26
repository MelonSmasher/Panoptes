import type { Service } from "../data/types";

/** What people call a protocol. One that isn't here goes by the server's name for it. */
const names: Record<string, string> = {
  rdp: "Remote Desktop", smb: "SMB", ssh: "SSH", http: "Web", https: "Web", ftp: "FTP", telnet: "Telnet", dns: "DNS", ipp: "Printing", jetdirect: "Printing", rtsp: "Video",
  redis: "Redis", mysql: "MySQL", postgresql: "PostgreSQL", mssql: "SQL Server", mongodb: "MongoDB", memcached: "Memcached", elasticsearch: "Elasticsearch", vnc: "VNC", snmp: "SNMP",
  netbios: "NetBIOS", "netbios-ssn": "SMB over NetBIOS", mdns: "mDNS", upnp: "UPnP", ssdp: "UPnP", ntp: "NTP", smtp: "Mail", imap: "Mail", pop3: "Mail", ldap: "LDAP", mqtt: "MQTT", winrm: "WinRM", sip: "Telephony", nfs: "NFS", ike: "VPN",
};

export const protocolName = (protocol: string): string => names[protocol] ?? (protocol || "Something unknown");

/**
 * What's usually behind a TCP port, in the middle of a sentence. Only numbers that hardly anything else uses are here. Nobody has checked
 * it on the device, so it's only for people to read: no filter, no fact and no vulnerability goes by it.
 */
const usual: Record<number, string> = {
  88: "sign-in (Kerberos)", 111: "NFS", 135: "Windows RPC", 139: "SMB over NetBIOS", 389: "directory (LDAP)", 427: "printer and server discovery (SLP)", 445: "SMB", 464: "password changes (Kerberos)",
  514: "remote shell or syslog", 515: "printing", 548: "Apple file sharing", 593: "Windows RPC", 636: "directory (LDAP)", 902: "VMware", 1433: "SQL Server", 1521: "Oracle database", 1723: "VPN (PPTP)",
  1935: "video", 2049: "NFS", 3260: "network storage (iSCSI)", 3268: "directory (LDAP)", 3269: "directory (LDAP)", 3389: "Remote Desktop", 5060: "telephony", 5061: "telephony", 5985: "remote management of Windows",
  5986: "remote management of Windows", 7680: "Windows update sharing", 8291: "MikroTik management", 9100: "printing", 10050: "Zabbix agent", 10051: "Zabbix server", 37777: "Dahua camera", 62078: "iPhone sync",
};

/** What's usually there, for a port that's open and says nothing. */
export const usuallyAt = ({ port, transport, protocol, data }: Pick<Service, "port" | "transport" | "protocol" | "data">): string | undefined =>
  transport === "tcp" && !protocol && !data ? usual[port] : undefined;
