/** What the ways of collecting are called. One that isn't here is shown as the server names it. */
const names: Record<string, string> = {
  arp_sweep: "ARP sweep",
  arp_refresh: "check of known hosts",
  ip_sweep: "IP sweep",
  ipv6_probe: "IPv6 probe",
  neighbor_table: "neighbor table",
  reverse_dns: "reverse DNS",
  arp: "ARP",
  dhcp: "DHCP",
  dhcpv6: "DHCPv6",
  mdns: "mDNS",
  ssdp: "SSDP",
  netbios: "NetBIOS",
  ndp: "neighbor discovery",
  lldp: "LLDP",
  cdp: "CDP",
  snmp_system: "what it says about itself",
  snmp_interfaces: "ports and VLANs",
  snmp_fdb: "what's plugged in where",
  snmp_neighbors: "ARP and IPv6 neighbors",
  snmp_lldp: "neighbors that speak LLDP",
  snmp_cdp: "neighbors that speak CDP",
  snmp_edp: "neighbors that speak EDP, Extreme's own",
  snmp_addresses: "its own addresses",
};

export const methodName = (method: string): string => names[method] ?? method;

/** What an eye can listen for, and what that tells. */
export const protocols: { value: string; about: string }[] = [
  { value: "arp", about: "who has which address" },
  { value: "dhcp", about: "names, and what kind of system it is" },
  { value: "dhcpv6", about: "the same for IPv6" },
  { value: "mdns", about: "names and services, mostly of Apple devices, printers and TVs" },
  { value: "ssdp", about: "UPnP devices, such as routers and speakers" },
  { value: "netbios", about: "names of Windows hosts" },
  { value: "ndp", about: "who has which IPv6 address" },
  { value: "lldp", about: "which switch and port the eye is on" },
  { value: "cdp", about: "the same, from Cisco switches" },
];
