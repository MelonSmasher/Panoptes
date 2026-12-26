import type { ReactNode } from "react";
import { Table } from "../../../parts/Table";
import { called } from "../../../parts/words";
import { Untrusted } from "../../../text/Untrusted";
import type { Device, Report } from "../data/types";
import { Ago, At } from "../parts/Ago";
import { Pivot } from "../parts/Pivot";

/** Everything that's known about it, with who said so and since when. */
export function Provenance({ device }: { device: Device }) {
  return (
    <details className="provenance">
      <summary>Who said so, and since when</summary>
      <div className="provenance__facts">
        <Facts title="Addresses" columns={["Address", "Space", "Held", "Reported by"]}>
          {device.bindings.map((b) => (
            <tr key={`${b.space.id} ${b.ip} ${b.from.getTime()}`} className={b.to ? "facts__past" : undefined}>
              <th scope="row">
                <Pivot filter="ip" value={b.ip} />
                {b.contested && <strong className="facts__alarm">Another device is using this address too</strong>}
              </th>
              <td>
                <Pivot filter="aspace" value={b.space.name} />
              </td>
              <td>
                {b.to ? (
                  <>
                    <At date={b.from} /> to <At date={b.to} />
                  </>
                ) : (
                  <>
                    Since <At date={b.from} />
                  </>
                )}
              </td>
              <td>
                <Reports reports={b.reports} />
              </td>
            </tr>
          ))}
        </Facts>
        {device.macs.length > 0 ? (
          <Facts title="MAC addresses" columns={["Address", "Vendor", "Reported by"]}>
            {device.macs.map((m) => (
              <tr key={m.mac}>
                <th scope="row">
                  <Pivot filter="mac" value={m.mac} />
                </th>
                <td>
                  {m.randomized ? (
                    "None, because the address is randomized"
                  ) : m.vendor ? (
                    <Pivot filter="vendor" value={m.vendor} />
                  ) : m.probably ? (
                    <>
                      Probably <Pivot filter="vendor.probably" value={m.probably.name} />
                    </>
                  ) : (
                    "Not registered"
                  )}
                </td>
                <td>
                  <Reports reports={m.reports} />
                </td>
              </tr>
            ))}
          </Facts>
        ) : (
          <section>
            <h2>MAC addresses</h2>
            <p>
              None seen yet. The device answers on a routed network, so only its IP address is known. It could turn out to
              be a device that's already listed.
            </p>
          </section>
        )}
        {device.hostnames.length > 0 && (
          <Facts title="Names" columns={["Name", "Reported by"]}>
            {device.hostnames.map((h) => (
              <tr key={h.name}>
                <th scope="row">
                  <Pivot filter="hostname" value={h.name} />
                  {h.primary && device.hostnames.length > 1 && <span className="facts__aside">primary</span>}
                </th>
                <td>{h.reports.length > 0 ? <Reports reports={h.reports} /> : "Set by hand"}</td>
              </tr>
            ))}
          </Facts>
        )}
        {device.dhcp.length > 0 && (
          <Facts title="What it says over DHCP" columns={["Field", "Value"]}>
            {device.dhcp.map(({ filter, value }) => (
              <tr key={filter}>
                <th scope="row">{dhcpFields[filter] ?? filter}</th>
                <td>
                  <Pivot filter={filter} value={value} />
                </td>
              </tr>
            ))}
          </Facts>
        )}
      </div>
    </details>
  );
}

const dhcpFields: Record<string, string> = {
  "dhcp.hostname": "Hostname",
  "dhcp.vendor_class": "Vendor class",
  "dhcp.fingerprint": "Options asked for",
};

function Facts({ title, columns, children }: { title: string; columns: string[]; children: ReactNode }) {
  return (
    <section>
      <h2>{title}</h2>
      <Table label={title} columns={columns}>
        {children}
      </Table>
    </section>
  );
}

/** What a method is called. One that isn't here is shown as the server names it. */
const methods: Record<string, string> = {
  arp_sweep: "ARP sweep",
  arp_refresh: "ARP refresh",
  ip_sweep: "IP sweep",
  ipv6_probe: "IPv6 probe",
  neighbor_table: "neighbor table",
  rdns: "reverse DNS",
  arp: "ARP",
  dhcp: "DHCP",
  dhcpv6: "DHCPv6",
  mdns: "mDNS",
  ssdp: "SSDP",
  netbios: "NetBIOS",
  nd: "neighbor discovery",
  snmp_system: "SNMP",
  snmp_interfaces: "its list of ports",
  snmp_fdb: "its forwarding table",
  snmp_neighbors: "its neighbor tables",
  snmp_lldp: "LLDP",
  snmp_cdp: "CDP",
  snmp_edp: "EDP",
  snmp_addresses: "its own addresses",
};

function Reports({ reports }: { reports: Report[] }) {
  return (
    <ul>
      {reports.map((r) => (
        <li key={`${r.method} ${r.eye.id}`}>
          {/* No eye has heard that. */}
          {r.method === "lease" ? "DHCP lease" : <><Pivot filter={r.method.startsWith("snmp_") ? "switch" : "eye"} value={r.eye.name || r.eye.id} label={called(r.eye, r.method.startsWith("snmp_") ? "switch" : "eye")} /> by <Untrusted text={methods[r.method] ?? r.method} /></>},{" "}
          <Ago date={r.lastSeen} />
        </li>
      ))}
    </ul>
  );
}
