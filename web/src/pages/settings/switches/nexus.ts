import type { Switch } from "../data/types";

const devices = (one?: Switch) => one?.collectors.find((c) => c.method === "snmp_fdb")?.message ?? "";

/** Whether it's a Nexus where somebody can say if the devices of each VLAN are read. The eye says that in these words: see internal/snmp/rules. */
export const canReadByVLAN = (one?: Switch) => /read VLAN by VLAN|not asked, because |devices of (VLAN 1|each VLAN)|\bits (\d+ )?VLANs/.test(devices(one));
