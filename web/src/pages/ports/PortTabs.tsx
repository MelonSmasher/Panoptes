import { Tabs } from "../../parts/Tabs";

const tabs = [
  { to: "/ports", name: "Ports", end: true },
  { to: "/ports/vlans", name: "VLANs" },
];

/** The two lists of what all switches have. */
export const PortTabs = () => <Tabs label="All switches" groups={[tabs]} />;
