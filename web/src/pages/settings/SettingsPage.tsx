import { Link, Navigate, Route, Routes, useLocation } from "react-router";
import { useSession } from "../../auth/SessionGate";
import { Area, type AreaPart } from "../../parts/Area";
import { Section } from "../../parts/Section";
import { Version } from "../../shell/Version";
import { Account } from "./account/Account";
import { Changes } from "./changes/Changes";
import { DirectoryComputers } from "./computers/DirectoryComputers";
import { Exclusions } from "./exclusions/Exclusions";
import { EveryPort, useHasEveryPort } from "./everyport/EveryPort";
import { DhcpServers } from "./dhcp/DhcpServers";
import { AddEye } from "./eyes/AddEye";
import { EyePage } from "./eyes/EyePage";
import { Eyes } from "./eyes/Eyes";
import { Keys } from "./keys/Keys";
import { ScriptKeys } from "./keys/ScriptKeys";
import { SignInServers } from "./keys/SignInServers";
import { WhoseSettings } from "./keys/WhoseSettings";
import { Macs } from "./macs/Macs";
import { OldDevices } from "./old/OldDevices";
import { People } from "./people/People";
import { Ports } from "./ports/Ports";
import { Ranges } from "./ranges/Ranges";
import { SignIn } from "./sign-in/SignIn";
import { DeviceLogins } from "./single/DeviceLogins";
import { singleDevicesShown } from "./single/shown";
import { Sites } from "./sites/Sites";
import { Switches } from "./switches/Switches";
import { Tags } from "./tags/Tags";
import { Visitors } from "./visitors/Visitors";
import { WifiNames } from "./wifi/WifiNames";
import { Workers } from "./workers/Workers";

const tags: AreaPart = { path: "tags", name: "Automatic tags", page: <Tags /> };
const dhcp: AreaPart = { path: "dhcp", name: "DHCP servers", page: <DhcpServers /> };

/** What administrators see, in groups that belong together: how Panoptes looks, what it makes of the devices, and who gets in. */
const adminGroups = ["Scanning", "Devices", "Access"];
const forAdmins: AreaPart[][] = [
  [
    {
      path: "eyes",
      name: "Eyes",
      page: (
        <Routes>
          <Route index element={<Eyes />} />
          <Route path="add" element={<AddEye />} />
          <Route path=":id" element={<EyePage />} />
        </Routes>
      ),
    },
    { path: "workers", name: "Workers", page: <Workers /> },
    { path: "sites", name: "Sites", page: <Sites /> },
    { path: "ranges", name: "Ranges", page: <Ranges /> },
    { path: "switches", name: "Network gear", page: <Switches /> },
    ...(singleDevicesShown ? [{ path: "snmp-logins", name: "SNMP logins", page: <DeviceLogins /> }] : []),
    { path: "exclusions", name: "Exclusions", page: <Exclusions /> },
  ],
  [
    tags,
    { path: "visitors", name: "Visitors", page: <Visitors /> },
    { path: "sign-in-servers", name: "Network sign-ins", page: <SignInServers /> },
    { path: "directory-computers", name: "Directory computers", page: <DirectoryComputers /> },
    { path: "whose", name: "Whose devices are", page: <WhoseSettings /> },
    { path: "old-devices", name: "Old devices", page: <OldDevices /> },
    dhcp,
    { path: "ports", name: "Common ports", page: <Ports /> },
    { path: "wifi", name: "Wi-Fi names", page: <WifiNames /> },
    { path: "macs", name: "MAC addresses", page: <Macs /> },
  ],
  [
    { path: "people", name: "People", page: <People /> },
    { path: "sign-in", name: "Signing in", page: <SignIn /> },
    { path: "keys", name: "Lookup keys", page: <Keys /> },
    { path: "script-keys", name: "Script keys", page: <ScriptKeys /> },
    { path: "changes", name: "Log of changes", page: <Changes /> },
  ],
];

const forEveryone: AreaPart[][] = [[{ path: "account", name: "Your account", page: <Account /> }]];

/** The admin area, which stays out of the way of searching. */
export default function SettingsPage() {
  const { role } = useSession().session;
  return role === "admin" ? <ForAdmins /> : <Parts role={role} groups={role === "member" ? [...forEveryone, [dhcp, tags]] : [...forEveryone, [tags]]} />;
}

const everyPort: AreaPart = { path: "every-port", name: "Every port", page: <EveryPort /> };

/** Scanning every port is in the menu once any device can have it. Whoever has the link from before reads that it isn't available. */
function ForAdmins() {
  const has = useHasEveryPort();
  const at = useLocation().pathname;
  if (has === undefined && at.startsWith(`/settings/${everyPort.path}`)) return <p role="status">Loading the settings…</p>;
  const [scanning, ...others] = forAdmins as [AreaPart[], ...AreaPart[][]];
  const after = scanning.findIndex((part) => part.path === "switches") + 1;
  return <Parts role="admin" groups={[has ? scanning.toSpliced(after, 0, everyPort) : scanning, ...others, ...forEveryone]} unlisted={has ? [] : [everyPort]} />;
}

function Parts({ role, groups, unlisted = [] }: { role: string; groups: AreaPart[][]; unlisted?: AreaPart[] }) {
  const parts = groups.flat();
  return (
    <Area label="Settings" base="/settings" groups={groups} names={role === "admin" ? adminGroups : undefined} menu="All settings" foot={<Version />}>
      <Routes>
        <Route index element={<Navigate to={parts[0]!.path} replace />} />
        {[...parts, ...unlisted].map(({ path, page }) => (
          <Route key={path} path={`${path}/*`} element={page} />
        ))}
        <Route path="*" element={<Missing admin={role === "admin"} />} />
      </Routes>
    </Area>
  );
}

function Missing({ admin }: { admin: boolean }) {
  const title = admin ? "There's no such setting" : "Only administrators can see this";
  return (
    <Section title={title}>
      <p>
        {!admin && "Ask one of them to change it, or to make you an administrator. "}
        <Link to="/settings">Go to the settings you have</Link>
      </p>
    </Section>
  );
}
