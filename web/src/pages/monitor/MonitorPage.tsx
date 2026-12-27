import { Navigate, Route, Routes } from "react-router";
import { useSession } from "../../auth/SessionGate";
import { Area, type AreaPart } from "../../parts/Area";
import { Alerts } from "./alerts/Alerts";
import { Channels } from "./channels/Channels";
import { Events } from "./events/Events";
import { Refused } from "./refused/Refused";
import { Rules } from "./rules/Rules";
import { Sent } from "./sent/Sent";
import { Updates } from "./updates/Updates";

const forEveryone: AreaPart[] = [
  { path: "events", name: "Events", page: <Events /> },
  { path: "updates", name: "Updates", page: <Updates /> },
];

const forAdmins: AreaPart[] = [
  { path: "refused", name: "Refused sign-ins", page: <Refused /> },
  { path: "alerts", name: "Alerts", page: <Alerts /> },
  { path: "rules", name: "Rules", page: <Rules /> },
  { path: "channels", name: "Channels", page: <Channels /> },
  { path: "sent", name: "Sent", page: <Sent /> },
];

/** What happens on the networks, and who's told about it. */
export default function MonitorPage() {
  const { role } = useSession().session;
  const parts = role === "admin" ? [...forEveryone, ...forAdmins] : forEveryone;
  return (
    <Area label="Monitor" base="/monitor" groups={[parts]}>
      <Routes>
        {parts.map(({ path, page }) => (
          <Route key={path} path={`${path}/*`} element={page} />
        ))}
        <Route path="*" element={<Navigate to="/monitor/events" replace />} />
      </Routes>
    </Area>
  );
}
