import { definePage } from "../../shell/pages";

export default definePage({
  path: "/monitor/*",
  load: () => import("./MonitorPage"),
  nav: { label: "Monitor", to: "/monitor", order: 5 },
});
