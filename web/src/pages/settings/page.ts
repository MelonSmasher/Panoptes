import { definePage } from "../../shell/pages";

export default definePage({
  path: "/settings/*",
  load: () => import("./SettingsPage"),
  nav: { label: "Settings", to: "/settings", order: 9 },
});
