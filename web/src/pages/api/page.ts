import { definePage } from "../../shell/pages";

// Below /api/ is the server's.
export default definePage({
  path: "/api-calls",
  load: () => import("./ApiPage"),
  nav: { label: "API", order: 7, only: "admin" },
});
