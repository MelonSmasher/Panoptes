import { definePage } from "../../shell/pages";

export default definePage({ path: "/map/:site?", load: () => import("./MapPage"), nav: { label: "Map", to: "/map", order: 3 } });
