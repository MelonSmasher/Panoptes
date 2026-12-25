import { definePage } from "../../shell/pages";

export default definePage({ path: "/trends", load: () => import("./TrendsPage"), nav: { label: "Trends", order: 4 } });
