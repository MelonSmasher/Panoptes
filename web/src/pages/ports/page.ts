import { definePage } from "../../shell/pages";

export default definePage({ path: "/ports", load: () => import("./PortsPage"), nav: { label: "Ports", order: 3.5 } });
