import { definePage } from "../../../shell/pages";

export default definePage({ path: "/ports/vlans", load: () => import("./VlansPage") });
