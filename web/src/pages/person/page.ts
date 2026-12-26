import { definePage } from "../../shell/pages";

export default definePage({ path: "/person", load: () => import("./PersonPage") });
