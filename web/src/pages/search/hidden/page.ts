import { definePage } from "../../../shell/pages";

export default definePage({ path: "/hidden", load: () => import("./HiddenPage") });
