import { definePage } from "../../../shell/pages";

export default definePage({ path: "/searches", load: () => import("./SavedPage") });
