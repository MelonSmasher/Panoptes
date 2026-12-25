import { definePage } from "../../shell/pages";

export default definePage({ path: "/", load: () => import("./SearchPage") });
