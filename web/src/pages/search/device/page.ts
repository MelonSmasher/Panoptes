import { definePage } from "../../../shell/pages";

export default definePage({ path: "/device/:id/:tab?", load: () => import("./DevicePage") });
