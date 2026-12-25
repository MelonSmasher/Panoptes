import { definePage } from "../../../shell/pages";

export default definePage({ path: "/report", load: () => import("./ReportPage") });
