import { definePage } from "../../shell/pages";

export default definePage({ path: "/filters", load: () => import("./FiltersPage") });
