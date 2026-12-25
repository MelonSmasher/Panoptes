import { definePage } from "../../../shell/pages";

export default definePage({ path: "/range/:id", load: () => import("./RangePage") });
