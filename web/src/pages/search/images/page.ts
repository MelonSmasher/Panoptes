import { definePage } from "../../../shell/pages";

export default definePage({ path: "/images", load: () => import("./ImagesPage") });
