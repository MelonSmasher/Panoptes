import { definePage } from "../../../shell/pages";

export default definePage({ path: "/address/:ip", load: () => import("./AddressPage") });
