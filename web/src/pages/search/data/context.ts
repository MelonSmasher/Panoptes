import { defineSource } from "../../../api/source";
import { sampled, sampleIsFull, sampleIsNew, sampleTriesEveryPort } from "../../../auth/sample";
import { createSampleApi } from "./sample";
import { serverApi } from "./server";
import type { SearchApi } from "./types";

const [useSearchApi, Source, searchApiFor] = defineSource<SearchApi>((transport) =>
  import.meta.env.VITE_SAMPLE === "true" ? sampled(createSampleApi(Date.now(), sampleIsNew(), sampleIsFull(), sampleTriesEveryPort())) : serverApi(transport),
);

/** Where the pages get their data: the server, or made-up devices in a sample build. */
export { useSearchApi };

/** The same, for whatever else needs to search, such as the sample of the alert rules. */
export { searchApiFor };

/** Supplies another source of data, for tests. */
export const SearchApiProvider = Source.Provider;
