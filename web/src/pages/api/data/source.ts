import { queryOptions } from "@tanstack/react-query";
import { defineSource } from "../../../api/source";
import { sampled } from "../../../auth/sample";
import { searchApiFor } from "../../search/data/context";
import { createSamplePrograms } from "./sample";
import { serverApi } from "./server";
import type { ProgramsApi } from "./types";

const [useProgramsApi, Source] = defineSource<ProgramsApi>((transport) => (import.meta.env.VITE_SAMPLE === "true" ? sampled(createSamplePrograms(searchApiFor(transport))) : serverApi(transport)));

export { useProgramsApi };

/** Supplies another source of data, for tests. */
export const ProgramsApiProvider = Source.Provider;

/** They only change with the server. */
export const callsQuery = (api: ProgramsApi) => queryOptions({ queryKey: ["programs", "calls"], queryFn: ({ signal }) => api.calls(signal), staleTime: Infinity });
