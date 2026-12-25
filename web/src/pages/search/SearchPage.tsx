import { useSearchParams } from "react-router";
import { useSession } from "../../auth/SessionGate";
import { Home } from "./home/Home";
import { SearchOff } from "./parts/SearchOff";
import { Results } from "./results/Results";

/** The front door: the query bar and an overview at first, and results once there's a query. */
export default function SearchPage() {
  const [params] = useSearchParams();
  const { searchOff } = useSession().session;
  const query = params.get("q");
  const page = Math.max(1, Math.trunc(Number(params.get("page"))) || 1);
  if (query === null) return <Home />;
  return searchOff ? <SearchOff /> : <Results query={query} page={page} />;
}
