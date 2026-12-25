import { useQuery } from "@tanstack/react-query";
import { useSession } from "../../../auth/SessionGate";
import { ErrorNotice, Notice } from "../../../shell/Notice";
import { useSearchApi } from "../data/context";
import { Banner } from "../parts/Banner";
import { offTitle, WhyOff } from "../parts/SearchOff";

/** The device's document in the search index. */
export function RawData({ id }: { id: string }) {
  const api = useSearchApi();
  const { searchOff } = useSession().session;
  const { data, error, refetch } = useQuery({
    queryKey: ["document", id],
    queryFn: ({ signal }) => api.document(id, signal),
    enabled: !searchOff,
  });
  if (searchOff) {
    return (
      <Notice title={offTitle}>
        <p>Here you'd see the document that searches run on.</p>
        <WhyOff />
      </Notice>
    );
  }
  if (error) return <ErrorNotice error={error} onRetry={() => void refetch()} />;
  if (data === undefined) return <p role="status">Loading the document…</p>;
  return (
    <>
      <p className="device__about">This is the document that searches run on.</p>
      <Banner data={JSON.stringify(data, null, 2)} />
    </>
  );
}
