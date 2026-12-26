import { Link } from "react-router";
import { Untrusted } from "../text/Untrusted";

/** The page of an account, or of a name that somebody has said by hand. The name can have any character, so it isn't a part of the path. */
export const personPath = (name: string): string => `/person?${new URLSearchParams({ name })}`;

/** A person's name that leads to their devices. If a directory has said their full name, that comes first, and the account beside it. */
export function PersonLink({ name, fullName }: { name: string; fullName?: string }) {
  return (
    <>
      <Link className="person" to={personPath(name)}>
        <Untrusted text={fullName || name} />
      </Link>
      {fullName && (
        <>
          {" "}
          (<Untrusted text={name} />)
        </>
      )}
    </>
  );
}
