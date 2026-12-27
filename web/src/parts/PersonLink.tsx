import { Link } from "react-router";
import { visible } from "../text/untrusted";
import { Untrusted } from "../text/Untrusted";

/** The page of an account, or of a name that somebody has said by hand. The name can have any character, so it isn't a part of the path. */
export const personPath = (name: string): string => `/person?${new URLSearchParams({ name })}`;

/**
 * A person's name that leads to their devices. If a directory has said their full name, that comes first, and the account beside it, but not
 * where the same person is named again and again: there, it shows on hover.
 */
export function PersonLink({ name, fullName, short }: { name: string; fullName?: string; short?: boolean }) {
  return (
    <>
      <Link className="person" to={personPath(name)} title={short && fullName ? visible(name) : undefined}>
        <Untrusted text={fullName || name} />
      </Link>
      {fullName && !short && (
        <>
          {" "}
          (<Untrusted text={name} />)
        </>
      )}
    </>
  );
}
