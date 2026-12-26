/** Where somebody has to be to use a vulnerability, by the letters that CVSS has for it. From anywhere needs no word. */
const places = new Map([
  ["A", "has to be in the same network"],
  ["L", "has to be on the device already"],
  ["P", "has to be right at the device"],
]);

/** What a CVSS vector says that somebody needs to use a vulnerability, as a sentence. It's empty if they need nothing, or if it doesn't say. */
export function needsOf(vector: string): string {
  const parts = new Map(
    vector.split("/").map((part): [string, string] => {
      const [name = "", value = ""] = part.split(":", 2);
      return [name, value];
    }),
  );
  const place = places.get(parts.get("AV") ?? "");
  const rights = parts.get("PR") ?? "";
  const signIn = parts.get("Au") ?? ""; // that's what version 2 has
  const account = rights === "H" ? "needs an administrator's account on the device" : rights === "L" || signIn === "S" || signIn === "M" ? "needs an account on the device" : undefined;
  const needs = [place, account].filter(Boolean).join(", and ");
  return needs && `Whoever uses it ${needs}.`;
}
