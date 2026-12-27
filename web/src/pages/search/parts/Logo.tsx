import { useState } from "react";

/**
 * A logo from the folder of whoever runs Panoptes. It stands before the words that say the same, so it has none of its
 * own, and never in place of our symbol: five devices with the same logo are a router, two switches and two access points.
 */
export function Logo({ of: { logo }, here = true, boxed = false }: { of: { logo?: string }; here?: boolean; /** All are equally wide, so that the words after them line up. */ boxed?: boolean }) {
  const [broken, setBroken] = useState("");
  if (!logo || broken === logo) return null;
  return <img className={`logo${here ? "" : " logo--was"}${boxed ? " logo--boxed" : ""}`} src={logo} alt="" onError={() => setBroken(logo)} />;
}
