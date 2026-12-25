import { useEffect } from "react";
import { visible } from "../text/untrusted";

/** Names the browser tab. The title may contain text from the network. */
export function useTitle(title?: string) {
  useEffect(() => {
    document.title = title ? `${visible(title)} – Panoptes` : "Panoptes";
  }, [title]);
}
