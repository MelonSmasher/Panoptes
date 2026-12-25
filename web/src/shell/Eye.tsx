export type EyeState = "open" | "half" | "closed";

/** Solid is seen, hollow is gone, and half of each is in between. */
const shapes: Record<EyeState, React.ReactNode> = {
  open: <circle cx="10" cy="7" r="7" />,
  half: <path fillRule="evenodd" d="M10 0a7 7 0 1 1 0 14A7 7 0 0 1 10 0Zm0 2v10a5 5 0 0 0 0-10Z" />,
  closed: <path fillRule="evenodd" d="M10 0a7 7 0 1 1 0 14A7 7 0 0 1 10 0Zm0 2a5 5 0 1 0 0 10 5 5 0 0 0 0-10Z" />,
};

/** A mark that shows whether something is being seen. Say the same in words next to it. */
export function Eye({ state }: { state: EyeState }) {
  return (
    <svg className={`eye eye--${state}`} viewBox="0 0 20 14" width="20" height="14" aria-hidden="true">
      {shapes[state]}
    </svg>
  );
}
