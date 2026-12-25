/** The mark: one of Argus's eyes, wide open. */
export function Ocellus({ size }: { size: number }) {
  return (
    <svg className="ocellus" width={size} height={size} viewBox="0 0 26 26" aria-hidden="true">
      <circle cx="13" cy="13" r="13" fill="#e4000f" />
      <circle cx="13" cy="13" r="5.5" fill="#000" />
    </svg>
  );
}
