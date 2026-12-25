import { Pivot } from "./Pivot";

/** The tags that Panoptes gave a device because of its services. Users' tags are elsewhere. */
export function RuleTags({ tags }: { tags: string[] }) {
  if (tags.length === 0) return null;
  return (
    <div className="rule-tags">
      <span className="rule-tags__whose">Tagged by Panoptes</span>
      <ul aria-label="Tags by Panoptes">
        {tags.map((tag) => (
          <li className="tag" key={tag}>
            <Pivot filter="tag" value={tag} />
          </li>
        ))}
      </ul>
    </div>
  );
}
