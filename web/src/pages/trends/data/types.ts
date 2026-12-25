// What the trends page needs from the server. Days are in UTC, and written as 2026-12-22.

export interface TrendsApi {
  /** The built-in ones, and the saved searches that are tracked. */
  trends(signal?: AbortSignal): Promise<{ trends: Trend[]; keptDays: number }>;
  course(request: CourseRequest, signal?: AbortSignal): Promise<Course>;
  /** What's different between two days, the biggest differences first. */
  compare(from: string, until: string, signal?: AbortSignal): Promise<Comparison>;
  /**
   * Counts a saved search from now on, by these filters too. One that's counted already keeps the
   * filters that it has, apart from those to remove, whose numbers are deleted.
   */
  track(savedSearchId: string, filters: string[], remove?: string[]): Promise<void>;
  /** Stops that, and forgets the numbers. */
  untrack(savedSearchId: string): Promise<void>;
}

export interface Trend {
  /** Such as status or port, or for a tracked search, its ID. */
  id: string;
  name: string;
  /** Set for a tracked search, which also has a series for each of its filters. */
  search?: { id: string; name: string };
  filters: string[];
  /** Empty if there are no numbers yet. */
  firstDay: string;
  lastDay: string;
  /** Why it can't be counted any more, in the server's words. Its numbers from before that are still there. */
  problem?: string;
}

export interface Period {
  /** Both days are in it. */
  from: string;
  until: string;
}

export interface CourseRequest {
  trendId: string;
  /** One of a tracked search's filters. Empty for how many devices it finds. */
  filter: string;
  period: Period;
  compareWith?: Period;
}

export interface Course {
  period: Stretch;
  /** Lines for the same values in the same order. */
  compared?: Stretch;
  /** When a tracked search was changed. The numbers before and after are about different things. */
  changes: { day: string; query: string }[];
}

export interface Stretch {
  days: Day[];
  lines: Line[];
}

export interface Day {
  day: string;
  /** Not set if nobody counted. */
  counted?: Date;
  /** It's over, and was counted to its end. */
  complete: boolean;
  /** Eyes that were offline for a part of it, so that fewer devices may have been seen. */
  outages: { eye: string; site: string; minutes: number }[];
}

export interface Line {
  value: string;
  label: string;
  /** Finds these devices as of now. Empty if no query can. */
  query: string;
  /** One for each day. Not set if nobody knows, which isn't 0. */
  devices: (number | undefined)[];
  average?: number;
}

export interface Comparison {
  from?: Day;
  until?: Day;
  differences: Difference[];
  more: boolean;
  newQuery: string;
  goneQuery: string;
}

export interface Difference {
  trendId: string;
  filter: string;
  value: string;
  label: string;
  before: number;
  after: number;
  query: string;
  /** Finds those that are new since the first day. Empty if that can't be told. */
  newQuery: string;
}
