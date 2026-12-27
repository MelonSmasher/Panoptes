/**
 * Waits until a page is up to date after somebody else was faster, so that whoever presses Cancel and Edit then opens what's there now.
 * But not for long: a list that's slow, or never comes, mustn't keep the notice about it from them.
 */
export const refreshed = (refresh: Promise<unknown>): Promise<unknown> => Promise.race([refresh, new Promise((resolve) => setTimeout(resolve, 500))]);
