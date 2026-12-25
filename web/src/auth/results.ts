import { capital } from "../parts/words";

/** What to say when somebody comes back from the provider. The server chooses the word, but anybody can write one into a link. */
const results: Record<string, (provider: string) => string> = {
  waiting: (provider) => `${provider} knows who you are, but nobody here does yet. An administrator has to let you in. After that, sign in the same way.`,
  full: () => "Nobody here knows you yet, and too many people are waiting to be let in already. Ask an administrator.",
  disabled: () => "Your account here is disabled. An administrator can enable it again.",
  no_group: (provider) => `${provider} knows who you are, but none of your groups there lets you in here any more. Ask an administrator, or whoever looks after those groups.`,
  unclear_groups: (provider) => `${provider} didn't say which groups you're in. Your role here depends on them, so you can't go on. Ask an administrator, or whoever looks after ${provider}.`,
  too_many_groups: (provider) => `You're in more groups than ${provider} can name, so nobody here knows which role you have. Whoever looks after it can have it send app roles, or only the groups that count here.`,
  other_domain: (provider) => `That account at ${provider} isn't from the organization that uses this. Choose another one there.`,
  fewer_rights: () => "Your groups give you less here than before, so you've been signed out. Sign in again to go on with what you have now.",
  cancelled: (provider) => `You didn't finish signing in at ${provider}.`,
  expired: () => "That took longer than ten minutes, or the page was opened twice. Try again.",
  failed: (provider) => `${provider} couldn't be asked, or its answer wasn't right. The server's log says why.`,
  busy: () => "There were too many tries. Wait a minute, and try again.",
  taken: () => "Somebody here signs in as that person already.",
  another_person: (provider) => `Somebody else signed in at ${provider}. It has to be whoever you are here.`,
  not_fresh: (provider) => `${provider} let you through without asking, or didn't say when you last signed in there. Trying again won't help.`,
  used: () => "Somebody has been this way already. Open it again from the window that you came from.",
  signed_out: () => "Your session ended before that was done. Sign in, and try again.",
};

export function resultWords(result: string, provider?: string): string {
  if (!Object.hasOwn(results, result)) return "That didn't work. Try again.";
  return provider ? results[result]!(provider) : capital(results[result]!("the provider"));
}
