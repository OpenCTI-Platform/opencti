import { useSyncExternalStore } from 'react';
import { allMenuEntries } from '../nav/menuEntries';

/**
 * One visited page. It stays in the browser after sign out: ids and paths only, never the name of an entity.
 * `via` is the relationship followed to get there, when there is one.
 */
export interface Visit {
  path: string;
  entityId?: string;
  via?: string;
  /** Time of the visit, unique in the history. */
  at: number;
}

const MAX_VISITS = 40;

// One history per user: it must not show to the next person using this browser.
let storageKey = '';

const read = (): Visit[] => {
  try {
    return JSON.parse(localStorage.getItem(storageKey) ?? '[]');
  } catch {
    return [];
  }
};

let visits: Visit[] = [];
let pendingVia: string | undefined;
const listeners = new Set<() => void>();

const save = (next: Visit[]) => {
  visits = next.slice(-MAX_VISITS);
  try {
    localStorage.setItem(storageKey, JSON.stringify(visits));
  } catch {
    // Storage refused (private mode, quota): the history lasts as long as the tab.
  }
  listeners.forEach((listener) => listener());
};

/** To call before anything else, with the signed in user. */
export const openHistoryOf = (userId: string) => {
  const key = `navigation-history-${userId}`;
  if (key === storageKey) return;
  storageKey = key;
  visits = read();
  listeners.forEach((listener) => listener());
};

/** Says which relationship the next navigation follows (set by the palette). */
export const announceVia = (via: string) => {
  pendingVia = via;
};

/** Menu label of a page that is not about one entity. */
export const pageLabelOf = (pathname: string) => {
  const entry = allMenuEntries
    .filter(({ path }) => pathname === path || pathname.startsWith(`${path}/`))
    .sort((a, b) => b.path.length - a.path.length)[0];
  return entry && (entry.path !== '/dashboard' || pathname === '/dashboard') ? entry.label : undefined;
};

export const recordVisit = (visit: Omit<Visit, 'at' | 'via'>) => {
  const last = visits.at(-1);
  const same = last && (visit.entityId ? last.entityId === visit.entityId : last.path === visit.path);
  if (same) {
    // Tabs and sub pages of one entity are one step.
    save([...visits.slice(0, -1), { ...last, ...visit, at: Date.now() }]);
  } else {
    save([...visits, { ...visit, via: visit.entityId ? pendingVia : undefined, at: Math.max(Date.now(), (last?.at ?? 0) + 1) }]);
  }
  pendingVia = undefined;
};

export const setVia = (visit: Visit, via: string) => save(visits.map((v) => (v.at === visit.at ? { ...v, via } : v)));
export const clearVisits = () => save(visits.slice(-1));

const subscribe = (listener: () => void) => {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
};
/** Visited pages, oldest first. */
export const useVisits = () => useSyncExternalStore(subscribe, () => visits);

/** Last visited pages without duplicates, newest first. */
export const recentVisits = (all: Visit[]) => {
  const seen = new Set<string>();
  return [...all].reverse().filter((visit) => {
    const id = visit.entityId ?? visit.path;
    if (seen.has(id)) return false;
    seen.add(id);
    return true;
  });
};
