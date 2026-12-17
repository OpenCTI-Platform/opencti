// task 0050 no-op fast lane: a likely no-op (sequencer-noop-memo.ts isLikelyNoop) is checked against the memo before
// it is queued, so that it takes neither a queue slot nor a share of a batch cycle. The check is the batch start's
// (takeNoopMemoHits: one version read for the group's targets), done in groups, one group at a time. A hit settles
// only when no earlier intent on its target is still pending in the sequencer, the snapshot taken BEFORE the version
// read (an earlier writer committed during the read would leave a stale token unnoticed). A miss is queued as before
// and stays pending for the next groups until the queue holds it.
// EXPERIMENTAL, off by default (noop_fast_lane), not to be turned on as is: "pending" misses earlier writers on the same
// target, so a no-op may settle ahead of them and their value win over the later one. Not seen: a writer waiting in
// queue.put for capacity, the intents the loop grabbed ahead during a commit (resolve_ahead), an earlier miss of the
// same group (only blocked offers hold the others back). A settle throwing half way also queues hits already resolved.
import type { SequencerIntent } from './sequencer-intent';
import type { NoopMemoHit } from './sequencer-noop-memo';

export interface NoopFastLaneDeps {
  // The ids of the memo entry's target, null when the intent has no entry any more
  targetIdsOf: (intent: SequencerIntent) => string[] | null;
  // The ids an intent stands for while it is pending (its own ids)
  ownIdsOf: (intent: SequencerIntent) => string[];
  // A snapshot of the sequencer: is an intent on this id queued, in the batch, parked, carried or in a lane
  pendingSnapshot: () => (id: string) => boolean;
  // The memo check of a group: its hits and the rest
  check: (intents: SequencerIntent[]) => Promise<{ hits: NoopMemoHit[]; rest: SequencerIntent[] }>;
  // Settles the hits (their results resolved)
  settle: (hits: NoopMemoHit[]) => void;
  onGroup?: (counts: { hits: number; blocked: number; missed: number }) => void;
  maxGroup: number;
}

interface Offer {
  intent: SequencerIntent;
  done: (settled: boolean) => void;
  answered?: boolean;
}

export const createNoopFastLane = (deps: NoopFastLaneDeps) => {
  let offers: Offer[] = [];
  let scheduled = false;
  let running = false;
  // own ids of the misses handed back and not queued yet, refcounted
  const unqueued = new Map<string, number>();

  const answer = (offer: Offer, settled: boolean) => {
    if (offer.answered) return;
    offer.answered = true;
    if (!settled) deps.ownIdsOf(offer.intent).forEach((id) => unqueued.set(id, (unqueued.get(id) ?? 0) + 1));
    offer.done(settled);
  };

  const runGroup = async (group: Offer[]) => {
    const pending = deps.pendingSnapshot();
    const isPending = (id: string) => unqueued.has(id) || pending(id);
    const targets = new Map<Offer, string[] | null>(group.map((offer) => [offer, deps.targetIdsOf(offer.intent)]));
    const blocked = new Set(group.filter((offer) => {
      const ids = targets.get(offer);
      return !ids || ids.some(isPending);
    }));
    // a blocked intent is queued: the group's other intents on its ids wait behind it
    const blockedIds = new Set(Array.from(blocked).flatMap((offer) => deps.ownIdsOf(offer.intent)));
    const free = group.filter((offer) => !blocked.has(offer) && !(targets.get(offer) as string[]).some((id) => blockedIds.has(id)));
    let hits: NoopMemoHit[] = [];
    if (free.length > 0) {
      try {
        ({ hits } = await deps.check(free.map((offer) => offer.intent)));
      } catch {
        hits = [];
      }
    }
    const hitIntents = new Set(hits.map((hit) => hit.intent));
    if (hits.length > 0) deps.settle(hits);
    group.forEach((offer) => answer(offer, hitIntents.has(offer.intent)));
    deps.onGroup?.({ hits: hits.length, blocked: group.length - free.length, missed: free.length - hits.length });
  };

  const drain = async () => {
    if (running) return;
    running = true;
    try {
      while (offers.length > 0) {
        const group = offers.slice(0, deps.maxGroup);
        offers = offers.slice(group.length);
        try {
          await runGroup(group);
        } catch {
          // whatever failed, its intents are queued: none is left waiting here
          group.forEach((offer) => answer(offer, false));
        }
      }
    } finally {
      running = false;
    }
  };

  return {
    // true: settled here; false: to be queued, then told with queued()
    offer: (intent: SequencerIntent): Promise<boolean> => new Promise<boolean>((done) => {
      offers.push({ intent, done });
      if (!scheduled) {
        scheduled = true;
        setImmediate(() => {
          scheduled = false;
          // drain hands a failed group back, it never rejects
          drain().catch(() => undefined);
        });
      }
    }),
    // a miss handed back is in the queue now (the queue's index stands for it)
    queued: (intent: SequencerIntent) => {
      deps.ownIdsOf(intent).forEach((id) => {
        const count = unqueued.get(id);
        if (count === undefined) return;
        if (count <= 1) unqueued.delete(id);
        else unqueued.set(id, count - 1);
      });
    },
  };
};

export type NoopFastLane = ReturnType<typeof createNoopFastLane>;
