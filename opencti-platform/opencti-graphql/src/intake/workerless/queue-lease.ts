import { v4 as uuidv4 } from 'uuid';

// task 0040 dynamic queue lease (multi_writer): each connector push queue is consumed by the platform
// holding its lease in Redis, so that the platforms write disjoint connectors and share fewer lock
// keys. On each tick of the manager a platform renews its leases, gives back the queues empty for
// `releaseIdleTicks` ticks, and takes the free queues holding messages, the largest first, while they fit in its
// share (total load / live platforms), beyond it when it is the least loaded platform or when a queue waited free
// for STARVING_TICKS ticks (no queue left unconsumed). The load of a queue is its work: the bytes of its messages
// ready and unacked times the objects per byte of the queue, learned from the messages decoded (before their writes:
// the work of a message long to write counts from its start) and shared in Redis (task 0050 lead 10: objects per
// byte vary 500x between queues, a split fair in bytes is not fair in work). While a queue holding messages has no
// ratio yet (never decoded: the start, a new connector), every queue counts its bytes, for at most UNKNOWN_TICKS
// ticks per queue: no unit is mixed, and a queue never decoded (its messages refused) does not hold the bytes for
// ever; past them it counts the ratio of the bytes known (objects / bytes over the queues with a ratio, task 0050
// lead 46: a plain mean lent the ratio of a small queue to a 440 MB one, 3,239x its work). Once in work, bytes stay a
// ceiling: a platform takes no queue that would bring its bytes over BYTES_CEILING shares in bytes (a queue of GBs of
// few objects does not pile up on one node), unless it holds nothing, is alone, the queue starves (taken by any
// platform two ticks later: none is left unconsumed), or the queue alone is over the ceiling and the platform holds
// under half a share in bytes (no platform could take it under the ceiling).
// Settling (task 0050 lead 41): a platform whose load was not published (its start, a Redis flush or failover)
// takes at most total / max(live platforms, cluster instances, 2) for settleMs, the starving rule suspended: the
// peers starting a few seconds later get their share instead of finding every queue, its giant messages already
// delivered, held by the first platform up (a delivered message is never moved).
// Rebalancing: a platform well above its share while another is well under gives back one queue at a time
// (shedding), one whose move narrows the gap, so that a new platform or the queues left after others drained are
// spread again; what shedding cannot move (one queue larger than a share) is joined, as a further consumer, by the
// platforms under half their share or left without messages ready (work stealing, one queue per platform), until
// that queue is empty; never a queue that carried events, consumed in order by its holder. A queue is shed only when the
// least loaded platform takes it by its own rule and stays the least loaded; a queue its consumer still drains (a
// message never answered) is neither taken nor stolen, so a shed can starve and be taken back by its shedder, which
// then does not shed it again for SHED_TAKEN_BACK_TICKS ticks. Without the queue
// depths (management API unreachable from this platform) it keeps its queues, decides nothing and unpublishes its
// load: the other platforms count it out at once and do the balancing.
// A lease is a hint, not a guard: two consumers on a queue is the sharing without lease, slower only. The ordered
// queues of the synchronizations stay out of it (push-queues.ts leadership). Event messages come only from
// synchronizations today, so the ordered marking below guards a future producer; a queue stolen before its first
// event is consumed twice until the stealer's next tick. A free queue marked ordered waits a TTL even after a clean
// hand-back (latency only).

// Thresholds of the rebalancing, in shares: shed above SHED_ABOVE while the least loaded is under UNDER, for
// SHED_TICKS ticks in a row; steal under STEAL_BELOW, kept under UNDER. In ticks of the manager: a queue moved
// (taken or shed) here is not moved again by this platform for MOVED_COOLDOWN_TICKS ticks, unless it waited free for
// STARVING_TICKS ticks; a queue given back whose consumer is still draining after MOVED_COOLDOWN_TICKS ticks (a message
// never answered) is released anyway: another platform consumes it beside the stuck message; a queue shed then
// taken back here is not shed again for SHED_TAKEN_BACK_TICKS ticks (the least loaded could not take it)
const SHED_ABOVE = 1.25;
const UNDER = 0.75;
const STEAL_BELOW = 0.5;
const SHED_TICKS = 3;
const MOVED_COOLDOWN_TICKS = 6;
const STARVING_TICKS = 2;
const SHED_TAKEN_BACK_TICKS = 5 * MOVED_COOLDOWN_TICKS;
// Work: bytes held at most BYTES_CEILING shares in bytes. The objects per byte of a queue are those of about its last
// WORK_WINDOW_BYTES decoded: each message of b bytes keeps exp(-b / WORK_WINDOW_BYTES) of the sums before it. Forgotten
// by bytes, not by time nor by messages: a message weighs its bytes (the load is bytes x ratio), however long it takes
// to write, and an idle queue keeps its ratio (the order of the prefetch byte budget)
const BYTES_CEILING = 1.5;
const WORK_WINDOW_BYTES = 256 * 1024 * 1024;
// Ticks a queue holding messages without a ratio keeps every queue in bytes
const UNKNOWN_TICKS = 3;

export interface QueueDepth {
  ready: number;
  unacked: number;
  // bytes of the messages ready and unacked (management stats, sampled): 0 or absent while not sampled
  bytesReady?: number;
  bytesUnacked?: number;
}

export interface LeaseStore {
  // Extends the lease while held by the token, takes it back when it expired free; false when another holds it
  renew: (queue: string, token: string, ttlMs: number) => Promise<boolean>;
  acquire: (queue: string, token: string, ttlMs: number) => Promise<boolean>;
  release: (queue: string, token: string) => Promise<boolean>;
  holders: (queues: string[]) => Promise<Map<string, string | null>>;
  // its load in work, and in bytes and in messages for the platforms of the previous versions (rolling deploy)
  publishBacklog: (token: string, work: number, bytes: number, messages: number) => Promise<void>;
  // The load published by each live platform (self included) within the last ttlMs, in work, or in bytes for a
  // platform deciding in bytes while a queue waits for its ratio (every platform publishes both); null for a live
  // platform whose load is not comparable (a previous version publishing bytes or message counts, rolling deploy)
  liveBacklogs: (ttlMs: number, unit?: 'work' | 'bytes') => Promise<Map<string, number | null>>;
  // Objects per byte of the queues, learned by any platform (absent: never handled)
  workRatios: (queues: string[]) => Promise<Map<string, number>>;
  publishWorkRatios: (ratios: Map<string, number>) => Promise<void>;
  // Platforms registered in the cluster (clusterManager), starting ones included: 0 when unknown
  clusterSize: () => Promise<number>;
  // No longer live (the platform stops)
  unpublish: (token: string) => Promise<void>;
  markOrdered: (queues: string[]) => Promise<void>;
  ordered: (queues: string[]) => Promise<Set<string>>;
}

// What the platform's consumer knows of a queue
export interface ConsumerView {
  // An event message was consumed from it: its holder consumes it in order
  isOrdered: (queue: string) => boolean;
  // Its channel is open (a stopped queue is drained and closed)
  isConsuming: (queue: string) => boolean;
  // Stopped and still draining: not consumed again before its channel is closed, even if listed again
  isStopping: (queue: string) => boolean;
  // Its messages delivered here, not answered yet: with a prefetch of hundreds (push-prefetch.ts), a queue
  // whose ready messages are all delivered still has work here
  inFlight: (queue: string) => number;
}

export type LeaseEvent = 'taken' | 'released' | 'lost' | 'shed' | 'steal_start' | 'steal_stop' | 'depths_unread' | 'depths_read'
  | 'ratios_failed' | 'ratios_ok';
// The figures behind a decision (taken: the queue's load (work) and bytes, the platform's own load before it, its
// share, the live platforms, the platforms counted in the share, whether it was settling, whether it waited free;
// released: still_draining when its consumer had not stopped; shed: the queue's ready load, own load, share, least
// loaded other; steal_start: the queue's messages ready; steal_stop: taken when it became the stealer's own;
// ratios_failed: whether the ratios were written and read; ratios_ok: the ratios store answers again)
export type LeaseEventDetail = Record<string, number>;

export interface QueueLeaseOptions {
  ttlMs: number;
  // clock of the free-since delays (tests)
  now?: () => number;
  // Messages ready on the queue of another platform before joining it, and on a queue before shedding it
  stealBacklogMin: number;
  releaseIdleTicks: number;
  // Rebalancing: shedding, and stealing when under half a share (not only when idle)
  shed: boolean;
  stealUnderloaded: boolean;
  // Settling window after the platform's load was not published, 0 = none
  settleMs?: number;
  // The load of a queue: its work (default) or its bytes (as before task 0050, no ratio nor bytes ceiling)
  measure?: 'work' | 'bytes';
}

export interface QueueLease {
  renew: () => Promise<void>;
  // The queues to consume among the candidates
  assign: (candidates: string[], consumer: ConsumerView) => Promise<string[]>;
  // The queues consumed without a new decision
  current: () => string[];
  // A queue whose consumer received an event message: marked at once, no other platform joins it
  markOrdered: (queue: string) => Promise<void>;
  // A message of the queue decoded: its objects and bytes, published at the next tick. A message run again (requeued,
  // redelivered after a platform stopped) is told again: a second sample of the queue, the ratio is not biased by it
  recordWork: (queue: string, objects: number, bytes: number) => void;
  release: () => Promise<void>;
}

// The work of the candidate queues: their bytes (queueLoads) times their objects per byte; a queue without a ratio
// counts the ratio of the bytes known (objects / bytes over the candidates with a ratio and bytes; the mean of their
// ratios when none has bytes), all count 1 when none is known (the work is then the bytes)
export const queueWork = (depths: Map<string, QueueDepth>, candidates: string[], ratios: Map<string, number>) => {
  const bytes = queueLoads(depths, candidates);
  const ratioKnown = (queue: string) => {
    const ratio = ratios.get(queue);
    return ratio !== undefined && Number.isFinite(ratio) && ratio >= 0 ? ratio : undefined;
  };
  const known = candidates.filter((queue) => ratioKnown(queue) !== undefined);
  const knownBytes = known.reduce((sum, queue) => sum + bytes.load(queue), 0);
  const meanOfKnown = known.length > 0 ? known.reduce((sum, queue) => sum + (ratioKnown(queue) as number), 0) / known.length : 1;
  const fallback = knownBytes > 0 ? known.reduce((sum, queue) => sum + bytes.load(queue) * (ratioKnown(queue) as number), 0) / knownBytes : meanOfKnown;
  const ratioOf = (queue: string) => ratioKnown(queue) ?? fallback;
  return {
    load: (queue: string) => bytes.load(queue) * ratioOf(queue),
    readyLoad: (queue: string) => bytes.readyLoad(queue) * ratioOf(queue),
    bytes: bytes.load,
  };
};

// The load of the candidate queues: the bytes of their messages ready and unacked; a part (ready or unacked) with
// messages but no bytes sampled yet counts its messages at the mean size of the candidates' parts whose bytes are
// known (1 byte when none: then loads are message counts)
export const queueLoads = (depths: Map<string, QueueDepth>, candidates: string[] = [...depths.keys()]) => {
  let knownBytes = 0;
  let knownMessages = 0;
  candidates.forEach((queue) => {
    const depth = depths.get(queue);
    if (!depth) return;
    [[depth.ready, depth.bytesReady ?? 0], [depth.unacked, depth.bytesUnacked ?? 0]].forEach(([messages, bytes]) => {
      if (bytes > 0 && messages > 0) {
        knownBytes += bytes;
        knownMessages += messages;
      }
    });
  });
  const mean = knownMessages > 0 ? knownBytes / knownMessages : 1;
  const measured = (messages: number, bytes: number) => (bytes > 0 ? bytes : messages * mean);
  const readyLoad = (queue: string) => {
    const depth = depths.get(queue);
    return depth ? measured(depth.ready, depth.bytesReady ?? 0) : 0;
  };
  return {
    load: (queue: string) => {
      const depth = depths.get(queue);
      return depth ? readyLoad(queue) + measured(depth.unacked, depth.bytesUnacked ?? 0) : 0;
    },
    readyLoad,
  };
};

export const createQueueLease = (
  nodeId: string,
  store: LeaseStore,
  readDepths: () => Promise<Map<string, QueueDepth>>,
  options: QueueLeaseOptions,
  onEvent: (event: LeaseEvent, queue: string, detail?: LeaseEventDetail) => void,
): QueueLease => {
  // A restarted platform keeps its node id but never renews the leases of its previous run
  const token = `${nodeId}:${uuidv4()}`;
  const held = new Set<string>();
  // Given back once its consumer is stopped: renewed until then, so no other platform takes it while
  // its messages in flight are still written
  // the tick each was given back
  const releasing = new Map<string, number>();
  const idleTicks = new Map<string, number>();
  let stealing: string | null = null;
  let first = true;
  const now = options.now ?? Date.now;
  // A free queue marked ordered is taken once seen free for a lease TTL: its previous holder, which lost
  // or gave it back, may still answer its messages in flight, and they are consumed in order
  const freeSince = new Map<string, number>();
  // Rebalancing state: ticks of this platform, when each queue was taken or shed here, first seen free with
  // messages, the shed still draining, ticks in a row above its share, depths unread since
  let tick = 0;
  const takenAt = new Map<string, number>();
  const shedAt = new Map<string, number>();
  const takenBackAt = new Map<string, number>();
  const freeSeen = new Map<string, number>();
  let shedDraining: string | null = null;
  let overTicks = 0;
  let depthsUnread = false;
  // its load unpublished by itself while the depths were unread: back, it does not settle again (it knows why)
  let unpublishedSelf = false;
  // the ratios store failing (told once per outage, and when it ends)
  let ratiosFailing = false;
  // The ratios last read from the store, per queue: they weigh the queues while the store is unreadable. A platform
  // started during such an outage knows none before it decodes: it counts in bytes and publishes its bytes as work
  // (known gap: the store down at its start)
  const lastRatios = new Map<string, number>();
  const measure = options.measure ?? 'work';
  const settleMs = options.settleMs ?? 0;
  // Settling until then (its load not published before: start, Redis flush or failover)
  let settleUntil = -Infinity;
  // Objects and bytes decoded here per queue (forgotten by bytes), and the queues decoded since the last tick
  const handled = new Map<string, { objects: number; bytes: number }>();
  const handledSince = new Set<string>();
  // The tick each queue holding messages was first seen without a ratio
  const unknownSince = new Map<string, number>();
  // The ratios decoded here go to the store; the store's (learned by any platform) count for the others
  const learnRatios = async (candidates: string[]) => {
    const listed = new Set(candidates);
    const fresh = new Map<string, number>();
    const sent = [...handledSince];
    sent.forEach((queue) => {
      const sums = handled.get(queue);
      if (sums && sums.bytes > 0) fresh.set(queue, sums.objects / sums.bytes);
    });
    // a queue no longer listed (connector removed): its sums dropped
    [...handled.keys()].filter((queue) => !listed.has(queue)).forEach((queue) => handled.delete(queue));
    // The ratios only place the queues: a store failing on them never stops a tick. Unwritten, they are sent again at
    // the next tick (an idle queue decodes nothing more); unread, the platform weighs with the ones it read last and every
    // one it decoded
    let written = true;
    if (fresh.size > 0) {
      written = await store.publishWorkRatios(fresh).then(() => true, () => false);
    }
    sent.filter((queue) => written || !fresh.has(queue)).forEach((queue) => handledSince.delete(queue));
    let readOk = true;
    const ratios = candidates.length > 0
      ? await store.workRatios(candidates).catch(() => {
          readOk = false;
          const known = new Map([...lastRatios].filter(([queue]) => listed.has(queue)));
          handled.forEach((sums, queue) => {
            if (sums.bytes > 0) known.set(queue, sums.objects / sums.bytes);
          });
          return known;
        })
      : new Map<string, number>();
    if (readOk) {
      ratios.forEach((ratio, queue) => lastRatios.set(queue, ratio));
      [...lastRatios.keys()].filter((queue) => !listed.has(queue)).forEach((queue) => lastRatios.delete(queue));
    }
    if ((!written || !readOk) && !ratiosFailing) onEvent('ratios_failed', '*', { written: written ? 1 : 0, read: readOk ? 1 : 0 });
    if (written && readOk && ratiosFailing) onEvent('ratios_ok', '*');
    ratiosFailing = !written || !readOk;
    fresh.forEach((ratio, queue) => {
      if (listed.has(queue)) ratios.set(queue, ratio);
    });
    return ratios;
  };
  const current = () => [...held, ...(stealing ? [stealing] : [])];
  const movedRecently = (moves: Map<string, number>, queue: string) => tick - (moves.get(queue) ?? -Infinity) < MOVED_COOLDOWN_TICKS;
  const stopSteal = (detail?: LeaseEventDetail) => {
    if (stealing) onEvent('steal_stop', stealing, detail);
    stealing = null;
  };
  const lose = (queue: string) => {
    held.delete(queue);
    releasing.delete(queue);
    idleTicks.delete(queue);
    if (shedDraining === queue) shedDraining = null;
    onEvent('lost', queue);
  };
  // Given back once their consumer is stopped, or still draining for the cooldown (a message never answered)
  const releaseDrained = async (consumer: ConsumerView) => {
    for (const [queue, since] of [...releasing]) {
      const stillDraining = consumer.isConsuming(queue);
      if (!stillDraining || tick - since >= MOVED_COOLDOWN_TICKS) {
        releasing.delete(queue);
        if (shedDraining === queue) shedDraining = null;
        await store.release(queue, token);
        onEvent('released', queue, stillDraining ? { still_draining: 1 } : undefined);
      }
    }
  };
  const giveBack = (queue: string) => {
    held.delete(queue);
    idleTicks.delete(queue);
    releasing.set(queue, tick);
  };
  // The free queues that may be taken now: not seen marked ordered, or seen free for a TTL
  const takeable = async (freeCandidates: string[]) => {
    const markedFree = freeCandidates.length > 0 ? await store.ordered(freeCandidates) : new Set<string>();
    const at = now();
    [...freeSince.keys()].filter((queue) => !markedFree.has(queue)).forEach((queue) => freeSince.delete(queue));
    markedFree.forEach((queue) => {
      if (!freeSince.has(queue)) freeSince.set(queue, at);
    });
    return freeCandidates.filter((queue) => !markedFree.has(queue) || at - (freeSince.get(queue) ?? at) >= options.ttlMs);
  };
  const acquire = async (queue: string, detail: LeaseEventDetail) => {
    if (!await store.acquire(queue, token, options.ttlMs)) return false;
    held.add(queue);
    // shed here within the cooldown: the least loaded did not take it (it starved), not shed again for a while
    if (movedRecently(shedAt, queue)) takenBackAt.set(queue, tick);
    takenAt.set(queue, tick);
    // its holder gave it back while it was stolen here: now its own, its consumer goes on
    if (stealing === queue) stopSteal({ taken: 1 });
    onEvent('taken', queue, detail);
    return true;
  };
  return {
    renew: async () => {
      for (const queue of [...held, ...releasing.keys()]) {
        if (!await store.renew(queue, token, options.ttlMs)) lose(queue);
      }
    },
    assign: async (candidates, consumer) => {
      tick += 1;
      const listed = new Set(candidates);
      let depths: Map<string, QueueDepth>;
      try {
        depths = await readDepths();
      } catch {
        // Without the depths: its leases kept (renewed), the queues no longer listed given back, nothing else
        // decided, its load unpublished (the others count it out at once and balance without it, no shed toward a
        // platform that takes nothing); the tick counts restart after the outage
        if (!depthsUnread) {
          depthsUnread = true;
          onEvent('depths_unread', '*');
          // not unpublished: counted out by the others a TTL after its last publication
          await store.unpublish(token).catch(() => {});
          unpublishedSelf = true;
        }
        overTicks = 0;
        idleTicks.clear();
        freeSeen.clear();
        await releaseDrained(consumer);
        [...held].filter((queue) => !listed.has(queue)).forEach(giveBack);
        stopSteal();
        return current();
      }
      if (depthsUnread) onEvent('depths_read', '*');
      depthsUnread = false;
      const ready = (queue: string) => depths.get(queue)?.ready ?? 0;
      const messages = (queue: string) => ready(queue) + (depths.get(queue)?.unacked ?? 0);
      const learned = measure === 'work' ? await learnRatios(candidates) : new Map<string, number>();
      // a queue holding messages without a ratio, for at most UNKNOWN_TICKS ticks: every queue in bytes meanwhile
      [...unknownSince.keys()].filter((queue) => learned.has(queue) || messages(queue) === 0 || !candidates.includes(queue))
        .forEach((queue) => unknownSince.delete(queue));
      candidates.filter((queue) => !learned.has(queue) && messages(queue) > 0 && !unknownSince.has(queue)).forEach((queue) => unknownSince.set(queue, tick));
      const waitingRatio = [...unknownSince.values()].some((since) => tick - since < UNKNOWN_TICKS);
      const ratios = waitingRatio ? new Map<string, number>() : learned;
      // bytes, or no ratio known: every ratio 1, the work is the bytes and the decisions are the ones before task 0050
      const { load, readyLoad, bytes } = queueWork(depths, candidates, ratios);
      const weighted = ratios.size > 0;
      // its load published in work whatever the unit of its decisions: the others compare it with theirs
      const workLoad = waitingRatio ? queueWork(depths, candidates, learned).load : load;
      // Released: drained queues, then empty (or no longer listed) held ones
      await releaseDrained(consumer);
      for (const queue of [...held]) {
        const ticks = messages(queue) === 0 ? (idleTicks.get(queue) ?? 0) + 1 : 0;
        idleTicks.set(queue, ticks);
        if (!listed.has(queue) || ticks >= options.releaseIdleTicks) giveBack(queue);
      }
      const orderedHeld = [...held].filter(consumer.isOrdered);
      if (orderedHeld.length > 0) await store.markOrdered(orderedHeld);
      let own = [...held].reduce((sum, queue) => sum + load(queue), 0);
      let ownBytes = [...held].reduce((sum, queue) => sum + bytes(queue), 0);
      const ownWork = () => (waitingRatio ? [...held].reduce((sum, queue) => sum + workLoad(queue), 0) : own);
      const publish = () => store.publishBacklog(token, ownWork(), ownBytes, [...held].reduce((sum, queue) => sum + messages(queue), 0));
      // The first tick only announces the platform: the others count it in their share before it takes. The consumer
      // runs a tick when it starts and the manager another one right after (50 ms apart, task 0050 lead 41): the
      // settling window, not this tick, gives the peers starting a few seconds later their share
      if (first) {
        first = false;
        unpublishedSelf = false;
        if (settleMs > 0) settleUntil = now() + settleMs;
        await publish();
        return current();
      }
      // the others' loads in the unit of its decisions (bytes while a queue waits for its ratio)
      const live = await store.liveBacklogs(options.ttlMs, waitingRatio ? 'bytes' : 'work');
      // not published within a TTL (Redis flushed or failed over, or a tick longer than a TTL): the others may have
      // counted it out and started again alone, as at a start; not when it unpublished itself (depths unread)
      if (settleMs > 0 && !live.has(token) && !unpublishedSelf) settleUntil = now() + settleMs;
      unpublishedSelf = false;
      live.set(token, own);
      const settling = now() < settleUntil;
      // while settling, the platforms counted are at least the ones registered in the cluster, and two: the lease
      // runs on several platforms only (multi_writer), the ones starting are not live yet
      const peers = settling ? Math.max(live.size, await store.clusterSize().catch(() => 0), 2) : live.size;
      const total = candidates.reduce((sum, queue) => sum + load(queue), 0);
      const share = total / peers;
      const bytesShare = candidates.reduce((sum, queue) => sum + bytes(queue), 0) / peers;
      const alone = peers === 1;
      // the least loaded among the platforms whose load is known (a previous version's is not)
      const others = [...live].filter(([node, value]) => node !== token && value !== null).map(([, value]) => value as number);
      const minOther = others.length > 0 ? Math.min(...others) : Infinity;
      const leastLoaded = (ownLoad: number) => alone || (others.length > 0 && ownLoad <= minOther);
      const holders = await store.holders(candidates);
      // never a queue its consumer still drains (given back, or lost): taken back once its channel is closed (its
      // consumer would not reopen it); its stolen queue, consumed here, may be taken
      const freeCandidates = candidates.filter((queue) => !holders.get(queue) && !releasing.has(queue) && messages(queue) > 0
        && !consumer.isStopping(queue));
      [...freeSeen.keys()].filter((queue) => !freeCandidates.includes(queue)).forEach((queue) => freeSeen.delete(queue));
      freeCandidates.forEach((queue) => {
        if (!freeSeen.has(queue)) freeSeen.set(queue, tick);
      });
      const free = (await takeable(freeCandidates)).sort((a, b) => load(b) - load(a));
      for (const queue of free) {
        // A queue waiting free for a few ticks is taken by any platform, the one it shed included; not while settling
        // (the peers starting are the ones it waits for)
        const starving = !settling && tick - (freeSeen.get(queue) ?? tick) >= STARVING_TICKS;
        // Taken when it fits in its share (overshoots it by less than half of the queue), when this platform is
        // the least loaded, or when nobody took it for a few ticks: a queue goes to the platform it fits best. Its
        // stolen queue, now free, is taken at once (already consumed here). Measured in work, under the bytes
        // ceiling too
        const fits = own === 0 || own + load(queue) / 2 <= share;
        // a queue larger than the ceiling by itself goes to a platform holding under half a share in bytes
        const ceiling = BYTES_CEILING * bytesShare;
        const underCeiling = !weighted || alone || ownBytes === 0 || ownBytes + bytes(queue) <= ceiling
          || (bytes(queue) > ceiling && ownBytes <= bytesShare / 2);
        if (starving || queue === stealing || (!movedRecently(shedAt, queue) && (fits || leastLoaded(own)) && underCeiling)) {
          const detail = { load: load(queue), bytes: bytes(queue), own, share: Math.round(share), live: live.size, peers, settling: settling ? 1 : 0, starving: starving ? 1 : 0 };
          if (await acquire(queue, detail)) {
            own += load(queue);
            ownBytes += bytes(queue);
          }
        }
      }
      // Shedding: well above its share for a few ticks while another is well under, one queue at a time, one with
      // messages ready (what moves: its unacked ones are answered here), whose move narrows the gap with the least
      // loaded (no ping-pong), that the least loaded takes by its own rule (fits its share) and after which this
      // platform stays more loaded than the least loaded was (its load under the gap: a queue as large as the gap,
      // a lone queue included, would only swap the loads and be shed back; it is joined by stealing), the closest to
      // half of the gap; not a queue it took back after shedding it (SHED_TAKEN_BACK_TICKS)
      const over = options.shed && others.length > 0 && own > SHED_ABOVE * share && minOther < UNDER * share;
      overTicks = over ? overTicks + 1 : 0;
      if (overTicks >= SHED_TICKS && !shedDraining) {
        const gap = own - minOther;
        // never a queue marked ordered (the held ones its consumer saw carrying events were marked above)
        const movable = [...held].filter((queue) => !movedRecently(takenAt, queue) && tick - (takenBackAt.get(queue) ?? -Infinity) >= SHED_TAKEN_BACK_TICKS
          && ready(queue) >= options.stealBacklogMin && readyLoad(queue) < gap
          && minOther + readyLoad(queue) / 2 <= share && own - load(queue) > minOther);
        const marked = movable.length > 0 ? await store.ordered(movable) : new Set<string>();
        const shed = movable.filter((queue) => !marked.has(queue)).sort((a, b) => Math.abs(readyLoad(a) - gap / 2) - Math.abs(readyLoad(b) - gap / 2))[0];
        if (shed) {
          onEvent('shed', shed, { ready_load: readyLoad(shed), own, share: Math.round(share), min_other: Math.round(minOther) });
          giveBack(shed);
          shedAt.set(shed, tick);
          shedDraining = shed;
          overTicks = 0;
          own -= load(shed);
          ownBytes -= bytes(shed);
        }
      }
      await publish();
      // Stealing: when idle (nothing ready on its queues, nothing of theirs in flight here) on any queue with
      // steal_backlog_min messages ready, or when under half its share on a queue larger than a share (what
      // shedding cannot move); kept while that queue has work here and its own queues have nothing ready or it
      // stays under UNDER x share (the same fact as the start, with a margin: no stop and start at each tick).
      // Never a queue it shed recently (it would drain then reopen its consumer), nor one its consumer still drains
      // (not reopened before its channel is closed: stolen, it would be consumed by nobody here); other platforms may
      // steal the same queue, each a further consumer
      let target: string | null = null;
      const ownReady = [...held].some((queue) => ready(queue) > 0);
      const idle = !ownReady && [...held].every((queue) => consumer.inFlight(queue) === 0);
      const underloaded = options.stealUnderloaded && !alone && own < STEAL_BELOW * share;
      const keptUnder = options.stealUnderloaded && !alone && own < UNDER * share;
      if (idle || underloaded || stealing) {
        const othersQueues = candidates.filter((queue) => !held.has(queue) && !releasing.has(queue) && !!holders.get(queue) && holders.get(queue) !== token);
        const marked = othersQueues.length > 0 ? await store.ordered(othersQueues) : new Set<string>();
        const stealable = othersQueues.filter((queue) => !marked.has(queue) && !consumer.isOrdered(queue) && !movedRecently(shedAt, queue)
          && !consumer.isStopping(queue));
        if (stealing && stealable.includes(stealing) && (ready(stealing) > 0 || consumer.inFlight(stealing) > 0) && (!ownReady || keptUnder)) {
          target = stealing;
        } else if (idle || underloaded) {
          const best = stealable
            .filter((queue) => ready(queue) >= options.stealBacklogMin && (idle || load(queue) > share))
            .sort((a, b) => readyLoad(b) - readyLoad(a))[0];
          target = best ?? null;
        }
      }
      if (target !== stealing) {
        stopSteal();
        if (target) onEvent('steal_start', target, { ready: ready(target) });
        stealing = target;
      }
      return current();
    },
    current,
    markOrdered: async (queue) => {
      await store.markOrdered([queue]);
    },
    recordWork: (queue, objects, bytes) => {
      if (measure !== 'work' || !(bytes > 0) || !(objects >= 0)) return;
      const sums = handled.get(queue) ?? { objects: 0, bytes: 0 };
      const kept = Math.exp(-bytes / WORK_WINDOW_BYTES);
      sums.objects = sums.objects * kept + objects;
      sums.bytes = sums.bytes * kept + bytes;
      handled.set(queue, sums);
      handledSince.add(queue);
    },
    release: async () => {
      const queues = [...held, ...releasing.keys()];
      held.clear();
      releasing.clear();
      stopSteal();
      for (const queue of queues) await store.release(queue, token);
      await store.unpublish(token);
    },
  };
};
