import {
  type BasicStoreEntityHuntRun,
  HuntExecutionMode,
  type HuntItem,
  HuntItemOutcome,
  HuntItemReportStatus,
  type HuntItemResult,
  HuntItemSearchStatus,
  HuntItemType,
  type HuntItemVerdict,
  type HuntObservableKind,
  type HuntRuleLanguage,
  type HuntRunDetails,
  type HuntRunSource,
  HUNT_ACTIVE_STATUSES,
  HuntStatus,
  HuntVerdict,
} from './huntRun-types';

// What came of a run, computed from what its sources reported. A silence is never read as "not seen".

const EMPTY_DETAILS: HuntRunDetails = { items: [], skipped: [], skipped_count: 0, sources: [], works: [], queries: [], executions: [] };

const parseJson = <T>(value: string | undefined | null, fallback: T): T => {
  if (!value) return fallback;
  try {
    return JSON.parse(value) as T;
  } catch {
    return fallback;
  }
};

export const huntDetailsOf = (run: Pick<BasicStoreEntityHuntRun, 'hunt_details'>): HuntRunDetails => ({ ...EMPTY_DETAILS, ...parseJson<Partial<HuntRunDetails>>(run.hunt_details, {}) });
export const huntVerdictsOf = (run: Pick<BasicStoreEntityHuntRun, 'hunt_verdicts'>) => parseJson<HuntItemVerdict[]>(run.hunt_verdicts, []);

export const isHuntRunActive = (status: HuntStatus) => HUNT_ACTIVE_STATUSES.includes(status);

export const supportsHuntItem = (source: Pick<HuntRunSource, 'kinds' | 'languages'>, item: Pick<HuntItem, 'type' | 'kind'>) => {
  return item.type === HuntItemType.Rule
    ? source.languages.includes(item.kind as HuntRuleLanguage)
    : source.kinds.includes(item.kind as HuntObservableKind);
};

export interface HuntItemSearch extends Omit<HuntItemResult, 'item_id' | 'status'> {
  source_id: string;
  source_name: string;
  status: HuntItemSearchStatus;
}

const isSeen = (search: { events_count: number }) => search.events_count > 0;

// How one item was searched in one source.
const searchOf = (status: HuntStatus, details: HuntRunDetails, item: HuntItem, source: HuntRunSource): HuntItemSearch => {
  const search: HuntItemSearch = {
    source_id: source.id,
    source_name: source.name,
    status: HuntItemSearchStatus.Pending,
    error: null,
    query: null,
    link: null,
    events_count: 0,
    hosts_count: 0,
    hosts: [],
    host_events: [],
    first_seen: null,
    last_seen: null,
    examples: [],
  };
  if (!supportsHuntItem(source, item)) return { ...search, status: HuntItemSearchStatus.Unsupported };
  const prepared = details.queries.find(({ source_id, item_id }) => source_id === source.id && item_id === item.id);
  if (prepared) {
    search.query = prepared.query;
    if (prepared.error) return { ...search, status: HuntItemSearchStatus.Failed, error: prepared.error };
  }
  const execution = details.executions.find(({ source_id }) => source_id === source.id);
  // A run stopped before this source answered says nothing of the item.
  if (!execution) return { ...search, status: isHuntRunActive(status) ? HuntItemSearchStatus.Pending : HuntItemSearchStatus.Incomplete };
  const result = execution.items.find(({ item_id }) => item_id === item.id);
  if (!result) {
    return execution.status === 'failed'
      ? { ...search, status: HuntItemSearchStatus.Failed, error: execution.error }
      : { ...search, status: HuntItemSearchStatus.Incomplete };
  }
  const { item_id: _, status: reported, ...answer } = result;
  const answered = { ...search, ...answer, query: search.query ?? answer.query };
  switch (reported) {
    case HuntItemReportStatus.Failed:
      return { ...answered, status: HuntItemSearchStatus.Failed };
    case HuntItemReportStatus.Unsupported:
      return { ...answered, status: HuntItemSearchStatus.Unsupported };
    case HuntItemReportStatus.LimitReached:
      return { ...answered, status: HuntItemSearchStatus.LimitReached };
    default:
      return { ...answered, status: execution.retention_warning ? HuntItemSearchStatus.Incomplete : HuntItemSearchStatus.Searched };
  }
};

// First match wins.
const outcomeOf = (searches: HuntItemSearch[]): HuntItemOutcome => {
  if (searches.some(isSeen)) return HuntItemOutcome.Seen;
  const statuses = searches.map(({ status }) => status);
  if (statuses.includes(HuntItemSearchStatus.Pending)) return HuntItemOutcome.Pending;
  const supported = statuses.filter((status) => status !== HuntItemSearchStatus.Unsupported);
  if (supported.length === 0) return HuntItemOutcome.NotSearched;
  if (supported.every((status) => status === HuntItemSearchStatus.Searched)) return HuntItemOutcome.NotSeen;
  if (supported.every((status) => status === HuntItemSearchStatus.Failed)) return HuntItemOutcome.Failed;
  return HuntItemOutcome.Incomplete;
};

// What was not seen is inconclusive, never benign. What was seen waits for an analyst.
const verdictOf = (outcome: HuntItemOutcome, given: HuntItemVerdict | undefined): HuntVerdict | null => {
  if (outcome === HuntItemOutcome.Pending) return null;
  if (outcome !== HuntItemOutcome.Seen) return HuntVerdict.Inconclusive;
  return given?.verdict ?? HuntVerdict.ToReview;
};

const hostsCountOf = (searches: Array<{ hosts: string[]; hosts_count: number }>) => {
  // The hosts listed are capped: a source that counted more is believed.
  return Math.max(new Set(searches.flatMap(({ hosts }) => hosts)).size, ...searches.map(({ hosts_count }) => hosts_count), 0);
};

const datesOf = (values: Array<string | null>) => values.filter((value): value is string => !!value).sort();

export const huntItemsOf = (run: Pick<BasicStoreEntityHuntRun, 'hunt_status' | 'hunt_details' | 'hunt_verdicts'>, details = huntDetailsOf(run)) => {
  const verdicts = new Map(huntVerdictsOf(run).map((verdict) => [verdict.item_id, verdict]));
  return details.items.map((item) => {
    const searches = details.sources.map((source) => searchOf(run.hunt_status, details, item, source));
    const seen = searches.filter(isSeen);
    const outcome = outcomeOf(searches);
    const given = outcome === HuntItemOutcome.Seen ? verdicts.get(item.id) : undefined;
    return {
      ...item,
      outcome,
      events_count: seen.reduce((sum, { events_count }) => sum + events_count, 0),
      hosts_count: hostsCountOf(seen),
      first_seen: datesOf(seen.map(({ first_seen }) => first_seen))[0] ?? null,
      last_seen: datesOf(seen.map(({ last_seen }) => last_seen)).pop() ?? null,
      verdict: verdictOf(outcome, given),
      verdict_author_id: given?.author_id ?? null,
      verdict_date: given?.date ?? null,
      verdict_comment: given?.comment ?? null,
      searches,
    };
  });
};
export type HuntItemAnswer = ReturnType<typeof huntItemsOf>[number];

export const huntRunVerdictOf = (items: Array<Pick<HuntItemAnswer, 'outcome' | 'verdict'>>): HuntVerdict => {
  const verdicts = items.filter(({ outcome }) => outcome === HuntItemOutcome.Seen).map(({ verdict }) => verdict);
  if (verdicts.includes(HuntVerdict.Malicious)) return HuntVerdict.Malicious;
  if (verdicts.includes(HuntVerdict.ToReview)) return HuntVerdict.ToReview;
  if (verdicts.length > 0 && verdicts.every((verdict) => verdict === HuntVerdict.Benign)) return HuntVerdict.Benign;
  return HuntVerdict.Inconclusive;
};

// How a run ended. Partial: part of it has no answer, so what was not seen is not the whole story.
export const huntRunEndOf = (items: HuntItemAnswer[]) => {
  const seen = items.filter(({ outcome }) => outcome === HuntItemOutcome.Seen);
  const searches = items.flatMap((item) => item.searches).filter(({ status }) => status !== HuntItemSearchStatus.Unsupported);
  let status = HuntStatus.Completed;
  if (searches.length > 0 && searches.every((search) => search.status === HuntItemSearchStatus.Failed && !isSeen(search))) {
    status = HuntStatus.Failed;
  } else if (
    items.some(({ outcome }) => outcome === HuntItemOutcome.Incomplete || outcome === HuntItemOutcome.Failed)
    || searches.some((search) => search.status === HuntItemSearchStatus.Failed)
  ) {
    status = HuntStatus.Partial;
  }
  const seenSearches = seen.flatMap((item) => item.searches).filter(isSeen);
  return { status, matched: seen.length, hosts: hostsCountOf(seenSearches), verdict: huntRunVerdictOf(items) };
};

export const pendingWorksOf = (details: HuntRunDetails, mode: HuntExecutionMode) => details.works.filter((work) => work.mode === mode && !work.reported_at);
