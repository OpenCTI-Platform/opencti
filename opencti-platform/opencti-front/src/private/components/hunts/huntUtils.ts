import type { ChipSeverity } from '@filigran/design-system';

export type HuntStatusValue = 'preparing' | 'to_approve' | 'running' | 'completed' | 'partial' | 'failed' | 'cancelled' | '%future added value';

// The platforms are working: the hunt moves on by itself. One to approve waits for an analyst instead.
export const isHuntWorking = (status: HuntStatusValue) => status === 'preparing' || status === 'running';
export const isHuntOpen = (status: HuntStatusValue) => isHuntWorking(status) || status === 'to_approve';

export const HUNT_PERIODS = [1, 7, 30];

export const huntStatusSeverity = (status: HuntStatusValue): ChipSeverity => {
  switch (status) {
    case 'completed':
      return 'low';
    case 'partial':
      return 'high';
    case 'failed':
      return 'critical';
    case 'to_approve':
      return 'medium';
    case 'cancelled':
      return 'neutral';
    default:
      return 'info';
  }
};

// Untranslated labels: every caller passes them through t_i18n.
export const huntStatusLabel = (status: HuntStatusValue) => {
  switch (status) {
    case 'preparing':
      return 'Preparing the queries';
    case 'to_approve':
      return 'To approve';
    case 'cancelled':
      return 'Cancelled';
    case 'running':
      return 'Running';
    case 'completed':
      return 'Completed';
    case 'partial':
      return 'Partial';
    case 'failed':
      return 'Failed';
    default:
      return status;
  }
};

export const huntKindLabel = (kind: string) => {
  switch (kind) {
    case 'ipv4':
      return 'IPv4 address';
    case 'ipv6':
      return 'IPv6 address';
    case 'domain':
      return 'Domain';
    case 'url':
      return 'URL';
    case 'md5':
      return 'MD5';
    case 'sha1':
      return 'SHA-1';
    case 'sha256':
      return 'SHA-256';
    case 'sigma':
      return 'Sigma rule';
    case 'logscale':
      return 'LogScale query';
    case 'kql':
      return 'KQL query';
    case 'spl':
      return 'SPL query';
    case 'eql':
      return 'EQL query';
    case 'esql':
      return 'ES|QL query';
    case 'yara-l':
      return 'YARA-L query';
    case 'xql':
      return 'XQL query';
    default:
      return kind;
  }
};

export const huntPeriodLabel = (days: number) => {
  if (days === 1) return 'Last 24 hours';
  return days === 7 ? 'Last 7 days' : 'Last 30 days';
};

// Long values (hashes, URLs) are cut in the middle, where they are least telling.
export const shortenValue = (value: string, max = 48) => {
  if (value.length <= max) return value;
  const side = Math.floor((max - 1) / 2);
  return `${value.slice(0, side)}…${value.slice(-side)}`;
};

export type HuntOutcome = 'seen' | 'not_seen' | 'incomplete' | 'not_searched' | 'failed' | 'pending' | '%future added value';

// Seen draws the eye without alarming: a match is something to look at, not yet an incident. Red is kept for failures.
export const huntOutcomeSeverity = (outcome: HuntOutcome): ChipSeverity => {
  switch (outcome) {
    case 'seen':
      return 'medium';
    case 'incomplete':
      return 'high';
    case 'failed':
      return 'critical';
    case 'pending':
      return 'info';
    default:
      return 'neutral';
  }
};

export const huntOutcomeLabel = (outcome: HuntOutcome) => {
  switch (outcome) {
    case 'seen':
      return 'Seen';
    case 'not_seen':
      return 'Not seen';
    case 'incomplete':
      return 'Incomplete';
    case 'not_searched':
      return 'Not searched';
    case 'failed':
      return 'Search failed';
    case 'pending':
      return 'Searching';
    default:
      return outcome;
  }
};

export const huntSearchStatusLabel = (status: string) => {
  switch (status) {
    case 'searched':
      return 'Searched';
    case 'incomplete':
      return 'Incomplete';
    case 'limit_reached':
      return 'Too many events: not all were read';
    case 'unsupported':
      return 'Not searchable';
    case 'failed':
      return 'Search failed';
    case 'pending':
      return 'Searching';
    default:
      return status;
  }
};

// The period inside a sentence: "seen on 4 hosts in the last 7 days".
export const huntPeriodPhrase = (days: number) => {
  if (days === 1) return 'in the last 24 hours';
  return days === 7 ? 'in the last 7 days' : 'in the last 30 days';
};

// Hunts of the history are grouped by the local day they were launched on.
export const huntDayKey = (date: string | Date) => {
  const day = new Date(date);
  return `${day.getFullYear()}-${String(day.getMonth() + 1).padStart(2, '0')}-${String(day.getDate()).padStart(2, '0')}`;
};

// "Today" and "Yesterday" read faster than a date; older days keep their date (null here).
export const huntRelativeDayLabel = (date: string | Date, now = new Date()) => {
  const key = huntDayKey(date);
  if (key === huntDayKey(now)) return 'Today';
  const yesterday = new Date(now);
  yesterday.setDate(now.getDate() - 1);
  return key === huntDayKey(yesterday) ? 'Yesterday' : null;
};

export type HuntTriggerValue = 'manual' | 'schedule' | 'agent' | 'external' | '%future added value';

// Who or what launched a hunt. Shown only when it is not the analyst: by hand is the normal case.
export const huntTriggerLabel = (trigger: HuntTriggerValue) => {
  switch (trigger) {
    case 'schedule':
      return 'Scheduled';
    case 'agent':
      return 'By an agent';
    case 'external':
      return 'From another product';
    default:
      return 'By hand';
  }
};

// Sorting hunts by status: what still needs the analyst comes first.
export const huntStatusRank = (status: HuntStatusValue) => {
  switch (status) {
    case 'to_approve':
      return 0;
    case 'preparing':
    case 'running':
      return 1;
    case 'failed':
      return 2;
    case 'partial':
      return 3;
    default:
      return 4;
  }
};

// What came of a hunt, in a word, for filtering the history.
export type HuntResultValue = 'seen' | 'nothing_seen' | 'no_result' | 'pending';
export const huntResultOf = (status: HuntStatusValue, matchedCount: number | null | undefined): HuntResultValue => {
  if (isHuntOpen(status)) return 'pending';
  if ((matchedCount ?? 0) > 0) return 'seen';
  return status === 'failed' || status === 'cancelled' ? 'no_result' : 'nothing_seen';
};

// A short period for a table cell: "24 h", "7 days".
export const huntPeriodShortLabel = (days: number) => (days === 1 ? '24 hours' : `${days} days`);

// One search per value or rule and source: how many were done, could not be done, or failed.
export const huntCoverageOf = (items: ReadonlyArray<{ readonly searches: ReadonlyArray<{ readonly status: string }> }>) => {
  const statuses = items.flatMap((item) => item.searches.map((search) => search.status));
  const count = (...wanted: string[]) => statuses.filter((status) => wanted.includes(status)).length;
  return {
    requested: statuses.length,
    searched: count('searched'),
    incomplete: count('incomplete', 'limit_reached'),
    unsupported: count('unsupported'),
    failed: count('failed'),
  };
};

// The platforms translate, wait for an approval or search: all three can be cancelled.
export const canCancelHunt = isHuntOpen;

export type HuntVerdictValue = 'malicious' | 'benign' | 'inconclusive' | 'to_review' | '%future added value';

export const huntVerdictLabel = (verdict: HuntVerdictValue) => {
  switch (verdict) {
    case 'malicious':
      return 'Malicious';
    case 'benign':
      return 'Benign';
    case 'inconclusive':
      return 'Inconclusive';
    case 'to_review':
      return 'To review';
    default:
      return verdict;
  }
};

export const huntVerdictSeverity = (verdict: HuntVerdictValue): ChipSeverity => {
  switch (verdict) {
    case 'malicious':
      return 'critical';
    case 'to_review':
      return 'medium';
    case 'benign':
      return 'low';
    default:
      return 'neutral';
  }
};

// Only what was seen is judged: the server refuses anything else.
export const canJudgeHuntItem = (outcome: HuntOutcome) => outcome === 'seen';

// Only what was seen gets a verdict: nobody judged the rest, so it shows none.
export const huntItemVerdictOf = (outcome: HuntOutcome, verdict: HuntVerdictValue | null | undefined): HuntVerdictValue | null => {
  if (!canJudgeHuntItem(outcome)) return null;
  return verdict ?? 'to_review';
};

export const huntSkipReasonLabel = (reason: string) => {
  switch (reason) {
    case 'revoked':
      return 'Revoked indicator';
    case 'expired':
      return 'Expired indicator';
    case 'unsupported':
      return 'Nothing in it can be searched';
    case 'not_allowed':
      return 'You are not allowed to run native queries';
    default:
      return reason;
  }
};

export const huntOutcomeCounts = (items: ReadonlyArray<{ readonly outcome: HuntOutcome }>) => {
  return (['seen', 'not_seen', 'incomplete', 'not_searched', 'failed', 'pending'] as const)
    .map((outcome) => ({ outcome, count: items.filter((item) => item.outcome === outcome).length }))
    .filter(({ count }) => count > 0);
};

export interface HuntItemView {
  readonly id: string;
  readonly type: string;
  readonly kind: string;
  readonly value: string;
  readonly sources: ReadonlyArray<{ readonly entity_id: string; readonly entity_type: string; readonly entity_name: string }>;
  readonly outcome: HuntOutcome;
  readonly events_count: number;
  readonly hosts_count: number;
  readonly last_seen?: string | null;
  readonly verdict?: HuntVerdictValue | null;
  readonly verdict_date?: string | null;
  readonly verdict_comment?: string | null;
  readonly verdict_author?: { readonly name: string } | null;
  readonly searches: ReadonlyArray<{
    readonly source_id: string;
    readonly source_name: string;
    readonly status: string;
    readonly error?: string | null;
    readonly events_count: number;
    readonly hosts: ReadonlyArray<string>;
    readonly hosts_count: number;
    readonly first_seen?: string | null;
    readonly last_seen?: string | null;
    readonly link?: string | null;
    readonly query?: string | null;
    readonly examples: ReadonlyArray<{
      readonly timestamp?: string | null;
      readonly host?: string | null;
      readonly index: string;
      readonly event_id: string;
      readonly summary: string;
    }>;
  }>;
}

// What is left to judge comes first. An item without a clear answer is never counted as not seen.
export const huntItemGroups = <T extends { readonly outcome: HuntOutcome; readonly verdict?: HuntVerdictValue | null }>(items: ReadonlyArray<T>) => {
  const toReview = (item: T) => huntItemVerdictOf(item.outcome, item.verdict) === 'to_review';
  return {
    toReview: items.filter(toReview),
    reviewed: items.filter((item) => item.outcome === 'seen' && !toReview(item)),
    unanswered: items.filter((item) => !['seen', 'pending', 'not_seen'].includes(item.outcome)),
    pending: items.filter((item) => item.outcome === 'pending'),
    notSeen: items.filter((item) => item.outcome === 'not_seen'),
  };
};

export interface HuntExecutionRetention {
  readonly source_id: string;
  readonly retention_days?: number | null;
  readonly retention_warning: boolean;
}

export interface HuntExplanation {
  label: string;
  values?: Record<string, string | number>;
}

// Why an item that was not seen cannot be answered with "not seen", platform by platform.
export const huntOutcomeExplanations = (
  item: {
    readonly type: string;
    readonly outcome: HuntOutcome;
    readonly searches: ReadonlyArray<{ readonly source_id: string; readonly source_name: string; readonly status: string }>;
  },
  executions: ReadonlyArray<HuntExecutionRetention>,
): HuntExplanation[] => {
  switch (item.outcome) {
    case 'not_seen':
      return [{ label: 'Searched over the whole period by every platform that supports it, and not seen.' }];
    case 'not_searched':
      return [{
        label: item.type === 'rule'
          ? 'No selected platform can run this kind of rule: it was not searched.'
          : 'No selected platform can search this kind of value: it was not searched.',
      }];
    case 'failed':
      return [{ label: 'The search failed: whether it is present is unknown.' }];
    case 'incomplete':
      return [
        { label: 'Not everything could be searched: whether it is present is unknown.' },
        ...item.searches.flatMap((search): HuntExplanation[] => {
          const source = search.source_name;
          const execution = executions.find(({ source_id }) => source_id === search.source_id);
          if (search.status === 'limit_reached') return [{ label: '{source}: the search did not read everything.', values: { source } }];
          if (search.status === 'failed') return [{ label: '{source}: the search failed.', values: { source } }];
          if (search.status !== 'incomplete') return [];
          if (execution?.retention_warning && execution.retention_days) {
            return [{
              label: '{source} keeps {days, plural, one {# day} other {# days}} of events: older events were not searched.',
              values: { source, days: execution.retention_days },
            }];
          }
          return [{ label: '{source} gave no answer for this item.', values: { source } }];
        }),
      ];
    default:
      return [];
  }
};

// The kinds of value and rule languages of a hunt that none of the chosen platforms can search.
export const huntUnsupportedKinds = (
  kinds: ReadonlyArray<string>,
  languages: ReadonlyArray<string>,
  sources: ReadonlyArray<{ readonly supported_kinds: ReadonlyArray<string>; readonly supported_languages: ReadonlyArray<string> }>,
) => ({
  kinds: Array.from(new Set(kinds)).filter((kind) => !sources.some((source) => source.supported_kinds.includes(kind))),
  languages: Array.from(new Set(languages)).filter((language) => !sources.some((source) => source.supported_languages.includes(language))),
});

// What the server said when it refused, and when to try again if it said so.
export const huntRefusalOf = (error: unknown) => {
  type GraphQLFailure = { message?: string; extensions?: { data?: { retry_at?: string } }; data?: { retry_at?: string } };
  const failure = (error as { res?: { errors?: GraphQLFailure[] } } | null)?.res?.errors?.[0];
  return {
    message: failure?.message ?? (error as Error | null)?.message ?? '',
    retryAt: failure?.extensions?.data?.retry_at ?? failure?.data?.retry_at ?? null,
  };
};
