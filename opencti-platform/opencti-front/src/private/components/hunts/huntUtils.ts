import type { ChipSeverity } from '@filigran/design-system';

export type HuntStatusValue = 'running' | 'completed' | 'partial' | 'failed' | '%future added value';

export const HUNT_PERIODS = [1, 7, 30];

export const huntStatusSeverity = (status: HuntStatusValue): ChipSeverity => {
  switch (status) {
    case 'completed':
      return 'low';
    case 'partial':
      return 'high';
    case 'failed':
      return 'critical';
    default:
      return 'info';
  }
};

// Untranslated labels: every caller passes them through t_i18n.
export const huntStatusLabel = (status: HuntStatusValue) => {
  switch (status) {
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

export const huntDurationMs = (createdAt: string, completedAt?: string | null) => {
  if (!completedAt) return null;
  return Math.max(0, new Date(completedAt).getTime() - new Date(createdAt).getTime());
};

// A hunt often answers in milliseconds: rounding to seconds would always say 0.
export const huntDurationParts = (ms: number): { amount: number; unit: 'ms' | 's' | 'min' } => {
  if (ms < 1000) return { amount: ms, unit: 'ms' };
  if (ms < 10_000) return { amount: Math.round(ms / 100) / 10, unit: 's' };
  if (ms < 120_000) return { amount: Math.round(ms / 1000), unit: 's' };
  return { amount: Math.round(ms / 60_000), unit: 'min' };
};

export type HuntOutcome = 'seen' | 'not_seen' | 'not_searched' | 'failed' | 'pending' | '%future added value';

// Seen draws the eye without alarming: a match is something to look at, not yet an incident. Red is kept for failures.
export const huntOutcomeSeverity = (outcome: HuntOutcome): ChipSeverity => {
  switch (outcome) {
    case 'seen':
      return 'medium';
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
    case 'running':
      return 0;
    case 'failed':
      return 1;
    case 'partial':
      return 2;
    default:
      return 3;
  }
};

// What came of a hunt, in a word, for filtering the history.
export type HuntResultValue = 'seen' | 'nothing_seen' | 'no_result' | 'pending';
export const huntResultOf = (status: HuntStatusValue, matchedCount: number | null | undefined): HuntResultValue => {
  if (status === 'running') return 'pending';
  if ((matchedCount ?? 0) > 0) return 'seen';
  return status === 'failed' ? 'no_result' : 'nothing_seen';
};

// A short period for a table cell: "24 h", "7 days".
export const huntPeriodShortLabel = (days: number) => (days === 1 ? '24 hours' : `${days} days`);
