import type { BasicStoreEntity, StoreEntity } from '../../../types/store';
import type { StixInternal } from '../../../types/stix-2-1-common';
import {
  HuntExecutionMode,
  HuntItemOutcome,
  HuntItemReportStatus,
  HuntItemSearchStatus,
  HuntItemType,
  HuntSkipReason,
  HuntStatus,
  HuntTrigger,
  HuntVerdict,
} from '../../../generated/graphql';

export const ENTITY_TYPE_HUNT_RUN = 'Hunt-Run';

// The kinds of value a hunt can search for. Each source maps a kind to the fields that hold it.
export const HUNT_OBSERVABLE_KINDS = ['ipv4', 'ipv6', 'domain', 'url', 'md5', 'sha1', 'sha256'] as const;
export type HuntObservableKind = typeof HUNT_OBSERVABLE_KINDS[number];

// The rules a hunt can run: the pattern types of the indicators that hold them. Sigma is translated by the
// connector for its platform. A native query is run as written, only on platforms of its language.
export const HUNT_SIGMA = 'sigma';
export const HUNT_NATIVE_LANGUAGES = ['spl', 'eql', 'logscale', 'kql', 'esql', 'yara-l', 'xql'] as const;
export const HUNT_RULE_LANGUAGES = [HUNT_SIGMA, ...HUNT_NATIVE_LANGUAGES] as const;
export type HuntRuleLanguage = typeof HUNT_RULE_LANGUAGES[number];

export const HUNT_STATUSES = Object.values(HuntStatus);
export const HUNT_ACTIVE_STATUSES = [HuntStatus.Preparing, HuntStatus.ToApprove, HuntStatus.Running];
export const HUNT_VERDICTS = Object.values(HuntVerdict);

// What started a hunt. Only analysts launch hunts today; schedules, agents and other products
// will launch them through the same engine, and the history tells them apart.
export const HUNT_TRIGGERS = Object.values(HuntTrigger);

// An OpenCTI object an item was taken from.
export interface HuntItemSource {
  entity_id: string;
  entity_type: string;
  entity_name: string;
}

// One thing the hunt looks for: a value or a rule.
export interface HuntItem {
  id: string; // unique in its run only
  type: HuntItemType;
  kind: HuntObservableKind | HuntRuleLanguage;
  value: string; // the value, or the name of the rule
  content?: string; // the text of the rule
  sources: HuntItemSource[]; // every object it comes from: each of them is sighted when it is seen
}

export interface HuntSkippedItem extends HuntItemSource {
  reason: HuntSkipReason;
}

// A source as it was at launch: what it supported then decides what was not searched.
export interface HuntRunSource {
  id: string;
  name: string;
  platform_id: string; // the security platform its sightings are sighted by
  kinds: HuntObservableKind[];
  languages: HuntRuleLanguage[];
}

// One request to a connector. A report is accepted for a request that was made, once.
export interface HuntRequestWork {
  source_id: string;
  mode: HuntExecutionMode;
  work_id: string;
  sent_at: string;
  reported_at: string | null;
}

// The query a source runs for a rule, or why it cannot. The approved text is the one that is run.
export interface HuntRuleQuery {
  source_id: string;
  item_id: string;
  query: string | null;
  error: string | null;
}

export interface HuntExample {
  timestamp: string | null;
  host: string | null;
  index: string;
  event_id: string;
  summary: string; // a few fields of the event, rendered as text
}

export interface HuntItemResult {
  item_id: string;
  status: HuntItemReportStatus;
  error: string | null;
  query: string | null;
  link: string | null; // the original telemetry, in the source's own interface
  events_count: number;
  hosts_count: number;
  hosts: string[];
  host_events: Array<{ host: string; count: number }>;
  first_seen: string | null;
  last_seen: string | null;
  examples: HuntExample[];
}

// What one source answered.
export interface HuntSourceExecution {
  source_id: string;
  status: 'completed' | 'failed';
  error: string | null;
  duration_ms: number;
  retention_days: number | null; // null when the source never answered
  retention_warning: boolean; // it keeps less than the period: what was not seen may have been missed
  query_language: string | null;
  index: string | null;
  requests: number | null;
  link: string | null;
  fields: Array<{ kind: string; fields: string[] }>;
  items: HuntItemResult[];
}

// Everything that is deleted after the retention of the details. Holds hosts, users and queries.
export interface HuntRunDetails {
  items: HuntItem[];
  skipped: HuntSkippedItem[];
  skipped_count: number;
  sources: HuntRunSource[];
  works: HuntRequestWork[];
  queries: HuntRuleQuery[];
  executions: HuntSourceExecution[];
}

export interface HuntItemVerdict {
  item_id: string;
  verdict: HuntVerdict;
  author_id: string;
  date: string;
  comment: string | null;
}

export { HuntExecutionMode, HuntItemOutcome, HuntItemReportStatus, HuntItemSearchStatus, HuntItemType, HuntSkipReason, HuntStatus, HuntTrigger, HuntVerdict };

// One search of a hunt. Internal: it holds hosts, users and queries, so it is never exported nor streamed.
export interface BasicStoreEntityHuntRun extends BasicStoreEntity {
  name: string;
  hunt_id: string; // the hunt this run answers
  hunt_status: HuntStatus;
  hunt_trigger: HuntTrigger;
  hunt_period_days: number;
  hunt_period_start: Date;
  hunt_period_end: Date;
  hunt_input_ids: string[];
  hunt_searched_ids?: string[]; // every object its values and rules come from
  hunt_seen_ids?: string[]; // those that were seen
  hunt_latest?: boolean; // the latest run of its hunt: the one that answers for it
  hunt_source_ids: string[];
  hunt_details?: string | null; // JSON: HuntRunDetails, absent once deleted
  hunt_details_deleted_at?: Date | null;
  hunt_verdicts?: string | null; // JSON: HuntItemVerdict[]
  hunt_verdict?: HuntVerdict | null; // the summary of the run, kept with it
  hunt_observables_count: number;
  hunt_rules_count: number;
  hunt_matched_count?: number;
  hunt_hosts_count?: number;
  hunt_completed_at?: Date | null;
  hunt_sighting_ids?: string[];
}

export interface StoreEntityHuntRun extends StoreEntity {
  name: string;
  hunt_status: HuntStatus;
}

export interface StixHuntRun extends StixInternal {
  name: string;
}
