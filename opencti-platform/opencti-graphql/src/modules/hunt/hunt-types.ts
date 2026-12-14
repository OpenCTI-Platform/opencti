import type { BasicStoreEntity, StoreEntity } from '../../types/store';
import type { StixInternal } from '../../types/stix-2-1-common';
import type { AuthorizedMember } from '../../utils/access';
import { HuntQueryType, HuntStatus, HuntTrigger } from '../../generated/graphql';

export { HuntValueOutcome } from '../../generated/graphql';

export const ENTITY_TYPE_HUNT = 'Hunt';

// The kinds of value a hunt can search for. Each source maps a kind to the fields that hold it.
export const HUNT_OBSERVABLE_KINDS = ['ipv4', 'ipv6', 'domain', 'url', 'md5', 'sha1', 'sha256'] as const;
export type HuntObservableKind = typeof HUNT_OBSERVABLE_KINDS[number];

// Lifecycle of a whole hunt: running, completed, partial (some searches failed) or failed.
export const HUNT_STATUSES = Object.values(HuntStatus);

// What started a hunt. Only analysts launch hunts today; schedules (Q2), agents (Q3) and other products
// such as OpenAEV (Q4) will launch them through the same engine, and the history tells them apart.
export const HUNT_TRIGGERS = Object.values(HuntTrigger);

// How a source can be searched. Atomic values only for now: Sigma rules and native queries (Q2) will be
// declared by the connectors that support them, next to the kinds of value they search.
export const HUNT_QUERY_TYPES = Object.values(HuntQueryType);

export interface HuntObservable {
  kind: HuntObservableKind;
  value: string;
  entity_id: string; // the OpenCTI entity the value was taken from (observable or indicator)
  entity_type?: string; // its type and name, to tell the analyst where the value comes from
  entity_name?: string;
}

export interface HuntEvidence {
  timestamp: string | null;
  host: string | null;
  index: string;
  event_id: string;
  summary: string; // a few fields of the event, rendered as text
}

export interface HuntMatch {
  kind: HuntObservableKind;
  value: string;
  entity_id: string;
  source_id: string;
  events_count: number;
  hosts: string[];
  host_events?: Array<{ host: string; count: number }>; // events per host, for the most active hosts
  hosts_count: number;
  first_seen: string | null;
  last_seen: string | null;
  evidences: HuntEvidence[];
  link: string | null; // deep link to the original telemetry in the source's own interface
}

// Per source, the values searched, unsupported and failed are counted apart on purpose:
// a search that failed or never ran is not a negative result.
export interface HuntSourceExecution {
  source_id: string;
  source_name: string;
  status: 'completed' | 'failed';
  error: string | null;
  searched: number; // observable/source combinations actually searched
  unsupported: number; // values of a kind the source cannot search
  failed: number;
  retention_warning: boolean; // the requested window is longer than what the source retains
  duration_ms: number;
  // How the source was searched, shown to the analyst so a hunt can be checked by hand.
  index?: string;
  fields?: Partial<Record<HuntObservableKind, string[]>>; // the fields searched, per kind of value hunted
  requests?: number;
  failed_values?: string[]; // "kind:value" of the values whose search failed
  link?: string | null; // the whole hunt, in the source's own interface
  retention_days?: number | null; // what the source keeps, as the connector reports it
  query_language?: string | null; // KQL, SPL, KQL (Sentinel)...: how to read the queries
  searches?: HuntValueQuery[]; // the query run for each value, so the analyst can run it again by hand
}

export interface HuntValueQuery {
  kind: HuntObservableKind;
  value: string;
  query: string | null;
  link: string | null;
}

// What came of one value across every source: seen beats not seen, which beats not searched.
export type HuntValueSearchStatus = 'searched' | 'unsupported' | 'failed' | 'pending';

export interface HuntResults {
  executions: HuntSourceExecution[];
  matches: HuntMatch[];
}

export interface BasicStoreEntityHunt extends BasicStoreEntity {
  name: string;
  hunt_status: HuntStatus;
  hunt_trigger?: HuntTrigger; // absent on hunts launched before triggers existed: manual
  hunt_period_days: number;
  hunt_period_start: Date;
  hunt_period_end: Date;
  hunt_input_ids: string[];
  hunt_source_ids: string[];
  hunt_observables: string; // JSON: HuntObservable[]
  hunt_results: string; // JSON: HuntResults
  hunt_observables_count: number;
  hunt_matched_count: number;
  hunt_hosts_count: number;
  hunt_completed_at: Date | null;
  hunt_sighting_ids?: string[]; // sightings created from the matches, once
  hunt_case_id?: string | null; // the case opened from the hunt, once
  restricted_members: Array<AuthorizedMember>;
}

export interface StoreEntityHunt extends StoreEntity {
  name: string;
  hunt_status: HuntStatus;
  restricted_members: Array<AuthorizedMember>;
}

export interface StixHunt extends StixInternal {
  name: string;
}
