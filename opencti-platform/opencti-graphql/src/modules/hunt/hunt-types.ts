import type { BasicStoreEntity, StoreEntity } from '../../types/store';
import type { StixDomainObject, StixOpenctiExtensionSDO } from '../../types/stix-2-1-common';
import type { StixDomainObject as StixDomainObject2 } from '../../types/stix-2-0-common';
import type { STIX_EXT_OCTI } from '../../types/stix-2-1-extensions';

export const ENTITY_TYPE_HUNT = 'Hunt';

// Each relation is named after its STIX property: the Python export derives one from the other.
// What the hunt was launched from: a report, an indicator, an observable.
export const INPUT_HUNT_STARTS_FROM = 'huntStartsFrom';
export const RELATION_HUNT_STARTS_FROM = 'starts-from';
export const ATTRIBUTE_HUNT_STARTS_FROM = 'starts_from_refs';
// The techniques it looks for.
export const INPUT_HUNT_LOOKS_FOR = 'huntLooksFor';
export const RELATION_HUNT_LOOKS_FOR = 'looks-for';
export const ATTRIBUTE_HUNT_LOOKS_FOR = 'looks_for_refs';
// The security platforms it searches.
export const INPUT_HUNT_SCOPE = 'huntScope';
export const RELATION_HUNT_SCOPE = 'hunt-scope';
export const ATTRIBUTE_HUNT_SCOPE = 'hunt_scope_refs';

export const HUNT_PERIODS_DAYS = [1, 7, 30];
export const HUNT_DEFAULT_PERIOD_DAYS = 30;

// The question a hunt asks. Shareable: results, hosts, users and queries stay on its runs.
export interface BasicStoreEntityHunt extends BasicStoreEntity {
  name: string;
  description: string;
  hypothesis?: string;
  hunt_period_days: number;
  [RELATION_HUNT_STARTS_FROM]?: string[];
  [RELATION_HUNT_LOOKS_FOR]?: string[];
  [RELATION_HUNT_SCOPE]?: string[];
}

export interface StoreEntityHunt extends StoreEntity {
  name: string;
  description: string;
  hypothesis?: string;
  hunt_period_days: number;
  [INPUT_HUNT_STARTS_FROM]?: StoreEntity[];
  [INPUT_HUNT_LOOKS_FOR]?: StoreEntity[];
  [INPUT_HUNT_SCOPE]?: StoreEntity[];
}

export interface StixHunt extends StixDomainObject {
  name: string;
  description?: string;
  hypothesis?: string;
  hunt_period_days: number;
  [ATTRIBUTE_HUNT_STARTS_FROM]: string[];
  [ATTRIBUTE_HUNT_LOOKS_FOR]: string[];
  [ATTRIBUTE_HUNT_SCOPE]: string[];
  extensions: {
    [STIX_EXT_OCTI]: StixOpenctiExtensionSDO;
  };
}

export interface Stix2Hunt extends StixDomainObject2 {
  name: string;
  description?: string;
  hypothesis?: string;
  hunt_period_days: number;
  [ATTRIBUTE_HUNT_STARTS_FROM]: string[];
  [ATTRIBUTE_HUNT_LOOKS_FOR]: string[];
  [ATTRIBUTE_HUNT_SCOPE]: string[];
}
