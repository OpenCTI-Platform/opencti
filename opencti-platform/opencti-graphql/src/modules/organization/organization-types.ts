import type { BasicIdentityEntity, StoreEntityIdentity } from '../../types/store';
import type { StixIdentity } from '../../types/stix-2-1-sdo';
import type { StixIdentity as StixIdentity2 } from '../../types/stix-2-0-sdo';
import { RELATION_PARTICIPATE_TO } from '../../schema/internalRelationship';

export const ENTITY_TYPE_IDENTITY_ORGANIZATION = 'Organization';

// What the members of an organization are allowed to do and see by default. Editing these requires the access rights,
// so a merge of organizations keeps those of the target and never takes them from a source.
export const ORGANIZATION_ACCESS_ATTRIBUTES = [
  'authorized_authorities',
  'grantable_groups',
  'default_dashboard',
  'default_dashboard_preset',
  'default_hidden_types',
];

// region Database types
export interface BasicStoreEntityOrganization extends BasicIdentityEntity {
  x_opencti_organization_type: string;
  x_opencti_reliability: string;
  sectors: string[];
  default_dashboard: string;
  authorized_authorities?: string[];
  grantable_groups: string[];
  restrict_access: boolean;
  [RELATION_PARTICIPATE_TO]: string[];
}

export interface StoreEntityOrganization extends StoreEntityIdentity, BasicStoreEntityOrganization {}
// endregion

// region Stix type
export type StixOrganization = StixIdentity;
// endregion

// region Stix 2.0 type
export type Stix2Organization = StixIdentity2;
// endregion
