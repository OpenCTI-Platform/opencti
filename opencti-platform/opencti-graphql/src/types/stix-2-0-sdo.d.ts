import type { StixDate, StixDomainObject } from './stix-2-0-common';
import type { StixInternalKillChainPhase } from './stix-2-0-smo';

// Attack Pattern Specific Properties
// name, description, aliases, kill_chain_phases
export interface StixAttackPattern extends StixDomainObject {
  name: string;
  description: string;
  aliases: Array<string>;
  kill_chain_phases: Array<StixInternalKillChainPhase>;
  x_mitre_id: string;
  x_mitre_platforms: Array<string>;
  x_mitre_permissions_required: Array<string>;
  x_mitre_detection: string;
}

// Course of Action Specific Properties
// name, description
export interface StixCourseOfAction extends StixDomainObject {
  name: string;
  description: string;
  x_opencti_aliases: Array<string>;
  x_mitre_id: string;
  x_opencti_threat_hunting: string;
  x_opencti_log_sources: Array<string>;
}

export interface StixCampaign extends StixDomainObject {
  name: string;
  description: string;
  aliases: Array<string>;
  first_seen: StixDate;
  last_seen: StixDate;
  objective: string;
}

export interface StixIntrusionSet extends StixDomainObject {
  name: string;
  description: string;
  aliases: Array<string>;
  first_seen: StixDate;
  last_seen: StixDate;
  goals: Array<string>;
  resource_level: string;
  primary_motivation: string;
  secondary_motivations: Array<string>;
  x_opencti_score: number;
}

export interface StixThreatActor extends StixDomainObject {
  name: string;
  description: string;
  threat_actor_types: Array<string>;
  aliases: Array<string>;
  first_seen: StixDate;
  last_seen: StixDate;
  roles: Array<string>;
  goals: Array<string>;
  sophistication: string;
  resource_level: string;
  primary_motivation: string;
  secondary_motivations: Array<string>;
  personal_motivations: Array<string>;
  x_opencti_score: number;
}

export interface StixMalware extends StixDomainObject {
  name: string; // optional
  description: string; // optional
  malware_types: Array<string>; // optional
  is_family: boolean;
  aliases: Array<string>; // optional
  kill_chain_phases: Array<StixKillChainPhase>; // optional
  first_seen: StixDate; // optional
  last_seen: StixDate; // optional
  architecture_execution_envs: Array<string>; // optional
  implementation_languages: Array<string>; // optional
  capabilities: Array<string>; // optional
  operating_system_refs: Array<StixId>; // optional
  sample_refs: Array<StixId>; // optional
  x_opencti_score: number;
}

export interface StixTool extends StixDomainObject {
  name: string;
  description: string; // optional
  tool_types: Array<string>; // tool-type-ov - optional
  aliases: Array<string>; // optional
  kill_chain_phases: Array<StixKillChainPhase>; // optional
  tool_version: string;
}

// Location Specific Properties
// name, description, latitude, longitude, precision, region, country, city, street_address, postal_code
export interface StixLocation extends StixDomainObject {
  name: string; // optional
  description: string; // optional
  latitude: number | undefined; // optional
  longitude: number | undefined; // optional
  precision: number | undefined; // optional
  region: string | undefined; // optional
  country: string | undefined; // optional
  city: string | undefined; // optional
  street_address: string; // optional
  postal_code: string; // optional
  x_opencti_location_type: string;
  x_opencti_aliases: Array<string>;
}

// Identity Specific Properties
// name, description, roles, identity_class, sectors, contact_information
export interface StixIdentity extends StixDomainObject {
  name: string; // optional
  description: string; // optional
  roles: Array<string>; // optional
  identity_class: string; // 'individual' | 'group' | 'system' | 'organization' | 'class' | 'unknown'; // optional
  sectors: Array<string>; // optional
  contact_information: string; // optional
  x_opencti_aliases: Array<string>;
  x_opencti_firstname: string;
  x_opencti_lastname: string;
  x_opencti_organization_type: string;
  x_opencti_reliability: string;
  x_opencti_score: number;
  x_opencti_system_category: string;
  x_opencti_system_subcategory: string;
  x_opencti_internet_facing: string;
  x_opencti_criticality: string;
  x_opencti_environment: string;
  x_opencti_owner: string;
  x_opencti_platform: string;
  x_opencti_citizenship_document_type: string;
}

export interface StixIncident extends StixDomainObject {
  name: string;
  description: string; // optional
  incident_type: string; // optional
  first_seen: StixDate;
  last_seen: StixDate;
  objective: string;
  aliases: Array<string>;
  source: string;
  severity: string;
  x_opencti_score: number;
}

// Container specific Properties
export interface StixContainer extends StixDomainObject {
  object_refs: Array<StixId>;
}

export interface StixReport extends StixContainer {
  name: string;
  description: string;
  report_types: Array<string>;
  published: StixDate;
  content: string;
  x_opencti_reliability: string;
}

export interface StixNote extends StixContainer {
  abstract: string;
  content: string;
  authors: Array<string>; // optional
  note_types: Array<string>;
  likelihood: number;
}

export interface StixObservedData extends StixContainer {
  first_observed: StixDate;
  last_observed: StixDate;
  number_observed: number;
}

export interface StixOpinion extends StixContainer {
  explanation: string; // optional
  authors: Array<string>; // optional
  opinion: 'strongly-disagree' | 'disagree' | 'neutral' | 'agree' | 'strongly-agree';
}

// Indicator Specific Properties
export interface StixIndicator extends StixDomainObject {
  name: string;
  description: string;
  indicator_types: Array<string>;
  pattern: string;
  pattern_type: string;
  pattern_version: string;
  valid_from: StixDate;
  valid_until: StixDate;
  kill_chain_phases: Array<StixInternalKillChainPhase>;
  x_opencti_score: number;
  x_opencti_detection: boolean;
  x_opencti_main_observable_type: string;
  x_mitre_platforms: Array<string>;
}

// Infrastructure Specific Properties
export interface StixInfrastructure extends StixDomainObject {
  name: string;
  description: string;
  infrastructure_types: Array<string>;
  aliases: Array<string>;
  kill_chain_phases: Array<StixInternalKillChainPhase>;
  first_seen: StixDate;
  last_seen: StixDate;
}
