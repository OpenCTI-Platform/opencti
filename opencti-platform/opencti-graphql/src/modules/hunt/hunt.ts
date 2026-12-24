import { type ModuleDefinition, registerDefinition } from '../../schema/module';
import { ABSTRACT_STIX_DOMAIN_OBJECT } from '../../schema/general';
import { NAME_FIELD, normalizeName } from '../../schema/identifier';
import { objectOrganization } from '../../schema/stixRefRelationship';
import { ENTITY_TYPE_ATTACK_PATTERN, ENTITY_TYPE_CONTAINER_REPORT } from '../../schema/stixDomainObject';
import { STIX_CYBER_OBSERVABLES } from '../../schema/stixCyberObservable';
import { isFeatureEnabled, THREAT_HUNTING_FEATURE_FLAG } from '../../config/conf';
import type { StoreEntity } from '../../types/store';
import { ENTITY_TYPE_INDICATOR } from '../indicator/indicator-types';
import { ENTITY_TYPE_CONTAINER_GROUPING } from '../grouping/grouping-types';
import { ENTITY_TYPE_CONTAINER_CASE_INCIDENT } from '../case/case-incident/case-incident-types';
import { ENTITY_TYPE_CONTAINER_CASE_RFI } from '../case/case-rfi/case-rfi-types';
import { ENTITY_TYPE_CONTAINER_CASE_RFT } from '../case/case-rft/case-rft-types';
import { ENTITY_TYPE_IDENTITY_SECURITY_PLATFORM } from '../securityPlatform/securityPlatform-types';
import { convertHuntToStix_2_0, convertHuntToStix_2_1 } from './hunt-converter';
import {
  ATTRIBUTE_HUNT_LOOKS_FOR,
  ATTRIBUTE_HUNT_SCOPE,
  ATTRIBUTE_HUNT_STARTS_FROM,
  ENTITY_TYPE_HUNT,
  HUNT_DEFAULT_PERIOD_DAYS,
  INPUT_HUNT_LOOKS_FOR,
  INPUT_HUNT_SCOPE,
  INPUT_HUNT_STARTS_FROM,
  RELATION_HUNT_LOOKS_FOR,
  RELATION_HUNT_SCOPE,
  RELATION_HUNT_STARTS_FROM,
  type Stix2Hunt,
  type StixHunt,
  type StoreEntityHunt,
} from './hunt-types';

const featureFlag = THREAT_HUNTING_FEATURE_FLAG;

const HUNT_STARTING_TYPES = [
  ENTITY_TYPE_CONTAINER_REPORT,
  ENTITY_TYPE_CONTAINER_GROUPING,
  ENTITY_TYPE_CONTAINER_CASE_INCIDENT,
  ENTITY_TYPE_CONTAINER_CASE_RFI,
  ENTITY_TYPE_CONTAINER_CASE_RFT,
  ENTITY_TYPE_INDICATOR,
  ...STIX_CYBER_OBSERVABLES,
];

const HUNT_DEFINITION: ModuleDefinition<StoreEntityHunt, StixHunt, Stix2Hunt> = {
  type: {
    id: 'hunt',
    name: ENTITY_TYPE_HUNT,
    category: ABSTRACT_STIX_DOMAIN_OBJECT,
    aliased: false,
  },
  identifier: {
    definition: {
      // The same question about the same objects is the same hunt: launching it again adds a run.
      [ENTITY_TYPE_HUNT]: [{ src: NAME_FIELD }, { src: INPUT_HUNT_STARTS_FROM }],
    },
    resolvers: {
      name(data: object) {
        return normalizeName(data);
      },
      [INPUT_HUNT_STARTS_FROM](data: object) {
        return (data as StoreEntity[]).map((entity) => entity.standard_id).sort().join(',');
      },
    },
  },
  attributes: [
    { name: 'name', label: 'Name', type: 'string', format: 'short', mandatoryType: 'external', editDefault: true, multiple: false, upsert: true, isFilterable: true, featureFlag },
    { name: 'description', label: 'Description', type: 'string', format: 'text', mandatoryType: 'customizable', editDefault: true, multiple: false, upsert: true, isFilterable: true, featureFlag },
    { name: 'hypothesis', label: 'Hypothesis', type: 'string', format: 'text', mandatoryType: 'customizable', editDefault: true, multiple: false, upsert: true, isFilterable: false, featureFlag },
    { name: 'hunt_period_days', label: 'Hunt period in days', type: 'numeric', precision: 'integer', defaultValue: HUNT_DEFAULT_PERIOD_DAYS, mandatoryType: 'internal', editDefault: false, multiple: false, upsert: true, isFilterable: false, featureFlag },
  ],
  relations: [],
  relationsRefs: [
    {
      name: INPUT_HUNT_STARTS_FROM,
      type: 'ref',
      databaseName: RELATION_HUNT_STARTS_FROM,
      stixName: ATTRIBUTE_HUNT_STARTS_FROM,
      label: 'Starts from',
      mandatoryType: 'external',
      editDefault: false,
      multiple: true,
      upsert: true,
      isRefExistingForTypes(this, fromType, toType) {
        return fromType === ENTITY_TYPE_HUNT && this.toTypes.includes(toType);
      },
      isFilterable: true,
      toTypes: HUNT_STARTING_TYPES,
    },
    {
      name: INPUT_HUNT_LOOKS_FOR,
      type: 'ref',
      databaseName: RELATION_HUNT_LOOKS_FOR,
      stixName: ATTRIBUTE_HUNT_LOOKS_FOR,
      label: 'Looks for',
      mandatoryType: 'no',
      editDefault: false,
      multiple: true,
      upsert: true,
      isRefExistingForTypes(this, fromType, toType) {
        return fromType === ENTITY_TYPE_HUNT && this.toTypes.includes(toType);
      },
      isFilterable: true,
      toTypes: [ENTITY_TYPE_ATTACK_PATTERN],
    },
    {
      name: INPUT_HUNT_SCOPE,
      type: 'ref',
      databaseName: RELATION_HUNT_SCOPE,
      stixName: ATTRIBUTE_HUNT_SCOPE,
      label: 'Hunt scope',
      mandatoryType: 'no',
      editDefault: false,
      multiple: true,
      upsert: true,
      isRefExistingForTypes(this, fromType, toType) {
        return fromType === ENTITY_TYPE_HUNT && this.toTypes.includes(toType);
      },
      isFilterable: true,
      toTypes: [ENTITY_TYPE_IDENTITY_SECURITY_PLATFORM],
    },
    { ...objectOrganization, isFilterable: false },
  ],
  representative: (stix: StixHunt) => stix.name,
  converter_2_1: convertHuntToStix_2_1,
  converter_2_0: convertHuntToStix_2_0,
};

// Behind the flag as a whole: a disabled feature adds no entity type to the platform.
if (isFeatureEnabled(THREAT_HUNTING_FEATURE_FLAG)) {
  registerDefinition(HUNT_DEFINITION);
}
