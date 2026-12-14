import { v4 as uuidv4 } from 'uuid';
import { type ModuleDefinition, registerDefinition } from '../../schema/module';
import { ABSTRACT_INTERNAL_OBJECT } from '../../schema/general';
import { authorizedMembers } from '../../schema/attribute-definition';
import { THREAT_HUNTING_FEATURE_FLAG } from '../../config/conf';
import { ENTITY_TYPE_HUNT, HUNT_STATUSES, HUNT_TRIGGERS, type StixHunt, type StoreEntityHunt } from './hunt-types';
import convertHuntToStix from './hunt-converter';

const featureFlag = THREAT_HUNTING_FEATURE_FLAG;

const HUNT_DEFINITION: ModuleDefinition<StoreEntityHunt, StixHunt> = {
  type: {
    id: 'hunt',
    name: ENTITY_TYPE_HUNT,
    category: ABSTRACT_INTERNAL_OBJECT,
    aliased: false,
  },
  identifier: {
    definition: {
      [ENTITY_TYPE_HUNT]: () => uuidv4(),
    },
  },
  attributes: [
    { name: 'name', label: 'Name', type: 'string', format: 'short', mandatoryType: 'internal', editDefault: false, multiple: false, upsert: false, isFilterable: true, featureFlag },
    { name: 'hunt_status', label: 'Hunt status', type: 'string', format: 'enum', values: HUNT_STATUSES, mandatoryType: 'internal', editDefault: false, multiple: false, upsert: false, isFilterable: true, featureFlag },
    { name: 'hunt_trigger', label: 'Hunt trigger', type: 'string', format: 'enum', values: HUNT_TRIGGERS, mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: true, featureFlag },
    { name: 'hunt_period_days', label: 'Hunt period in days', type: 'numeric', precision: 'integer', mandatoryType: 'internal', editDefault: false, multiple: false, upsert: false, isFilterable: false, featureFlag },
    { name: 'hunt_period_start', label: 'Hunt period start', type: 'date', mandatoryType: 'internal', editDefault: false, multiple: false, upsert: false, isFilterable: false, featureFlag },
    { name: 'hunt_period_end', label: 'Hunt period end', type: 'date', mandatoryType: 'internal', editDefault: false, multiple: false, upsert: false, isFilterable: false, featureFlag },
    { name: 'hunt_input_ids', label: 'Hunt inputs', type: 'string', format: 'short', mandatoryType: 'internal', editDefault: false, multiple: true, upsert: false, isFilterable: true, featureFlag },
    { name: 'hunt_source_ids', label: 'Hunt sources', type: 'string', format: 'short', mandatoryType: 'internal', editDefault: false, multiple: true, upsert: false, isFilterable: false, featureFlag },
    { name: 'hunt_observables', label: 'Hunt observables', type: 'string', format: 'json', mandatoryType: 'internal', editDefault: false, multiple: false, upsert: false, isFilterable: false, featureFlag },
    { name: 'hunt_results', label: 'Hunt results', type: 'string', format: 'json', mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: false, featureFlag },
    { name: 'hunt_observables_count', label: 'Observables searched', type: 'numeric', precision: 'integer', mandatoryType: 'internal', editDefault: false, multiple: false, upsert: false, isFilterable: false, featureFlag },
    { name: 'hunt_matched_count', label: 'Matched observables', type: 'numeric', precision: 'integer', mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: true, featureFlag },
    { name: 'hunt_hosts_count', label: 'Affected hosts', type: 'numeric', precision: 'integer', mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: false, featureFlag },
    { name: 'hunt_completed_at', label: 'Hunt completion date', type: 'date', mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: false, featureFlag },
    { name: 'hunt_sighting_ids', label: 'Hunt sightings', type: 'string', format: 'short', mandatoryType: 'no', editDefault: false, multiple: true, upsert: false, isFilterable: false, featureFlag },
    { name: 'hunt_case_id', label: 'Hunt case', type: 'string', format: 'short', mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: false, featureFlag },
    authorizedMembers, // shared with workspaces and PIRs: already mapped
  ],
  relations: [],
  representative: (stix: StixHunt) => stix.name,
  converter_2_1: convertHuntToStix,
};

registerDefinition(HUNT_DEFINITION);
