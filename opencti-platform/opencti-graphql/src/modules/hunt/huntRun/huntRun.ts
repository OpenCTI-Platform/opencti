import { v4 as uuidv4 } from 'uuid';
import { type ModuleDefinition, registerDefinition } from '../../../schema/module';
import { ABSTRACT_INTERNAL_OBJECT } from '../../../schema/general';
import { objectMarking, objectOrganization } from '../../../schema/stixRefRelationship';
import { THREAT_HUNTING_FEATURE_FLAG } from '../../../config/conf';
import { ENTITY_TYPE_HUNT_RUN, HUNT_STATUSES, HUNT_TRIGGERS, HUNT_VERDICTS, type StixHuntRun, type StoreEntityHuntRun } from './huntRun-types';
import convertHuntRunToStix from './huntRun-converter';

const featureFlag = THREAT_HUNTING_FEATURE_FLAG;

const HUNT_RUN_DEFINITION: ModuleDefinition<StoreEntityHuntRun, StixHuntRun> = {
  type: {
    id: 'hunt-run',
    name: ENTITY_TYPE_HUNT_RUN,
    category: ABSTRACT_INTERNAL_OBJECT,
    aliased: false,
  },
  identifier: {
    definition: {
      [ENTITY_TYPE_HUNT_RUN]: () => uuidv4(),
    },
  },
  attributes: [
    { name: 'name', label: 'Name', type: 'string', format: 'short', mandatoryType: 'internal', editDefault: false, multiple: false, upsert: false, isFilterable: true, featureFlag },
    { name: 'hunt_id', label: 'Hunt', type: 'string', format: 'short', mandatoryType: 'internal', editDefault: false, multiple: false, upsert: false, isFilterable: true, featureFlag },
    { name: 'hunt_status', label: 'Hunt status', type: 'string', format: 'enum', values: HUNT_STATUSES, mandatoryType: 'internal', editDefault: false, multiple: false, upsert: false, isFilterable: true, featureFlag },
    { name: 'hunt_trigger', label: 'Hunt trigger', type: 'string', format: 'enum', values: HUNT_TRIGGERS, mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: true, featureFlag },
    { name: 'hunt_period_days', label: 'Hunt period in days', type: 'numeric', precision: 'integer', mandatoryType: 'internal', editDefault: false, multiple: false, upsert: false, isFilterable: false, featureFlag },
    { name: 'hunt_period_start', label: 'Hunt period start', type: 'date', mandatoryType: 'internal', editDefault: false, multiple: false, upsert: false, isFilterable: false, featureFlag },
    { name: 'hunt_period_end', label: 'Hunt period end', type: 'date', mandatoryType: 'internal', editDefault: false, multiple: false, upsert: false, isFilterable: false, featureFlag },
    { name: 'hunt_input_ids', label: 'Hunt inputs', type: 'string', format: 'short', mandatoryType: 'internal', editDefault: false, multiple: true, upsert: false, isFilterable: true, featureFlag },
    { name: 'hunt_searched_ids', label: 'Hunt searched objects', type: 'string', format: 'short', mandatoryType: 'no', editDefault: false, multiple: true, upsert: false, isFilterable: true, featureFlag },
    { name: 'hunt_seen_ids', label: 'Hunt seen objects', type: 'string', format: 'short', mandatoryType: 'no', editDefault: false, multiple: true, upsert: false, isFilterable: false, featureFlag },
    { name: 'hunt_latest', label: 'Latest run of the hunt', type: 'boolean', mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: true, featureFlag },
    { name: 'hunt_source_ids', label: 'Hunt sources', type: 'string', format: 'short', mandatoryType: 'internal', editDefault: false, multiple: true, upsert: false, isFilterable: false, featureFlag },
    { name: 'hunt_details', label: 'Hunt details', type: 'string', format: 'json', mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: false, featureFlag },
    { name: 'hunt_details_deleted_at', label: 'Hunt details deletion date', type: 'date', mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: true, featureFlag },
    { name: 'hunt_verdicts', label: 'Hunt verdicts', type: 'string', format: 'json', mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: false, featureFlag },
    { name: 'hunt_verdict', label: 'Hunt verdict', type: 'string', format: 'enum', values: HUNT_VERDICTS, mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: true, featureFlag },
    { name: 'hunt_observables_count', label: 'Observables searched', type: 'numeric', precision: 'integer', mandatoryType: 'internal', editDefault: false, multiple: false, upsert: false, isFilterable: false, featureFlag },
    { name: 'hunt_rules_count', label: 'Rules searched', type: 'numeric', precision: 'integer', mandatoryType: 'internal', editDefault: false, multiple: false, upsert: false, isFilterable: false, featureFlag },
    { name: 'hunt_matched_count', label: 'Matched observables', type: 'numeric', precision: 'integer', mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: true, featureFlag },
    { name: 'hunt_hosts_count', label: 'Affected hosts', type: 'numeric', precision: 'integer', mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: false, featureFlag },
    { name: 'hunt_completed_at', label: 'Hunt completion date', type: 'date', mandatoryType: 'no', editDefault: false, multiple: false, upsert: false, isFilterable: false, featureFlag },
    { name: 'hunt_sighting_ids', label: 'Hunt sightings', type: 'string', format: 'short', mandatoryType: 'no', editDefault: false, multiple: true, upsert: false, isFilterable: false, featureFlag },
  ],
  relations: [],
  // The markings and organizations of a run are its whole access: at least those of its hunt and of everything it searched.
  relationsRefs: [
    objectMarking,
    { ...objectOrganization, isFilterable: false },
  ],
  representative: (stix: StixHuntRun) => stix.name,
  converter_2_1: convertHuntRunToStix,
};

registerDefinition(HUNT_RUN_DEFINITION);
