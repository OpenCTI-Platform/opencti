import { describe, expect, it } from 'vitest';
import { findAttributeCategory } from './vocabularyCategory';

// Same shape and entity types as the backend definitions (vocabulary-types.ts)
const categories = [
  { key: 'attack_resource_level_ov', entity_types: ['Threat-Actor-Group', 'Intrusion-Set'], fields: [{ key: 'resource_level' }] },
  { key: 'case_severity_ov', entity_types: ['Case-Incident', 'Case-Rfi', 'Case-Rft'], fields: [{ key: 'severity' }] },
  { key: 'incident_severity_ov', entity_types: ['Incident'], fields: [{ key: 'severity' }] },
  { key: 'threat_actor_group_type_ov', entity_types: ['Threat-Actor-Group'], fields: [{ key: 'threat_actor_types' }] },
  { key: 'threat_actor_group_sophistication_ov', entity_types: ['Threat-Actor-Group'], fields: [{ key: 'sophistication' }] },
  { key: 'threat_actor_individual_type_ov', entity_types: ['Threat-Actor-Individual'], fields: [{ key: 'threat_actor_types' }] },
  { key: 'threat_actor_individual_sophistication_ov', entity_types: ['Threat-Actor-Individual'], fields: [{ key: 'sophistication' }] },
];

describe('findAttributeCategory', () => {
  it.each([
    ['Threat-Actor-Group', 'resource_level', 'attack_resource_level_ov'],
    // Not listed in the entity types of the category, which is the only one holding the attribute
    ['Threat-Actor-Individual', 'resource_level', 'attack_resource_level_ov'],
    ['Threat-Actor-Individual', 'sophistication', 'threat_actor_individual_sophistication_ov'],
    ['Threat-Actor-Group', 'sophistication', 'threat_actor_group_sophistication_ov'],
    ['Threat-Actor-Individual', 'threat_actor_types', 'threat_actor_individual_type_ov'],
    ['Threat-Actor-Group', 'threat_actor_types', 'threat_actor_group_type_ov'],
    ['Incident', 'severity', 'incident_severity_ov'],
    ['Case-Rfi', 'severity', 'case_severity_ov'],
  ])('resolves %s %s to %s', (entityType, attribute, expected) => {
    expect(findAttributeCategory(categories, entityType, attribute)).toBe(expected);
  });

  it('returns nothing for an attribute no category holds', () => {
    expect(findAttributeCategory(categories, 'Indicator', 'x_opencti_main_observable_type')).toBeUndefined();
  });

  it('returns nothing when several categories share the attribute and none lists the entity type', () => {
    expect(findAttributeCategory(categories, 'Malware', 'severity')).toBeUndefined();
    expect(findAttributeCategory(categories, undefined, 'severity')).toBeUndefined();
  });
});
