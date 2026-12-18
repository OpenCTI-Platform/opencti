import { describe, expect, it } from 'vitest';
import '../../../../src/modules/index';
import { schemaAttributesDefinition } from '../../../../src/schema/schema-attributes';
import { getDataTableAttributes, LINKED_OBJECTS_NAMES } from '../../../../src/modules/dataTableView/dataTableView-attributes';
import { isStixCoreObject } from '../../../../src/schema/stixCoreObject';

// The attributes a user can add as a column of the list of the main entity types, as the "Columns" panel offers them.
// A new filterable attribute of the data model appears in the panel on its own: the test of its type fails to make that a decision.
// - Users should see it as a column: check its label and its value in the panel, then add it to the list of its type here.
// - Users should not: hide it in modules/dataTableView/dataTableView-attributes.ts
//   (HIDDEN_COLUMNS, for every type or for this one).
const OFFERED_ATTRIBUTES: [string, string[]][] = [
  ['Report', [
    'confidence', 'created', 'createdBy', 'created_at', 'creator_id', 'description', 'entity_type', 'name',
    'objectAssignee', 'objectLabel', 'objectMarking', 'objectParticipant', 'published', 'report_types', 'updated_at',
  ]],
  ['Malware', [
    'aliases', 'architecture_execution_envs', 'capabilities', 'confidence', 'created', 'createdBy', 'created_at', 'creator_id',
    'description', 'entity_type', 'first_seen', 'implementation_languages', 'is_family', 'killChainPhases',
    'last_seen', 'malware_types', 'name', 'objectLabel', 'objectMarking', 'updated_at', 'x_opencti_score',
  ]],
  ['Indicator', [
    'confidence', 'created', 'createdBy', 'created_at', 'creator_id', 'description', 'entity_type', 'indicator_types',
    'killChainPhases', 'name', 'objectLabel', 'objectMarking', 'pattern', 'pattern_type', 'revoked', 'updated_at', 'valid_from',
    'valid_until', 'x_mitre_platforms', 'x_opencti_detection', 'x_opencti_main_observable_type', 'x_opencti_score',
  ]],
  ['Intrusion-Set', [
    'aliases', 'confidence', 'created', 'createdBy', 'created_at', 'creator_id', 'description', 'entity_type',
    'first_seen', 'goals', 'last_seen', 'name', 'objectLabel', 'objectMarking', 'primary_motivation', 'resource_level',
    'secondary_motivations', 'updated_at', 'x_opencti_score',
  ]],
  ['Threat-Actor-Group', [
    'aliases', 'confidence', 'created', 'createdBy', 'created_at', 'creator_id', 'description', 'entity_type',
    'first_seen', 'goals', 'last_seen', 'name', 'objectLabel', 'objectMarking', 'primary_motivation', 'resource_level', 'roles',
    'secondary_motivations', 'sophistication', 'threat_actor_types', 'updated_at', 'x_opencti_score',
  ]],
  ['Threat-Actor-Individual', [
    'aliases', 'bornIn', 'confidence', 'created', 'createdBy', 'created_at', 'creator_id', 'date_of_birth', 'description', 'entity_type',
    'ethnicity', 'eye_color', 'first_seen', 'gender', 'goals', 'hair_color', 'height', 'job_title', 'last_seen',
    'marital_status', 'name', 'objectLabel', 'objectMarking', 'personal_motivations', 'primary_motivation', 'resource_level', 'revoked',
    'roles', 'secondary_motivations', 'sophistication', 'threat_actor_types', 'updated_at', 'weight',
  ]],
  ['Campaign', [
    'aliases', 'confidence', 'created', 'createdBy', 'created_at', 'creator_id', 'description', 'entity_type',
    'first_seen', 'last_seen', 'name', 'objectLabel', 'objectMarking', 'objective', 'updated_at',
  ]],
  ['Incident', [
    'aliases', 'confidence', 'created', 'createdBy', 'created_at', 'creator_id', 'description', 'entity_type',
    'first_seen', 'incident_type', 'last_seen', 'name', 'objectAssignee', 'objectLabel', 'objectMarking', 'objectParticipant', 'objective',
    'severity', 'source', 'updated_at', 'x_opencti_score',
  ]],
  ['Case-Incident', [
    'confidence', 'created', 'createdBy', 'created_at', 'creator_id', 'description', 'entity_type', 'name',
    'objectAssignee', 'objectLabel', 'objectMarking', 'objectParticipant', 'priority', 'response_types', 'severity', 'updated_at',
  ]],
  ['Organization', [
    'confidence', 'contact_information', 'created', 'createdBy', 'created_at', 'creator_id', 'description',
    'entity_type', 'name', 'objectLabel', 'objectMarking', 'updated_at', 'x_opencti_aliases',
    'x_opencti_organization_type', 'x_opencti_score',
  ]],
  ['Individual', [
    'confidence', 'contact_information', 'created', 'createdBy', 'created_at', 'creator_id', 'description', 'entity_type',
    'name', 'objectLabel', 'objectMarking', 'updated_at', 'x_opencti_aliases',
  ]],
  ['Vulnerability', [
    'confidence', 'created', 'createdBy', 'created_at', 'creator_id', 'description', 'entity_type', 'name',
    'objectLabel', 'objectMarking', 'updated_at', 'x_opencti_cisa_kev', 'x_opencti_cvss_attack_complexity',
    'x_opencti_cvss_attack_vector', 'x_opencti_cvss_availability_impact', 'x_opencti_cvss_base_score', 'x_opencti_cvss_base_severity',
    'x_opencti_cvss_confidentiality_impact', 'x_opencti_cvss_exploit_code_maturity', 'x_opencti_cvss_integrity_impact',
    'x_opencti_cvss_privileges_required', 'x_opencti_cvss_remediation_level', 'x_opencti_cvss_report_confidence', 'x_opencti_cvss_scope',
    'x_opencti_cvss_temporal_score', 'x_opencti_cvss_user_interaction', 'x_opencti_cvss_v2_access_complexity',
    'x_opencti_cvss_v2_access_vector', 'x_opencti_cvss_v2_authentication', 'x_opencti_cvss_v2_availability_impact',
    'x_opencti_cvss_v2_base_score', 'x_opencti_cvss_v2_confidentiality_impact', 'x_opencti_cvss_v2_exploitability',
    'x_opencti_cvss_v2_integrity_impact', 'x_opencti_cvss_v2_remediation_level', 'x_opencti_cvss_v2_report_confidence',
    'x_opencti_cvss_v2_temporal_score', 'x_opencti_cvss_v2_vector_string', 'x_opencti_cvss_v4_attack_complexity',
    'x_opencti_cvss_v4_attack_requirements', 'x_opencti_cvss_v4_attack_vector', 'x_opencti_cvss_v4_availability_impact_s',
    'x_opencti_cvss_v4_availability_impact_v', 'x_opencti_cvss_v4_base_score', 'x_opencti_cvss_v4_base_severity',
    'x_opencti_cvss_v4_confidentiality_impact_s', 'x_opencti_cvss_v4_confidentiality_impact_v', 'x_opencti_cvss_v4_exploit_maturity',
    'x_opencti_cvss_v4_integrity_impact_s', 'x_opencti_cvss_v4_integrity_impact_v', 'x_opencti_cvss_v4_privileges_required',
    'x_opencti_cvss_v4_user_interaction', 'x_opencti_cvss_v4_vector_string', 'x_opencti_cvss_vector_string', 'x_opencti_cwe',
    'x_opencti_epss_percentile', 'x_opencti_epss_score', 'x_opencti_first_seen_active', 'x_opencti_score', 'x_opencti_ssvc_automatable',
    'x_opencti_ssvc_exploitation', 'x_opencti_ssvc_technical_impact',
  ]],
  ['Attack-Pattern', [
    'aliases', 'confidence', 'created', 'createdBy', 'created_at', 'creator_id', 'description', 'entity_type',
    'killChainPhases', 'name', 'objectLabel', 'objectMarking', 'revoked', 'updated_at', 'x_mitre_detection', 'x_mitre_permissions_required',
    'x_mitre_platforms',
  ]],
  ['Tool', [
    'aliases', 'confidence', 'created', 'createdBy', 'created_at', 'creator_id', 'description', 'entity_type',
    'killChainPhases', 'name', 'objectLabel', 'objectMarking', 'tool_types', 'tool_version', 'updated_at',
  ]],
  ['Infrastructure', [
    'aliases', 'confidence', 'created', 'createdBy', 'created_at', 'creator_id', 'description', 'entity_type',
    'first_seen', 'infrastructure_types', 'killChainPhases', 'last_seen', 'name', 'objectLabel', 'objectMarking', 'updated_at',
  ]],
  ['Note', [
    'attribute_abstract', 'confidence', 'created', 'createdBy', 'created_at', 'creator_id', 'entity_type',
    'likelihood', 'note_types', 'objectLabel', 'objectMarking', 'updated_at',
  ]],
];

// What no list offers, for any type: access control, technical data, and what a cell cannot show.
const HIDDEN_ATTRIBUTES = ['objectOrganization', 'x_opencti_closing_reason', 'restricted_members', 'authorized_authorities', 'history_changes', 'metrics', 'pir_information', 'content'];

describe('Attributes offered as columns of the lists', () => {
  describe.each(OFFERED_ATTRIBUTES)('of %s', (type, expected) => {
    it('should be the ones decided for the type', () => {
      expect(
        Array.from(getDataTableAttributes(type).keys()).sort(),
        `An attribute of ${type} is offered (or no longer offered) as a column: add it to its list in this test if users should see it, or hide it in dataTableView-attributes.ts`,
      ).toEqual([...expected].sort());
    });
  });

  it('should offer a reference only when the rows are loaded with it', () => {
    const malware = getDataTableAttributes('Malware');
    expect(malware.has('externalReferences')).toBe(false);
    expect(malware.has('objectLabel')).toBe(true);
  });

  it('should not offer to sort by the references whose sort script of the search engine is broken', () => {
    const individual = getDataTableAttributes('Threat-Actor-Individual');
    expect(individual.get('bornIn')?.sortBy).toBeUndefined();
    expect(individual.get('ethnicity')?.sortBy).toBeUndefined();
  });

  it('should never offer the objects linked to an entity (external references, notes, containers, relationships), for any type', () => {
    schemaAttributesDefinition.getRegisteredTypes().filter(isStixCoreObject).forEach((type) => {
      const attributes = getDataTableAttributes(type);
      LINKED_OBJECTS_NAMES.forEach((linked) => {
        expect(attributes.has(linked), `${linked} of ${type}`).toBe(false);
      });
    });
  });

  it('should never offer the attributes of access control or the ones a cell cannot show, for any type', () => {
    // The lists of knowledge: the entities, not the internal objects.
    schemaAttributesDefinition.getRegisteredTypes().filter(isStixCoreObject).forEach((type) => {
      const attributes = getDataTableAttributes(type);
      HIDDEN_ATTRIBUTES.forEach((hidden) => {
        expect(attributes.has(hidden), `${hidden} of ${type}`).toBe(false);
      });
    });
  });

  it('should offer the height and the weight of an individual, with their latest measure, and the label of a reference', () => {
    const attributes = getDataTableAttributes('Threat-Actor-Individual');
    expect(attributes.get('height')?.measure).toBe(true);
    expect(attributes.get('weight')?.measure).toBe(true);
    expect(attributes.get('bornIn')?.label).toBe('Place of birth');
  });
});
