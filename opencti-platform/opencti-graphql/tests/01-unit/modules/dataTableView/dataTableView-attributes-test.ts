import { describe, expect, it } from 'vitest';
import '../../../../src/modules/index';
import { getCustomFieldValue, getDataTableAttributes, getDataTableSortValues, isDataTableAttributeSortable } from '../../../../src/modules/dataTableView/dataTableView-attributes';

const names = (type: string) => [...getDataTableAttributes(type).keys()];

describe('getDataTableAttributes', () => {
  it('should give every attribute of the type a user can see, its own ones included', () => {
    expect(names('Malware')).toEqual(expect.arrayContaining([
      'name', 'description', 'malware_types', 'is_family', 'first_seen', 'last_seen', 'x_opencti_score', 'aliases',
      'architecture_execution_envs', 'implementation_languages', 'capabilities', 'confidence', 'created', 'created_at',
    ]));
    expect(names('Vulnerability')).toEqual(expect.arrayContaining(['x_opencti_cvss_base_score', 'x_opencti_cvss_v4_base_severity']));
    expect(names('IPv4-Addr')).toEqual(expect.arrayContaining(['value', 'x_opencti_score']));
  });

  it('should give the references of the type, marked as references', () => {
    const malware = getDataTableAttributes('Malware');
    expect(malware.get('killChainPhases')?.ref?.name).toBe('killChainPhases');
    expect(malware.get('createdBy')?.ref).toBeDefined();
    expect(malware.get('capabilities')?.ref).toBeUndefined();
  });

  it('should never give an internal attribute, a JSON or an id, or what a cell cannot show', () => {
    const report = names('Report');
    ['authorized_members', 'restricted_members', 'internal_id', 'standard_id', 'x_opencti_workflow_id', 'custom_field_values'].forEach((name) => {
      expect(report).not.toContain(name);
    });
    // The content of a container, its whole document and a technical date.
    expect(report).not.toContain('objects');
    expect(report).not.toContain('content');
    expect(report).not.toContain('refreshed_at');
  });

  it('should only give the attributes of the type', () => {
    expect(names('Report')).not.toContain('capabilities');
    expect(names('Malware')).not.toContain('report_types');
  });
});

describe('getDataTableAttributes, users', () => {
  it('should load the users an object references as the API does, filtered by organization', () => {
    const report = getDataTableAttributes('Report');
    expect(report.get('creator_id')?.members).toBe('creators');
    expect(report.get('objectAssignee')?.members).toBe('assignees');
    expect(report.get('objectParticipant')?.members).toBe('participants');
    expect(report.get('createdBy')?.members).toBeUndefined();
  });
});

describe('getDataTableAttributes, sorting', () => {
  it('should sort by every value of its own, multiple ones included, except a long text', () => {
    const intrusionSet = getDataTableAttributes('Intrusion-Set');
    ['first_seen', 'confidence', 'goals', 'aliases', 'secondary_motivations', 'primary_motivation'].forEach((name) => {
      expect(intrusionSet.get(name)?.sortBy).toEqual({ value: name, runtime: false });
    });
    // Not indexed as a keyword by the search engine.
    expect(intrusionSet.get('description')?.sortBy).toBeUndefined();
  });

  it('should sort by the references that have a sort script, under the id of their column', () => {
    const intrusionSet = getDataTableAttributes('Intrusion-Set');
    expect(intrusionSet.get('createdBy')?.sortBy).toEqual({ value: 'createdBy', runtime: true });
    expect(intrusionSet.get('objectMarking')?.sortBy).toEqual({ value: 'objectMarking', runtime: true });
    expect(intrusionSet.get('creator_id')?.sortBy).toEqual({ value: 'creator', runtime: true });
    expect(intrusionSet.get('objectLabel')?.sortBy).toBeUndefined();
    expect(intrusionSet.get('externalReferences')?.sortBy).toBeUndefined();
    expect(getDataTableSortValues('Intrusion-Set')).not.toContain('objectLabel');
  });

  it('should only say a reference is sortable when the search engine runs sort scripts', () => {
    // Unit tests run without search engine: runtime sorting is disabled, as on OpenSearch.
    const intrusionSet = getDataTableAttributes('Intrusion-Set');
    expect(isDataTableAttributeSortable(intrusionSet.get('createdBy')!)).toBe(false);
    expect(isDataTableAttributeSortable(intrusionSet.get('goals')!)).toBe(true);
    expect(isDataTableAttributeSortable(intrusionSet.get('description')!)).toBe(false);
  });
});

describe('getCustomFieldValue', () => {
  const element = {
    custom_field_values: [
      { field_name: 'x_opencti_cf_score', int_value: 88 },
      { field_name: 'x_opencti_cf_tags', select_values: ['a', 'b'] },
      { field_name: 'x_opencti_cf_review', boolean_value: false },
    ],
  } as never;

  it('should give the value of a custom field whatever its type', () => {
    expect(getCustomFieldValue(element, 'x_opencti_cf_score')).toBe(88);
    expect(getCustomFieldValue(element, 'x_opencti_cf_tags')).toEqual(['a', 'b']);
    expect(getCustomFieldValue(element, 'x_opencti_cf_review')).toBe(false);
  });

  it('should give nothing for a custom field without value', () => {
    expect(getCustomFieldValue(element, 'x_opencti_cf_other')).toBeNull();
    expect(getCustomFieldValue({} as never, 'x_opencti_cf_score')).toBeNull();
  });
});
