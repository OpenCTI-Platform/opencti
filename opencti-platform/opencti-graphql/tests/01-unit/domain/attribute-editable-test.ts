import { describe, expect, it } from 'vitest';
import '../../../src/modules/index';
import { computeEditableAttributes, concreteTypesOf, type EditableCandidate, isStandardIdField } from '../../../src/domain/attribute-editable';
import type { AttributeDefinition } from '../../../src/schema/attribute-definition';
import { EditOperation } from '../../../src/generated/graphql';

const attribute = (definition: Partial<AttributeDefinition> & Record<string, unknown>, opts: Partial<EditableCandidate> = {}): EditableCandidate => ({
  definition: { label: definition.name, multiple: false, mandatoryType: 'no', upsert: true, isFilterable: true, editDefault: false, ...definition } as AttributeDefinition,
  mandatory: false,
  standardIdField: false,
  ...opts,
});

const MALWARE = [
  attribute({ name: 'name', type: 'string', format: 'short' }, { standardIdField: true }),
  attribute({ name: 'description', type: 'string', format: 'text' }),
  attribute({ name: 'is_family', type: 'boolean' }),
  attribute({ name: 'malware_types', type: 'string', format: 'vocabulary', multiple: true, vocabularyCategory: 'malware_type_ov' }),
  attribute({ name: 'hashes', type: 'object', format: 'standard' }),
  attribute({ name: 'first_seen', type: 'date', update: false }),
  attribute({ name: 'x_opencti_secret', type: 'string', format: 'short', updateExcludedFrom: ['bulkEdit'] }),
];
const GROUPING = [
  attribute({ name: 'name', type: 'string', format: 'short' }, { standardIdField: true }),
  attribute({ name: 'description', type: 'string', format: 'text' }, { mandatory: true }),
  attribute({ name: 'context', type: 'string', format: 'vocabulary', vocabularyCategory: 'grouping_context_ov' }, { mandatory: true, standardIdField: true }),
];
const REPORT = [
  attribute({ name: 'report_types', type: 'string', format: 'vocabulary', multiple: true, vocabularyCategory: 'report_types_ov' }, { mandatory: true }),
];
const severity = (vocabularyCategory: string) => [attribute({ name: 'severity', type: 'string', format: 'vocabulary', vocabularyCategory })];

const editable = (types: EditableCandidate[][], canBypass = false) => computeEditableAttributes(types, 'bulkEdit', canBypass);
const names = (types: EditableCandidate[][]) => editable(types).map((a) => a.name);
const operationsOf = (types: EditableCandidate[][], name: string, canBypass = false) => editable(types, canBypass).find((a) => a.name === name)?.operations;

describe('computeEditableAttributes', () => {
  it('should keep only the updatable attributes with a generic input, not excluded from the use', () => {
    expect(names([MALWARE])).toEqual(['description', 'is_family', 'malware_types']);
  });
  it('should withhold every field contributing to the standard id', () => {
    expect(names([GROUPING])).toEqual(['description']);
  });
  it('should keep only the attributes common to every targeted type', () => {
    expect(names([MALWARE, GROUPING])).toEqual(['description']);
  });
  it('should not mix two vocabularies under the same name', () => {
    expect(names([severity('incident_severity_ov'), severity('case_severity_ov')])).toEqual([]);
    expect(names([severity('case_severity_ov'), severity('case_severity_ov')])).toEqual(['severity']);
  });
  it('should offer nothing for no type', () => {
    expect(names([])).toEqual([]);
  });
  it('should allow replace on a single value, add and remove on a multiple one', () => {
    expect(operationsOf([MALWARE], 'description')).toEqual([EditOperation.Replace]);
    expect(operationsOf([MALWARE], 'malware_types')).toEqual([EditOperation.Replace, EditOperation.Add, EditOperation.Remove]);
  });
  it('should not allow remove on a mandatory field, unless the user can bypass mandatory fields', () => {
    expect(operationsOf([REPORT], 'report_types')).toEqual([EditOperation.Replace, EditOperation.Add]);
    expect(operationsOf([REPORT], 'report_types', true)).toEqual([EditOperation.Replace, EditOperation.Add, EditOperation.Remove]);
  });
  it('should treat a field mandatory on one targeted type as mandatory', () => {
    const optionalReportTypes = [attribute({ name: 'report_types', type: 'string', format: 'vocabulary', multiple: true, vocabularyCategory: 'report_types_ov' })];
    expect(operationsOf([optionalReportTypes, REPORT], 'report_types')).toEqual([EditOperation.Replace, EditOperation.Add]);
  });
});

describe('isStandardIdField', () => {
  it('should flag every attribute contributing to the standard id', () => {
    expect(isStandardIdField('Malware', 'name')).toBe(true);
    expect(isStandardIdField('Grouping', 'context')).toBe(true);
    expect(isStandardIdField('Indicator', 'pattern')).toBe(true);
    expect(isStandardIdField('Indicator', 'pattern_type')).toBe(false);
    expect(isStandardIdField('IPv4-Addr', 'value')).toBe(true);
    expect(isStandardIdField('Malware', 'description')).toBe(false);
  });
  it('should not flag a relationship attribute', () => {
    expect(isStandardIdField('uses', 'start_time')).toBe(false);
  });
});

describe('concreteTypesOf', () => {
  const registered = ['Stix-Domain-Object', 'Threat-Actor', 'Threat-Actor-Group', 'Threat-Actor-Individual', 'Malware', 'IPv4-Addr'];
  it('should replace an abstract type by its registered concrete sub types', () => {
    expect(concreteTypesOf('Threat-Actor', registered)).toEqual(['Threat-Actor-Group', 'Threat-Actor-Individual']);
    expect(concreteTypesOf('Stix-Domain-Object', registered)).toEqual(['Threat-Actor-Group', 'Threat-Actor-Individual', 'Malware']);
  });
  it('should keep a concrete type', () => {
    expect(concreteTypesOf('Malware', registered)).toEqual(['Malware']);
  });
});
