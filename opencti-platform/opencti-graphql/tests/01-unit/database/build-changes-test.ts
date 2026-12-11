import { describe, expect, it, vi } from 'vitest';
import '../../../src/modules/index';
import * as middlewareLoader from '../../../src/database/middleware-loader';
import { buildChanges } from '../../../src/database/data-changes';
import { ENTITY_TYPE_INCIDENT, ENTITY_TYPE_MALWARE } from '../../../src/schema/stixDomainObject';
import { ENTITY_TYPE_CUSTOM_FIELD_DEFINITION } from '../../../src/modules/customField/custom-field-types';

const CONTEXT = {} as any;
const USER = { id: 'user-1' } as any;

describe('buildChanges on multiple object attributes', () => {
  it('should compare objects whatever their key order', async () => {
    vi.spyOn(middlewareLoader, 'internalFindByIdsMapped').mockResolvedValue({
      'cf-1': { entity_type: ENTITY_TYPE_CUSTOM_FIELD_DEFINITION, name: 'x_opencti_cf_score', label: 'Risk score' },
      'cf-2': { entity_type: ENTITY_TYPE_CUSTOM_FIELD_DEFINITION, name: 'x_opencti_cf_note', label: 'Analyst note' },
    } as any);
    // Stored entries come back from elastic with another key order than the input
    const inputs = [{
      key: 'custom_field_values',
      previous: [
        { field_id: 'cf-1', int_value: 10, field_name: 'x_opencti_cf_score' },
        { field_id: 'cf-2', string_value: 'before', field_name: 'x_opencti_cf_note' },
      ],
      value: [
        { field_id: 'cf-1', field_name: 'x_opencti_cf_score', int_value: 10 },
        { field_id: 'cf-2', field_name: 'x_opencti_cf_note', string_value: 'after' },
      ],
    }];
    const changes = await buildChanges(CONTEXT, USER, ENTITY_TYPE_MALWARE, inputs);
    expect(changes).toEqual([{
      field: 'Malware--custom_field_values',
      changes_removed: [{
        raw: '{"field_id":"cf-2","string_value":"before","field_name":"x_opencti_cf_note"}',
        translated: '{"cf-2":"Analyst note"}',
      }],
      changes_added: [{
        raw: '{"field_id":"cf-2","field_name":"x_opencti_cf_note","string_value":"after"}',
        translated: '{"cf-2":"Analyst note"}',
      }],
    }]);
  });
});

// The updated inputs of a single-value field are recorded as a replace of the resulting value (a clear as [null])
describe('buildChanges on a single-value attribute', () => {
  it('should read a clear as the previous value replaced by nothing', async () => {
    const inputs = [{ key: 'severity', operation: 'replace', previous: ['high'], value: [null] }];
    const changes = await buildChanges(CONTEXT, USER, ENTITY_TYPE_INCIDENT, inputs);
    expect(changes).toEqual([{ field: 'Incident--severity', changes_removed: [{ raw: 'high' }], changes_added: [] }]);
  });

  it('should read a new value as the previous value replaced by it', async () => {
    const inputs = [{ key: 'severity', operation: 'replace', previous: ['high'], value: ['low'] }];
    const changes = await buildChanges(CONTEXT, USER, ENTITY_TYPE_INCIDENT, inputs);
    expect(changes).toEqual([{ field: 'Incident--severity', changes_removed: [{ raw: 'high' }], changes_added: [{ raw: 'low' }] }]);
  });
});
