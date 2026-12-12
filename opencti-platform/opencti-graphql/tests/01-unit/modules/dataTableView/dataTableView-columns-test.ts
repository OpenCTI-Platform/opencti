import { describe, expect, it } from 'vitest';
import {
  COLUMNS_MAX_PER_LIST,
  COLUMNS_MAX_SIZE,
  validateColumns,
  validateColumnsJson,
  validateListKey,
  validateSort,
} from '../../../../src/modules/dataTableView/dataTableView-columns';

const fail = (reason: string) => new Error(reason);
const column = (id = 'name', visible = true, percentWidth = 20) => ({ id, visible, percentWidth });

describe('validateColumns', () => {
  it('should accept columns of the data model and custom fields, or no column', () => {
    expect(() => validateColumns([], fail)).not.toThrow();
    expect(() => validateColumns([column('name'), column('objectAssignee', false, 12.5), column('x_opencti_cf_score', true, 0)], fail)).not.toThrow();
  });

  it('should not check the attributes designated by the columns', () => {
    expect(() => validateColumns([column('x_opencti_cf_deleted_field')], fail)).not.toThrow();
  });

  it('should reject what is not an array of well formed columns', () => {
    expect(() => validateColumns('name', fail)).toThrowError('must be an array');
    expect(() => validateColumns({}, fail)).toThrowError('must be an array');
    expect(() => validateColumns(['name'], fail)).toThrowError('must be an object');
    expect(() => validateColumns([{ ...column(), extra: 1 }], fail)).toThrowError('unknown property');
    expect(() => validateColumns([column('bad id')], fail)).toThrowError('invalid id');
    expect(() => validateColumns([column('a'.repeat(129))], fail)).toThrowError('invalid id');
    expect(() => validateColumns([{ id: 'name', visible: 'yes', percentWidth: 10 }], fail)).toThrowError('must be a boolean');
    expect(() => validateColumns([{ id: 'name', visible: true, percentWidth: '10' }], fail)).toThrowError('between 0 and 100');
    expect(() => validateColumns([column('name', true, -1)], fail)).toThrowError('between 0 and 100');
    expect(() => validateColumns([column('name', true, 101)], fail)).toThrowError('between 0 and 100');
  });

  it('should enforce the limit of columns', () => {
    const columns = Array.from({ length: COLUMNS_MAX_PER_LIST + 1 }, (_, i) => column(`attribute_${i}`));
    expect(() => validateColumns(columns, fail)).toThrowError('columns');
  });
});

describe('validateColumnsJson', () => {
  it('should accept the JSON of the columns of a list', () => {
    expect(() => validateColumnsJson(JSON.stringify([column()]), fail)).not.toThrow();
  });

  it('should reject a value that is not a JSON array of columns', () => {
    expect(() => validateColumnsJson(undefined, fail)).toThrowError('a JSON string is expected');
    expect(() => validateColumnsJson('{not json', fail)).toThrowError('it is not a JSON');
    expect(() => validateColumnsJson('{}', fail)).toThrowError('must be an array');
    expect(() => validateColumnsJson('null', fail)).toThrowError('must be an array');
  });

  it('should enforce the size', () => {
    expect(() => validateColumnsJson(JSON.stringify([column()]).padEnd(COLUMNS_MAX_SIZE + 1, ' '), fail)).toThrowError('characters');
  });
});

describe('validateListKey', () => {
  it('should accept a key of a list and reject an empty or too long one', () => {
    expect(() => validateListKey('view-reports', fail)).not.toThrow();
    expect(() => validateListKey('', fail)).toThrowError('invalid length');
    expect(() => validateListKey('a'.repeat(201), fail)).toThrowError('invalid length');
    expect(() => validateListKey(undefined, fail)).toThrowError('invalid length');
  });
});

describe('validateSort', () => {
  it('should accept an attribute and a direction, or none', () => {
    expect(() => validateSort(undefined, undefined, fail)).not.toThrow();
    expect(() => validateSort(null, null, fail)).not.toThrow();
    expect(() => validateSort('created_at', 'desc', fail)).not.toThrow();
    expect(() => validateSort('x_opencti_cf_score', 'asc', fail)).not.toThrow();
  });

  it('should reject an invalid attribute or direction', () => {
    expect(() => validateSort('bad attribute', 'asc', fail)).toThrowError('sort attribute');
    expect(() => validateSort('name', 'up', fail)).toThrowError('asc or desc');
    expect(() => validateSort(12, undefined, fail)).toThrowError('sort attribute');
  });
});
