import { describe, expect, it } from 'vitest';
import { FILTERS_MAX_DEPTH, FILTERS_MAX_NODES, FILTERS_MAX_SIZE, validateFiltersJson } from '../../../../src/modules/dataTableView/dataTableView-filters';
import { PAGE_SIZE_MAX, validatePageSize } from '../../../../src/modules/dataTableView/dataTableView-columns';

const fail = (reason: string) => new Error(reason);
const filter = (key: string | string[] = 'entity_type', values: unknown[] = ['Report']) => ({ key, values, operator: 'eq', mode: 'or' });
const group = (filters: unknown[] = [], filterGroups: unknown[] = [], mode = 'and') => ({ mode, filters, filterGroups });
const validate = (value: unknown) => validateFiltersJson(typeof value === 'string' ? value : JSON.stringify(value), fail);

describe('validateFiltersJson', () => {
  it('should accept a view without filters', () => {
    expect(() => validateFiltersJson(undefined, fail)).not.toThrow();
    expect(() => validateFiltersJson(null, fail)).not.toThrow();
    expect(() => validate(group())).not.toThrow();
  });

  it('should accept filters of the data model, nested groups and keys given as an array', () => {
    expect(() => validate(group([filter(), filter(['objectLabel', 'objectMarking'], ['a', 'b'])], [group([filter('confidence', ['50'])], [], 'or')]))).not.toThrow();
  });

  it('should not check the keys the filters designate', () => {
    expect(() => validate(group([filter('x_opencti_cf_deleted_field', ['1'])]))).not.toThrow();
  });

  it('should reject what is not a JSON filter group', () => {
    expect(() => validateFiltersJson(12, fail)).toThrowError('JSON string is expected');
    expect(() => validate('{not json')).toThrowError('not a JSON');
    expect(() => validate([])).toThrowError('must be an object');
    expect(() => validate({ filters: [], filterGroups: [] })).toThrowError('mode of a filter group');
    expect(() => validate({ mode: 'xor', filters: [], filterGroups: [] })).toThrowError('mode of a filter group');
    expect(() => validate({ mode: 'and', filters: [] })).toThrowError('filters and filterGroups');
  });

  it('should reject malformed filters', () => {
    expect(() => validate(group(['name']))).toThrowError('must be an object');
    expect(() => validate(group([{ values: [] }]))).toThrowError('invalid key');
    expect(() => validate(group([filter('')]))).toThrowError('invalid key');
    expect(() => validate(group([filter('a'.repeat(129))]))).toThrowError('invalid key');
    expect(() => validate(group([filter([])]))).toThrowError('invalid key');
    expect(() => validate(group([{ key: 'name' }]))).toThrowError('values of a filter');
    expect(() => validate(group([{ ...filter(), operator: 1 }]))).toThrowError('operator');
    expect(() => validate(group([{ ...filter(), mode: 'xor' }]))).toThrowError('mode of a filter');
  });

  it('should reject filters over the limits', () => {
    expect(() => validate(JSON.stringify(group([filter()])).padEnd(FILTERS_MAX_SIZE + 1, ' '))).toThrowError('characters');
    let nested: unknown = group();
    for (let i = 0; i <= FILTERS_MAX_DEPTH; i += 1) nested = group([], [nested]);
    expect(() => validate(nested)).toThrowError('levels');
    expect(() => validate(group(Array.from({ length: FILTERS_MAX_NODES + 1 }, () => filter())))).toThrowError('exceed');
  });
});

describe('validatePageSize', () => {
  it('should accept no page size or a whole number of rows', () => {
    [undefined, null, 1, 25, PAGE_SIZE_MAX].forEach((value) => expect(() => validatePageSize(value, fail)).not.toThrow());
  });

  it('should reject anything else', () => {
    [0, -5, 2.5, PAGE_SIZE_MAX + 1, '25', true].forEach((value) => expect(() => validatePageSize(value, fail)).toThrowError('rows per page'));
  });
});
