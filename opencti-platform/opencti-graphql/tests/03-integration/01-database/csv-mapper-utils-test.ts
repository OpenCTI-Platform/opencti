import { assert, describe, expect, it } from 'vitest';
import { csvMapperMockSimpleDifferentEntities } from '../05-parser/dynamic-simple-test/csv-mapper-mock-simple-different-entities';
import { validateCsvMapper } from '../../../src/modules/internal/csvMapper/csvMapper-utils';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import type { CsvMapperParsed } from '../../../src/modules/internal/csvMapper/csvMapper-types';
import { BAD_USER_INPUT_ERROR } from '../../../src/config/errors';

describe('CSV Mapper - without dynamic entity', () => {
  it('validate a valid mapper', async () => {
    await validateCsvMapper(testContext, ADMIN_USER, {
      ...csvMapperMockSimpleDifferentEntities as CsvMapperParsed,
      name: 'Valid Mapper',
    });
    assert(true);
  });
  it('invalidate a invalid mapper', async () => {
    const mapper = csvMapperMockSimpleDifferentEntities as CsvMapperParsed;
    await expect(() => validateCsvMapper(testContext, ADMIN_USER, {
      ...mapper,
      name: 'Invalid Mapper',
      representations: [], // cannot have 0 representations
    })).rejects.toThrowError('CSV Mapper has no representation');

    await expect(() => validateCsvMapper(testContext, ADMIN_USER, {
      ...mapper,
      name: 'Invalid Mapper',
      representations: [
        {
          ...mapper.representations[0],
          attributes: [], // missing attribute
        },
        mapper.representations[1],
      ],
    })).rejects.toThrowError('Missing values for required attribute');
  });
  it('invalidate a mapper with an attribute the target type does not have', async () => {
    const mapper = csvMapperMockSimpleDifferentEntities as CsvMapperParsed;
    await expect(() => validateCsvMapper(testContext, ADMIN_USER, {
      ...mapper,
      name: 'Invalid Mapper',
      representations: [
        {
          ...mapper.representations[0],
          attributes: [...mapper.representations[0].attributes, { key: 'not_an_attribute', column: { column_name: 'C' } }],
        },
        mapper.representations[1],
      ],
    })).rejects.toMatchObject({
      message: 'Unknown attribute for the representation target type',
      extensions: { code: BAD_USER_INPUT_ERROR, data: { attribute: 'not_an_attribute' } },
    });
  });
});

describe('CSV Mapper - with dynamic entity', () => {
  it('validate a valid mapper', async () => {
    await validateCsvMapper(testContext, ADMIN_USER, {
      ...csvMapperMockSimpleDifferentEntities as CsvMapperParsed,
      name: 'Valid Mapper',
    });
    assert(true);
  });
  it('invalidate a invalid mapper', async () => {
    const mapper = csvMapperMockSimpleDifferentEntities as CsvMapperParsed;
    await expect(() => validateCsvMapper(testContext, ADMIN_USER, {
      ...mapper,
      name: 'Invalid Mapper',
      representations: [], // cannot have 0 representations
    })).rejects.toThrowError('CSV Mapper has no representation');

    await expect(() => validateCsvMapper(testContext, ADMIN_USER, {
      ...mapper,
      name: 'Invalid Mapper',
      representations: [
        {
          ...mapper.representations[0],
          attributes: [], // missing attribute
        },
        mapper.representations[1],
      ],
    })).rejects.toThrowError('Missing values for required attribute');
  });
});
