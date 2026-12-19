import { describe, expect, it } from 'vitest';
import type { GraphQLError } from 'graphql';
import { addObservedData } from '../../../src/domain/observedData';
import { VALIDATION_ERROR } from '../../../src/config/errors';
import { ADMIN_USER, testContext } from '../../utils/testQuery';

describe('observed data date range', () => {
  it('should reject a last_observed before first_observed as a validation error of last_observed', async () => {
    const input = {
      first_observed: '2024-02-01T00:00:00.000Z',
      last_observed: '2024-01-01T00:00:00.000Z',
      objects: ['observable--1'],
    };
    const error: GraphQLError = await addObservedData(testContext, ADMIN_USER, input).catch((e: GraphQLError) => e);
    expect(error.message).toEqual('You cant create an observed data with last_observed less than first_observed');
    expect(error.extensions.code).toEqual(VALIDATION_ERROR);
    expect(error.extensions.data).toMatchObject({ field: 'last_observed', http_status: 400 });
  });
});
