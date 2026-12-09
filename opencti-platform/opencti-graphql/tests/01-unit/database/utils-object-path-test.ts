import { describe, expect, it } from 'vitest';
import '../../../src/modules/index';
import { isObjectPathTargetMultipleAttribute } from '../../../src/database/utils';
import { ENTITY_TYPE_MALWARE } from '../../../src/schema/stixDomainObject';

// object_path comes from the edit input of the caller
describe('Function isObjectPathTargetMultipleAttribute()', () => {
  it('should answer a bad user input error for a path outside the schema', async () => {
    const instance = { entity_type: ENTITY_TYPE_MALWARE } as never;
    await expect(async () => isObjectPathTargetMultipleAttribute(instance, '/not_an_attribute/value')).rejects.toMatchObject({
      message: 'Invalid schema pointer for partial update',
      extensions: { code: 'BAD_USER_INPUT_ERROR', data: { http_status: 400, path: '/not_an_attribute/value' } },
    });
  });

  it('should follow a path inside the schema', () => {
    const instance = { entity_type: ENTITY_TYPE_MALWARE } as never;
    expect(isObjectPathTargetMultipleAttribute(instance, '/aliases')).toEqual(true);
  });
});
