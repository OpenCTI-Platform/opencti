import { describe, expect, it } from 'vitest';
import '../../../../src/modules/index';
import { validateEntitySettingUpdate } from '../../../../src/modules/entitySetting/entitySetting-validators';
import type { AuthContext, AuthUser } from '../../../../src/types/user';

const context = { source: 'test' } as AuthContext;
const user = { id: 'user-id' } as AuthUser;
const initial = { target_type: 'Report' };

const validate = (attributes: unknown[]) => {
  return validateEntitySettingUpdate(context, user, { attributes_configuration: JSON.stringify(attributes) }, initial);
};

describe('validateEntitySettingUpdate', () => {
  it('validates the attributes listed after a default marking', async () => {
    const marking = { name: 'objectMarking', mandatory: false, default_values: ['true'] };
    await expect(validate([marking])).resolves.toBe(true);
    await expect(validate([marking, { name: 'name', mandatory: true }])).rejects.toThrow('This attribute is not customizable for this entity');
  });
});
