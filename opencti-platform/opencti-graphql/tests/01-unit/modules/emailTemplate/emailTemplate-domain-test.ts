import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../../src/database/middleware-loader', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/database/middleware-loader')>()),
  fullEntitiesList: vi.fn(),
  storeLoadById: vi.fn(),
}));
vi.mock('../../../../src/domain/internalObject', () => ({
  createInternalObject: vi.fn(),
  deleteInternalObject: vi.fn(),
}));
vi.mock('../../../../src/enterprise-edition/ee', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/enterprise-edition/ee')>()),
  checkEnterpriseEdition: vi.fn(),
}));

import { fullEntitiesList, storeLoadById } from '../../../../src/database/middleware-loader';
import { createInternalObject } from '../../../../src/domain/internalObject';
import { BUILT_IN_EMAIL_TEMPLATE_STANDARD_IDS } from '../../../../src/modules/emailTemplate/emailTemplate-constants';
import { LOCKED_USER_EMAIL_TEMPLATE_INPUT } from '../../../../src/database/locked-user-email-template-input';
import { idGenFromData } from '../../../../src/schema/identifier';
import { checkEnterpriseEdition } from '../../../../src/enterprise-edition/ee';
import { addEmailTemplate, findAllEmailTemplates, findEmailTemplatesByName } from '../../../../src/modules/emailTemplate/emailTemplate-domain';
import { ENTITY_TYPE_EMAIL_TEMPLATE } from '../../../../src/modules/emailTemplate/emailTemplate-types';
import type { AuthContext, AuthUser } from '../../../../src/types/user';

const context = { source: 'test' } as AuthContext;
const user = { id: 'user-id' } as AuthUser;

beforeEach(() => {
  vi.resetAllMocks();
});

describe('Email template domain, listing for the configuration preset', () => {
  it('lists every email template, on a platform that has the Enterprise Edition only', async () => {
    vi.mocked(fullEntitiesList).mockResolvedValue([{ name: 'A' }] as never);
    expect(await findAllEmailTemplates(context, user, { orderBy: 'name' })).toEqual([{ name: 'A' }]);
    expect(fullEntitiesList).toHaveBeenCalledWith(context, user, [ENTITY_TYPE_EMAIL_TEMPLATE], { orderBy: 'name' });
    vi.mocked(checkEnterpriseEdition).mockRejectedValue(new Error('Enterprise edition is not enabled'));
    vi.mocked(fullEntitiesList).mockClear();
    await expect(findAllEmailTemplates(context, user)).rejects.toThrow('Enterprise edition is not enabled');
    expect(fullEntitiesList).not.toHaveBeenCalled();
  });

  it('finds the templates that have exactly this name: the search of the engine ignores the case, two names that differ by it are two templates', async () => {
    vi.mocked(fullEntitiesList).mockResolvedValue([{ name: 'Welcome' }, { name: 'welcome' }, { name: 'Welcome' }] as never);
    expect(await findEmailTemplatesByName(context, user, 'Welcome')).toEqual([{ name: 'Welcome' }, { name: 'Welcome' }]);
    expect(fullEntitiesList).toHaveBeenCalledWith(context, user, [ENTITY_TYPE_EMAIL_TEMPLATE], {
      filters: { mode: 'and', filters: [{ key: ['name'], values: ['Welcome'] }], filterGroups: [] },
    });
  });
});

describe('Email template domain, fixed standard id of the built-in templates', () => {
  const lockedUserId = BUILT_IN_EMAIL_TEMPLATE_STANDARD_IDS[LOCKED_USER_EMAIL_TEMPLATE_INPUT.name];
  const createdInput = () => vi.mocked(createInternalObject).mock.calls[0][2];

  it('keeps the frozen values of the generator', () => {
    Object.entries(BUILT_IN_EMAIL_TEMPLATE_STANDARD_IDS).forEach(([name, standardId]) => {
      expect(standardId).toBe(idGenFromData(ENTITY_TYPE_EMAIL_TEMPLATE, { name }));
    });
  });

  it('creates a built-in template under its fixed standard id', async () => {
    await addEmailTemplate(context, user, LOCKED_USER_EMAIL_TEMPLATE_INPUT, false);
    expect(createdInput().standard_id).toBe(lockedUserId);
  });

  it('gives a random standard id to a built-in name whose fixed id is held by another template', async () => {
    vi.mocked(storeLoadById).mockResolvedValue({ id: 'renamed-built-in' } as never);
    await addEmailTemplate(context, user, LOCKED_USER_EMAIL_TEMPLATE_INPUT, false);
    expect(createdInput()).not.toHaveProperty('standard_id');
  });

  it.each(['Welcome', 'constructor', 'toString', '__proto__'])('leaves the standard id of the template "%s" to the generator', async (name) => {
    await addEmailTemplate(context, user, { ...LOCKED_USER_EMAIL_TEMPLATE_INPUT, name }, false);
    expect(storeLoadById).not.toHaveBeenCalled();
    expect(createdInput()).not.toHaveProperty('standard_id');
  });
});
