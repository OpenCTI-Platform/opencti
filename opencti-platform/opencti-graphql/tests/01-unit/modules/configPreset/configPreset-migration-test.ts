import { beforeEach, describe, expect, it, vi } from 'vitest';

type Stored = { _index: string; internal_id: string; entity_type: string; name: string; standard_id: string; created_at: string; settings_types?: string[] };

const { mockFullEntitiesList, mockElReplace, mockLogAppWarn } = vi.hoisted(() => ({
  mockFullEntitiesList: vi.fn(),
  mockElReplace: vi.fn(),
  mockLogAppWarn: vi.fn(),
}));

vi.mock('../../../../src/config/conf', async (importOriginal) => {
  const actual = await importOriginal<any>();
  return { ...actual, logMigration: { info: vi.fn() }, logApp: { ...actual.logApp, info: vi.fn(), warn: mockLogAppWarn } };
});
vi.mock('../../../../src/database/middleware-loader', () => ({ fullEntitiesList: mockFullEntitiesList }));
vi.mock('../../../../src/database/engine', () => ({ elReplace: mockElReplace }));

import { migrateStandardIdsForConfigPreset } from '../../../../src/modules/configPreset/configPreset-migration';
import { BUILT_IN_FINTEL_TEMPLATES } from '../../../../src/modules/fintelTemplate/fintelTemplate-constants';
import { ENTITY_TYPE_FINTEL_TEMPLATE } from '../../../../src/modules/fintelTemplate/fintelTemplate-types';
import { BUILT_IN_EMAIL_TEMPLATE_STANDARD_IDS } from '../../../../src/modules/emailTemplate/emailTemplate-constants';
import { ENTITY_TYPE_EMAIL_TEMPLATE } from '../../../../src/modules/emailTemplate/emailTemplate-types';
import { idGenFromData } from '../../../../src/schema/identifier';
import type { AuthContext } from '../../../../src/types/user';

const context = { source: 'test' } as unknown as AuthContext;
const INDEX = 'opencti_internal_objects-000001';
const [ONBOARDING, LOCKED_USER] = Object.keys(BUILT_IN_EMAIL_TEMPLATE_STANDARD_IDS);

let store: Stored[] = [];
let counter = 0;
const stored = (entityType: string, name: string, extra: Partial<Stored> = {}): Stored => {
  counter += 1;
  return { _index: INDEX, internal_id: `internal-${counter}`, entity_type: entityType, name, standard_id: `random--${counter}`, created_at: `2025-01-0${counter % 9 + 1}`, ...extra };
};
const fintel = (name: string, settingsType: string, extra: Partial<Stored> = {}) => stored(ENTITY_TYPE_FINTEL_TEMPLATE, name, { settings_types: [settingsType], ...extra });
const email = (name: string, extra: Partial<Stored> = {}) => stored(ENTITY_TYPE_EMAIL_TEMPLATE, name, extra);
const builtInFintels = () => BUILT_IN_FINTEL_TEMPLATES.map(({ name, settingsType }) => fintel(name, settingsType));
const standardIdOf = (internalId: string) => store.find((entity) => entity.internal_id === internalId)?.standard_id;

describe('built-in fintel and email templates fixed standard id', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    store = [];
    counter = 0;
    mockFullEntitiesList.mockImplementation(async (_c, _u, [type]) => store.filter((entity) => entity.entity_type === type).map((entity) => ({ ...entity })));
    mockElReplace.mockImplementation(async (_c, _index, id, { doc }) => {
      store = store.map((entity) => (entity.internal_id === id ? { ...entity, ...doc } : entity));
    });
  });

  it('keeps the frozen values of the generator', () => {
    expect(new Set(BUILT_IN_FINTEL_TEMPLATES.map(({ standardId }) => standardId)).size).toBe(BUILT_IN_FINTEL_TEMPLATES.length);
    BUILT_IN_FINTEL_TEMPLATES.forEach(({ name, settingsType, standardId }) => {
      expect(standardId).toBe(idGenFromData(ENTITY_TYPE_FINTEL_TEMPLATE, { name, settings_type: settingsType }));
    });
  });

  it('gives every built-in template its fixed standard id and leaves the others', async () => {
    const custom = fintel('My summary', 'Report');
    const customEmail = email('Welcome');
    store = [...builtInFintels(), custom, email(ONBOARDING), email(LOCKED_USER), customEmail];
    await migrateStandardIdsForConfigPreset(context);
    const fintelIds = store.filter((entity) => entity.entity_type === ENTITY_TYPE_FINTEL_TEMPLATE && entity.name !== 'My summary')
      .map(({ name, settings_types, standard_id }) => [name, settings_types?.[0], standard_id]);
    expect(fintelIds).toEqual(BUILT_IN_FINTEL_TEMPLATES.map(({ name, settingsType, standardId }) => [name, settingsType, standardId]));
    expect(store.filter((entity) => entity.entity_type === ENTITY_TYPE_EMAIL_TEMPLATE && entity.name !== 'Welcome').map(({ standard_id }) => standard_id))
      .toEqual(Object.values(BUILT_IN_EMAIL_TEMPLATE_STANDARD_IDS));
    expect(store).toContainEqual(custom);
    expect(store).toContainEqual(customEmail);
  });

  it('is idempotent', async () => {
    store = [...builtInFintels(), email(ONBOARDING), email(LOCKED_USER)];
    await migrateStandardIdsForConfigPreset(context);
    const afterFirstRun = structuredClone(store);
    mockElReplace.mockClear();
    await migrateStandardIdsForConfigPreset(context);
    expect(mockElReplace).not.toHaveBeenCalled();
    expect(store).toEqual(afterFirstRun);
  });

  it('keeps the oldest template when several have the name of a built-in', async () => {
    const newer = email(LOCKED_USER, { created_at: '2025-06-01' });
    const older = email(LOCKED_USER, { created_at: '2024-01-01' });
    store = [newer, older];
    await migrateStandardIdsForConfigPreset(context);
    expect(standardIdOf(older.internal_id)).toBe(BUILT_IN_EMAIL_TEMPLATE_STANDARD_IDS[LOCKED_USER]);
    expect(standardIdOf(newer.internal_id)).toBe(newer.standard_id);
  });

  it('matches a fintel template on its name and its entity type', async () => {
    const otherType = fintel('Incident Response Report', 'Report');
    store = [otherType];
    await migrateStandardIdsForConfigPreset(context);
    expect(mockElReplace).not.toHaveBeenCalled();
    expect(mockLogAppWarn).toHaveBeenCalledWith(expect.stringContaining('Incident Response Report (Case-Incident) built-in fintel template not found'));
  });

  it('leaves a fixed standard id already held by another template', async () => {
    const holder = email('Renamed built-in', { standard_id: BUILT_IN_EMAIL_TEMPLATE_STANDARD_IDS[LOCKED_USER] });
    const sameName = email(LOCKED_USER);
    store = [holder, sameName];
    await migrateStandardIdsForConfigPreset(context);
    expect(standardIdOf(sameName.internal_id)).toBe(sameName.standard_id);
    const [, , , { filters }] = mockFullEntitiesList.mock.calls.find(([, , [type]]) => type === ENTITY_TYPE_EMAIL_TEMPLATE) ?? [];
    expect(filters.mode).toBe('or');
    expect(filters.filters).toContainEqual(expect.objectContaining({ key: ['standard_id'], values: Object.values(BUILT_IN_EMAIL_TEMPLATE_STANDARD_IDS) }));
  });
});
