import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../../src/modules/decayRule/decayRule-domain', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/modules/decayRule/decayRule-domain')>()),
  addDecayRule: vi.fn(),
  fieldPatchDecayRule: vi.fn(),
  findDecayRulesByName: vi.fn(),
  validateDecayFilters: vi.fn(),
}));
vi.mock('../../../../src/modules/decayRule/exclusions/decayExclusionRule-domain', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/modules/decayRule/exclusions/decayExclusionRule-domain')>()),
  addDecayExclusionRule: vi.fn(),
  fieldPatchDecayExclusionRule: vi.fn(),
  findDecayExclusionRulesByName: vi.fn(),
}));
// The ids of the filters are resolved through the loader
vi.mock('../../../../src/database/middleware-loader', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/database/middleware-loader')>()),
  internalFindByIds: vi.fn(),
}));

import { addDecayRule, fieldPatchDecayRule, findDecayRulesByName, validateDecayFilters } from '../../../../src/modules/decayRule/decayRule-domain';
import { addDecayExclusionRule, fieldPatchDecayExclusionRule, findDecayExclusionRulesByName } from '../../../../src/modules/decayRule/exclusions/decayExclusionRule-domain';
import { internalFindByIds } from '../../../../src/database/middleware-loader';
import { FunctionalError } from '../../../../src/config/errors';
import { ConfigImportMode } from '../../../../src/modules/configImport/configImport-types';
import { importDecayRule } from '../../../../src/modules/decayRule/decayRule-import';
import { decayRuleImportSchema } from '../../../../src/modules/decayRule/decayRule-import-schema';
import { exportDecayRule } from '../../../../src/modules/decayRule/decayRule-export';
import { DECAY_RULE_DEACTIVATED_REASON, DECAY_RULE_IMPORTED_INACTIVE_REASON } from '../../../../src/modules/decayRule/decayRule-import-utils';
import { importDecayExclusionRule } from '../../../../src/modules/decayRule/exclusions/decayExclusionRule-import';
import { decayExclusionRuleImportSchema } from '../../../../src/modules/decayRule/exclusions/decayExclusionRule-import-schema';
import { exportDecayExclusionRule } from '../../../../src/modules/decayRule/exclusions/decayExclusionRule-export';
import type { BasicStoreEntityDecayRule } from '../../../../src/modules/decayRule/decayRule-types';
import type { BasicStoreEntityDecayExclusionRule } from '../../../../src/modules/decayRule/exclusions/decayExclusionRule-types';
import type { AuthContext, AuthUser } from '../../../../src/types/user';

const context = { source: 'test' } as AuthContext;
const user = { id: 'user-id' } as AuthUser;

// A label known on this platform under an internal id, exported under its standard id
const LABEL_INTERNAL_ID = '6f1e2d3c-4b5a-4968-8778-695a4b3c2d1e';
const LABEL_STANDARD_ID = 'label--5d2c1a7e-3b4f-5c6d-8e9f-0a1b2c3d4e5f';
const label = { id: LABEL_INTERNAL_ID, internal_id: LABEL_INTERNAL_ID, standard_id: LABEL_STANDARD_ID };
const filtersWith = (labelId: string) => ({ mode: 'and', filters: [{ key: ['objectLabel'], values: [labelId], operator: 'eq', mode: 'or' }], filterGroups: [] });

const configuration = {
  name: 'IP short lifetime',
  description: 'Fraud IPs live a few days',
  order: 5,
  decay_lifetime: 30,
  decay_pound: 0.5,
  decay_points: [60, 40],
  decay_revoke_score: 20,
  decay_filters: filtersWith(LABEL_STANDARD_ID),
};
const stored = {
  id: 'rule-internal-id',
  standard_id: 'decayrule--1',
  built_in: false,
  active: false,
  ...configuration,
  decay_filters: JSON.stringify(filtersWith(LABEL_INTERNAL_ID)),
} as unknown as BasicStoreEntityDecayRule;
const overwrite = { mode: ConfigImportMode.Overwrite };
const copy = { mode: ConfigImportMode.Copy };

const withExisting = (...rules: BasicStoreEntityDecayRule[]) => vi.mocked(findDecayRulesByName).mockResolvedValue(rules);

beforeEach(() => {
  vi.resetAllMocks();
  withExisting();
  vi.mocked(findDecayExclusionRulesByName).mockResolvedValue([]);
  // The label is found by either of its ids, as the engine does
  vi.mocked(internalFindByIds).mockImplementation(async (_context, _user, ids) => {
    return Object.fromEntries((ids as string[]).filter((id) => id === LABEL_INTERNAL_ID || id === LABEL_STANDARD_ID).map((id) => [id, label])) as never;
  });
});

describe('Decay rule import schema', () => {
  it('accepts a rule, with or without description, reaction points and filters', () => {
    expect(decayRuleImportSchema.parse(configuration)).toEqual(configuration);
    const { description: _description, decay_points: _points, ...minimal } = configuration;
    expect(decayRuleImportSchema.parse({ ...minimal, decay_filters: null })).toEqual({ ...minimal, decay_filters: null });
  });

  it.each([
    ['its state, which is never imported', { ...configuration, active: true }],
    ['a built-in flag', { ...configuration, built_in: true }],
    ['no filters key', { ...configuration, decay_filters: undefined }],
    ['filters that are not a filter group', { ...configuration, decay_filters: 'objectLabel' }],
    ['a lifetime that is not an integer', { ...configuration, decay_lifetime: 1.5 }],
    ['a name of one character', { ...configuration, name: 'a' }],
  ])('refuses a rule with %s', (_case, invalid) => {
    expect(decayRuleImportSchema.safeParse(invalid).success).toBe(false);
  });

  it.each([
    ['a nested group without filters', { mode: 'and', filters: [], filterGroups: [{}] }],
    ['a deeper nested group without filter groups', { mode: 'and', filters: [], filterGroups: [{ mode: 'or', filters: [], filterGroups: [{ mode: 'and', filters: [] }] }] }],
    ['a filter without values', { mode: 'and', filters: [{ key: ['objectLabel'] }], filterGroups: [] }],
    ['a nested filter without key', { mode: 'and', filters: [], filterGroups: [{ mode: 'and', filters: [{ values: [] }], filterGroups: [] }] }],
  ])('refuses filters with %s, as an invalid item and before any conversion', async (_case, filters) => {
    expect(decayRuleImportSchema.safeParse({ ...configuration, decay_filters: filters }).success).toBe(false);
    expect(await importDecayRule(context, user, { ...configuration, decay_filters: filters }, { ...overwrite, dryRun: true })).toMatchObject({ status: 'failed', code: 'invalid' });
    expect(await importDecayExclusionRule(context, user, { name: 'Allow-listed', decay_exclusion_filters: filters }, { ...overwrite, dryRun: true }))
      .toMatchObject({ status: 'failed', code: 'invalid' });
    expect(internalFindByIds).not.toHaveBeenCalled();
  });

  it('accepts well-formed nested groups', () => {
    const nested = { mode: 'and', filters: [], filterGroups: [{ mode: 'or', filters: [{ key: 'objectLabel', values: [LABEL_STANDARD_ID] }], filterGroups: [] }] };
    expect(decayRuleImportSchema.safeParse({ ...configuration, decay_filters: nested }).success).toBe(true);
  });

  it('requires the filters of a decay exclusion rule, as its creation does', () => {
    expect(decayExclusionRuleImportSchema.safeParse({ name: 'Allow-listed', decay_exclusion_filters: filtersWith(LABEL_STANDARD_ID) }).success).toBe(true);
    expect(decayExclusionRuleImportSchema.safeParse({ name: 'Allow-listed' }).success).toBe(false);
    expect(decayExclusionRuleImportSchema.safeParse({ name: 'Allow-listed', decay_exclusion_filters: null }).success).toBe(false);
  });
});

describe('Decay rule export', () => {
  it('exports the filters with standard ids, without the state of the rule, and imports them back with the ids of the platform', async () => {
    const exported = await exportDecayRule(context, user, { ...stored, active: true } as BasicStoreEntityDecayRule);
    expect(exported).toEqual(configuration);
    expect(exported).not.toHaveProperty('active');
    // The stored rule is not changed by the conversion
    expect(JSON.parse(stored.decay_filters)).toEqual(filtersWith(LABEL_INTERNAL_ID));
    expect(await importDecayRule(context, user, exported, { ...overwrite, dryRun: true })).toMatchObject({ status: 'created' });
    await importDecayRule(context, user, exported, overwrite);
    expect(vi.mocked(addDecayRule).mock.calls[0][2].decay_filters).toBe(JSON.stringify(filtersWith(LABEL_INTERNAL_ID)));
  });

  it('keeps an id that the platform does not have, at export and at import', async () => {
    const unknownId = '0a0b0c0d-0e0f-4a1b-8c2d-3e4f5a6b7c8d';
    const exported = await exportDecayRule(context, user, { ...stored, decay_filters: JSON.stringify(filtersWith(unknownId)) } as BasicStoreEntityDecayRule);
    expect(exported.decay_filters).toEqual(filtersWith(unknownId));
    const unknownStandardId = 'label--0a0b0c0d-0e0f-4a1b-8c2d-3e4f5a6b7c8d';
    await importDecayRule(context, user, { ...configuration, decay_filters: filtersWith(unknownStandardId) }, overwrite);
    expect(vi.mocked(addDecayRule).mock.calls[0][2].decay_filters).toBe(JSON.stringify(filtersWith(unknownStandardId)));
  });

  it('exports a decay exclusion rule with standard ids, without its state', async () => {
    const rule = {
      id: 'exclusion-id',
      name: 'Allow-listed',
      description: null,
      active: true,
      decay_exclusion_filters: JSON.stringify(filtersWith(LABEL_INTERNAL_ID)),
    } as unknown as BasicStoreEntityDecayExclusionRule;
    expect(await exportDecayExclusionRule(context, user, rule)).toEqual({ name: 'Allow-listed', description: '', decay_exclusion_filters: filtersWith(LABEL_STANDARD_ID) });
  });
});

describe('Decay rule import', () => {
  it('creates a rule the platform does not have, always inactive, and says so', async () => {
    expect(await importDecayRule(context, user, configuration, overwrite)).toEqual({
      status: 'created',
      exists: false,
      configuration,
      reason: DECAY_RULE_IMPORTED_INACTIVE_REASON,
    });
    expect(addDecayRule).toHaveBeenCalledWith(context, user, expect.objectContaining({ name: 'IP short lifetime', active: false, order: 5, decay_points: [60, 40] }));
  });

  it('writes nothing on a dry run, and checks the filters as the creation of a rule would', async () => {
    expect(await importDecayRule(context, user, configuration, { ...overwrite, dryRun: true })).toMatchObject({ status: 'created' });
    expect(validateDecayFilters).toHaveBeenCalledWith(context, user, JSON.stringify(filtersWith(LABEL_INTERNAL_ID)));
    expect(addDecayRule).not.toHaveBeenCalled();
  });

  it('refuses a rule whose filters the platform refuses, in a dry run and in the import itself', async () => {
    vi.mocked(validateDecayFilters).mockRejectedValueOnce(FunctionalError('Unsupported filter key'));
    expect(await importDecayRule(context, user, configuration, { ...overwrite, dryRun: true })).toMatchObject({
      status: 'failed',
      code: 'invalid',
      reason: 'filters: Unsupported filter key',
    });
    vi.mocked(addDecayRule).mockRejectedValueOnce(FunctionalError('Unsupported filter key'));
    expect(await importDecayRule(context, user, configuration, overwrite)).toMatchObject({ status: 'failed', code: 'invalid', reason: 'Unsupported filter key' });
  });

  it('is unchanged when only the state of the rule differs, and keeps that state', async () => {
    withExisting({ ...stored, active: true } as BasicStoreEntityDecayRule);
    expect(await importDecayRule(context, user, configuration, overwrite)).toMatchObject({ status: 'skipped', code: 'unchanged', exists: true });
    expect(fieldPatchDecayRule).not.toHaveBeenCalled();
  });

  it('compares the reaction points as the platform stores them', async () => {
    withExisting(stored);
    // Stored sorted then reversed, without the negative ones
    expect(await importDecayRule(context, user, { ...configuration, decay_points: [40, 60, -1] }, overwrite)).toMatchObject({ status: 'skipped', code: 'unchanged' });
  });

  it('overwrites the changed fields of an active rule and deactivates it', async () => {
    withExisting({ ...stored, active: true } as BasicStoreEntityDecayRule);
    const changed = { ...configuration, order: 2, decay_filters: null };
    expect(await importDecayRule(context, user, changed, overwrite)).toEqual({
      status: 'overwritten',
      exists: true,
      configuration: changed,
      reason: DECAY_RULE_DEACTIVATED_REASON,
    });
    expect(fieldPatchDecayRule).toHaveBeenCalledWith(context, user, 'rule-internal-id', [
      { key: 'order', value: [2] },
      // No filters: the rule applies to every indicator
      { key: 'decay_filters', value: [''] },
      { key: 'active', value: [false] },
    ]);
  });

  it('leaves the description and the reaction points of the rule when the bundle has none', async () => {
    withExisting(stored);
    const { description: _description, decay_points: _points, ...withoutThem } = configuration;
    expect(await importDecayRule(context, user, { ...withoutThem, description: null }, overwrite)).toMatchObject({ status: 'skipped', code: 'unchanged' });
  });

  it('says an inactive rule it overwrites is imported inactive', async () => {
    withExisting(stored);
    expect(await importDecayRule(context, user, { ...configuration, order: 2 }, overwrite)).toMatchObject({ status: 'overwritten', reason: DECAY_RULE_IMPORTED_INACTIVE_REASON });
    expect(fieldPatchDecayRule).toHaveBeenCalledWith(context, user, 'rule-internal-id', [{ key: 'order', value: [2] }]);
  });

  it('clears the reaction points of the rule when the bundle has an empty list, as the export of a rule without points', async () => {
    withExisting(stored);
    expect(await importDecayRule(context, user, { ...configuration, decay_points: [] }, overwrite)).toMatchObject({ status: 'overwritten' });
    expect(fieldPatchDecayRule).toHaveBeenCalledWith(context, user, 'rule-internal-id', [{ key: 'decay_points', value: [] }]);
  });

  it('never overwrites a built-in rule, and adds a copy of it', async () => {
    withExisting({ ...stored, built_in: true } as BasicStoreEntityDecayRule);
    expect(await importDecayRule(context, user, configuration, overwrite)).toMatchObject({ status: 'failed', code: 'built_in', exists: true });
    expect(fieldPatchDecayRule).not.toHaveBeenCalled();
    vi.mocked(findDecayRulesByName).mockImplementation(async (_context, _user, name) => (name === configuration.name ? [{ ...stored, built_in: true }] : []) as never);
    expect(await importDecayRule(context, user, configuration, copy)).toMatchObject({
      status: 'created',
      exists: true,
      reason: `Added as "IP short lifetime (1)"\n${DECAY_RULE_IMPORTED_INACTIVE_REASON}`,
    });
    expect(addDecayRule).toHaveBeenCalledWith(context, user, expect.objectContaining({ name: 'IP short lifetime (1)', active: false }));
  });

  it('adds a copy under the name of the bundle when it is free', async () => {
    expect(await importDecayRule(context, user, configuration, copy)).toMatchObject({ status: 'created', exists: false, reason: DECAY_RULE_IMPORTED_INACTIVE_REASON });
  });

  it('refuses a name that several rules have, and a name an earlier item of the import took', async () => {
    withExisting(stored, { ...stored, id: 'other-id' } as BasicStoreEntityDecayRule);
    expect(await importDecayRule(context, user, configuration, overwrite)).toMatchObject({ status: 'failed', code: 'ambiguous' });
    withExisting();
    const reservedNames = new Set<string>();
    await importDecayRule(context, user, configuration, { ...overwrite, dryRun: true, reservedNames });
    expect(await importDecayRule(context, user, configuration, { ...overwrite, dryRun: true, reservedNames })).toMatchObject({ status: 'failed', code: 'duplicate' });
  });
});

describe('Decay exclusion rule import', () => {
  const exclusion = { name: 'Allow-listed', description: 'Never decay them', decay_exclusion_filters: filtersWith(LABEL_STANDARD_ID) };
  const storedExclusion = {
    id: 'exclusion-id',
    name: 'Allow-listed',
    description: 'Never decay them',
    active: true,
    decay_exclusion_filters: JSON.stringify(filtersWith(LABEL_INTERNAL_ID)),
  } as unknown as BasicStoreEntityDecayExclusionRule;

  it('creates the rule inactive, with the ids of the platform', async () => {
    expect(await importDecayExclusionRule(context, user, exclusion, overwrite)).toMatchObject({ status: 'created', reason: DECAY_RULE_IMPORTED_INACTIVE_REASON });
    expect(addDecayExclusionRule).toHaveBeenCalledWith(context, user, {
      name: 'Allow-listed',
      description: 'Never decay them',
      decay_exclusion_filters: JSON.stringify(filtersWith(LABEL_INTERNAL_ID)),
      active: false,
    });
  });

  it('is unchanged when only the state differs, and overwrites the filters of an active rule and deactivates it', async () => {
    vi.mocked(findDecayExclusionRulesByName).mockResolvedValue([storedExclusion]);
    expect(await importDecayExclusionRule(context, user, exclusion, overwrite)).toMatchObject({ status: 'skipped', code: 'unchanged' });
    const otherFilters = { mode: 'and', filters: [{ key: ['entity_type'], values: ['Indicator'], operator: 'eq', mode: 'or' }], filterGroups: [] };
    expect(await importDecayExclusionRule(context, user, { ...exclusion, decay_exclusion_filters: otherFilters }, overwrite)).toMatchObject({
      status: 'overwritten',
      reason: DECAY_RULE_DEACTIVATED_REASON,
    });
    expect(fieldPatchDecayExclusionRule).toHaveBeenCalledWith(context, user, 'exclusion-id', [
      { key: 'decay_exclusion_filters', value: [JSON.stringify(otherFilters)] },
      { key: 'active', value: [false] },
    ]);
  });
});
