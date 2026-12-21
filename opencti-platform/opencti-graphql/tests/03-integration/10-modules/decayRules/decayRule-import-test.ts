import { afterAll, describe, expect, it } from 'vitest';
import { ADMIN_USER, testContext } from '../../../utils/testQuery';
import { internalLoadById } from '../../../../src/database/middleware-loader';
import { MARKING_TLP_GREEN } from '../../../../src/schema/identifier';
import { ConfigImportMode } from '../../../../src/modules/configImport/configImport-types';
import { addDecayRule, BUILT_IN_DECAY_RULE_IP_URL, deleteDecayRule, fieldPatchDecayRule, findDecayRulesByName } from '../../../../src/modules/decayRule/decayRule-domain';
import { importDecayRule } from '../../../../src/modules/decayRule/decayRule-import';
import { DECAY_RULE_DEACTIVATED_REASON, DECAY_RULE_IMPORTED_INACTIVE_REASON } from '../../../../src/modules/decayRule/decayRule-import-utils';
import { addDecayExclusionRule, deleteDecayExclusionRule, findDecayExclusionRulesByName } from '../../../../src/modules/decayRule/exclusions/decayExclusionRule-domain';
import { importDecayExclusionRule } from '../../../../src/modules/decayRule/exclusions/decayExclusionRule-import';
import { decayExclusionRulesFamily, decayRulesFamily } from '../../../../src/modules/configPreset/registry/decayRules-configPreset-registry';
import { exportConfigPresetItem } from '../../../../src/modules/configPreset/configPreset-registry';
import type { BasicStoreObject } from '../../../../src/types/store';

const NAME = 'ConfigPresetDecayRule';
const NAME_COPY_1 = `${NAME} (1)`;
const EXCLUSION_NAME = 'ConfigPresetDecayExclusionRule';
const BUILT_IN_COPY = `${BUILT_IN_DECAY_RULE_IP_URL.name} (1)`;
const overwrite = { mode: ConfigImportMode.Overwrite };
const copy = { mode: ConfigImportMode.Copy };

const markingFilters = (markingId: string) => ({ mode: 'and', filters: [{ key: ['objectMarking'], values: [markingId], operator: 'eq', mode: 'or' }], filterGroups: [] });
const find = (name: string) => findDecayRulesByName(testContext, ADMIN_USER, name);
const findExclusion = (name: string) => findDecayExclusionRulesByName(testContext, ADMIN_USER, name);
const exportRule = async (name: string) => {
  const [rule] = await find(name);
  const [item] = await decayRulesFamily.resolveItems(testContext, ADMIN_USER, [rule.standard_id], []);
  return exportConfigPresetItem(testContext, ADMIN_USER, decayRulesFamily, item);
};

describe('Decay rule import and export (configuration preset)', () => {
  let greenInternalId: string;

  afterAll(async () => {
    for (const name of [NAME, NAME_COPY_1, BUILT_IN_COPY]) {
      for (const rule of await find(name)) {
        await deleteDecayRule(testContext, ADMIN_USER, rule.id);
      }
    }
    for (const rule of await findExclusion(EXCLUSION_NAME)) {
      await deleteDecayExclusionRule(testContext, ADMIN_USER, rule.id);
    }
  });

  it('exports a custom rule with the standard ids of its filters and without its state', async () => {
    greenInternalId = (await internalLoadById(testContext, ADMIN_USER, MARKING_TLP_GREEN) as BasicStoreObject).internal_id;
    await addDecayRule(testContext, ADMIN_USER, {
      name: NAME,
      description: 'Fraud IPs',
      order: 3,
      active: true,
      decay_lifetime: 30,
      decay_pound: 0.5,
      decay_points: [60, 40],
      decay_revoke_score: 20,
      decay_filters: JSON.stringify(markingFilters(greenInternalId)),
    });
    const file = await exportRule(NAME);
    expect(file.type).toBe('customization.decayRules');
    expect(file.configuration).toEqual({
      name: NAME,
      description: 'Fraud IPs',
      order: 3,
      decay_lifetime: 30,
      decay_pound: 0.5,
      decay_points: [60, 40],
      decay_revoke_score: 20,
      decay_filters: markingFilters(MARKING_TLP_GREEN),
    });
  });

  it('never exports a built-in rule', async () => {
    const items = await decayRulesFamily.resolveItems(testContext, ADMIN_USER, null, []);
    const [builtIn] = await find(BUILT_IN_DECAY_RULE_IP_URL.name);
    expect(builtIn.built_in).toBe(true);
    expect(items.map(({ id }) => id)).not.toContain(builtIn.standard_id);
    expect(items.map(({ label }) => label)).toContain(NAME);
  });

  it('reports the export of an active rule as unchanged on its own platform, and keeps it active', async () => {
    const { configuration } = await exportRule(NAME);
    expect(await importDecayRule(testContext, ADMIN_USER, configuration, overwrite)).toMatchObject({ status: 'skipped', code: 'unchanged', exists: true });
    expect((await find(NAME))[0].active).toBe(true);
  });

  it('adds a copy, inactive, with the internal ids of the platform in its filters', async () => {
    const { configuration } = await exportRule(NAME);
    const dryRun = await importDecayRule(testContext, ADMIN_USER, configuration, { ...copy, dryRun: true, reservedNames: new Set() });
    expect(dryRun).toMatchObject({ status: 'created', exists: true, reason: `Added as "${NAME_COPY_1}"\n${DECAY_RULE_IMPORTED_INACTIVE_REASON}` });
    expect(await find(NAME_COPY_1)).toHaveLength(0);
    expect(await importDecayRule(testContext, ADMIN_USER, configuration, copy)).toMatchObject({ status: 'created', exists: true });
    const [created] = await find(NAME_COPY_1);
    expect(created).toMatchObject({ active: false, built_in: false, order: 3, decay_lifetime: 30, decay_revoke_score: 20 });
    expect(JSON.parse(created.decay_filters)).toEqual(markingFilters(greenInternalId));
    // The rule it copies is untouched
    expect((await find(NAME))[0].active).toBe(true);
  });

  it('overwrites the changed fields of an active rule and deactivates it', async () => {
    const [copied] = await find(NAME_COPY_1);
    await fieldPatchDecayRule(testContext, ADMIN_USER, copied.id, [{ key: 'active', value: [true] }]);
    const { configuration } = await exportRule(NAME);
    const changed = { ...configuration, name: NAME_COPY_1, decay_lifetime: 60 };
    expect(await importDecayRule(testContext, ADMIN_USER, changed, { ...overwrite, dryRun: true })).toMatchObject({ status: 'overwritten', reason: DECAY_RULE_DEACTIVATED_REASON });
    expect((await find(NAME_COPY_1))[0]).toMatchObject({ active: true, decay_lifetime: 30 });
    expect(await importDecayRule(testContext, ADMIN_USER, changed, overwrite)).toMatchObject({ status: 'overwritten', exists: true });
    expect((await find(NAME_COPY_1))[0]).toMatchObject({ id: copied.id, active: false, decay_lifetime: 60 });
  });

  it('never overwrites a built-in rule, and adds a copy of it', async () => {
    const { configuration } = await exportRule(NAME);
    const asBuiltIn = { ...configuration, name: BUILT_IN_DECAY_RULE_IP_URL.name };
    expect(await importDecayRule(testContext, ADMIN_USER, asBuiltIn, overwrite)).toMatchObject({ status: 'failed', code: 'built_in', exists: true });
    expect(await importDecayRule(testContext, ADMIN_USER, asBuiltIn, copy)).toMatchObject({ status: 'created', reason: `Added as "${BUILT_IN_COPY}"\n${DECAY_RULE_IMPORTED_INACTIVE_REASON}` });
    expect((await find(BUILT_IN_COPY))[0]).toMatchObject({ built_in: false, active: false });
  });

  it('refuses filters the platform refuses for a rule, before writing anything', async () => {
    const { configuration } = await exportRule(NAME);
    const invalid = { ...configuration, name: 'ConfigPresetDecayRuleInvalid', decay_filters: { mode: 'and', filters: [{ key: ['not_a_filter_key'], values: ['x'] }], filterGroups: [] } };
    expect(await importDecayRule(testContext, ADMIN_USER, invalid, { ...overwrite, dryRun: true })).toMatchObject({ status: 'failed', code: 'invalid' });
    expect(await importDecayRule(testContext, ADMIN_USER, invalid, overwrite)).toMatchObject({ status: 'failed', code: 'invalid' });
    expect(await find('ConfigPresetDecayRuleInvalid')).toHaveLength(0);
  });

  it('exports a decay exclusion rule and imports a copy of it, inactive', async () => {
    await addDecayExclusionRule(testContext, ADMIN_USER, {
      name: EXCLUSION_NAME,
      description: 'Allow-listed',
      decay_exclusion_filters: JSON.stringify(markingFilters(greenInternalId)),
      active: true,
    });
    const [rule] = await findExclusion(EXCLUSION_NAME);
    const [item] = await decayExclusionRulesFamily.resolveItems(testContext, ADMIN_USER, [rule.standard_id], []);
    const file = await exportConfigPresetItem(testContext, ADMIN_USER, decayExclusionRulesFamily, item);
    expect(file).toMatchObject({
      type: 'customization.decayExclusionRules',
      configuration: { name: EXCLUSION_NAME, description: 'Allow-listed', decay_exclusion_filters: markingFilters(MARKING_TLP_GREEN) },
    });
    expect(await importDecayExclusionRule(testContext, ADMIN_USER, file.configuration, overwrite)).toMatchObject({ status: 'skipped', code: 'unchanged' });
    expect(await importDecayExclusionRule(testContext, ADMIN_USER, file.configuration, copy)).toMatchObject({ status: 'created', exists: true });
    const copies = await findExclusion(`${EXCLUSION_NAME} (1)`);
    expect(copies).toHaveLength(1);
    expect(copies[0].active).toBe(false);
    expect(JSON.parse(copies[0].decay_exclusion_filters)).toEqual(markingFilters(greenInternalId));
    await deleteDecayExclusionRule(testContext, ADMIN_USER, copies[0].id);
  });
});
