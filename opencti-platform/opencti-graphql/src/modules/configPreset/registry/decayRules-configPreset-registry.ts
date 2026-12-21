import { DecayExclusionRuleOrdering, DecayRuleOrdering, FilterOperator } from '../../../generated/graphql';
import { CONFIG_PRESET_V2_FEATURE_FLAG } from '../../../config/conf';
import type { AuthContext, AuthUser } from '../../../types/user';
import { ConfigImportMode } from '../../configImport/configImport-types';
import { findAllDecayRules, findDecayRulePaginated } from '../../decayRule/decayRule-domain';
import { exportDecayRule } from '../../decayRule/decayRule-export';
import { importDecayRule } from '../../decayRule/decayRule-import';
import type { DecayRuleImportOptions } from '../../decayRule/decayRule-import-utils';
import type { BasicStoreEntityDecayRule } from '../../decayRule/decayRule-types';
import { findAllDecayExclusionRules, findDecayExclusionRulePaginated } from '../../decayRule/exclusions/decayExclusionRule-domain';
import { exportDecayExclusionRule } from '../../decayRule/exclusions/decayExclusionRule-export';
import { importDecayExclusionRule } from '../../decayRule/exclusions/decayExclusionRule-import';
import type { BasicStoreEntityDecayExclusionRule } from '../../decayRule/exclusions/decayExclusionRule-types';
import type { ConfigPresetFamilyDefinition, ConfigPresetItemDefinition } from '../configPreset-types';
import type { ConfigPresetImporter } from '../import/configPreset-import-types';
import type { ConfigImportResult } from '../../configImport/configImport-types';
import { buildConfigPresetConnection, customizationGroup, plannedNamesOf, standardIdListArgs, toAppliedItem, toComputedItem } from './common-configPreset-registry';

export const DECAY_RULES_FAMILY_ID = 'decayRules';
export const DECAY_EXCLUSION_RULES_FAMILY_ID = 'decayExclusionRules';

// The decay rules and the decay exclusion rules: two families of the customization group, side by side in the export dialog, in one folder of the
// bundle. Matched by their name (their standard id is random, the same in the bundle and on the platform it comes from only), and always imported
// inactive: the user enables them once checked on the platform. An import that finds the name adds a copy under a free name by default, or
// overwrites the rule when the user chooses so. No screen offers their partial import: the wizard only, although the partial import API accepts them.

type RuleImport = (context: AuthContext, user: AuthUser, configuration: unknown, options: DecayRuleImportOptions) => Promise<ConfigImportResult>;

const ruleImporter = (familyId: string, importRule: RuleImport): ConfigPresetImporter => ({
  // The bundle id cannot be checked against the content: the rule is matched by its name, not by its id
  compute: async (context, user, item, plan, mode) => {
    const { name } = item.configuration;
    const label = { label: typeof name === 'string' && name.trim() ? name.trim() : item.id, translatable: false };
    const reservedNames = plannedNamesOf(plan, familyId);
    return toComputedItem(label, await importRule(context, user, item.configuration, { mode, dryRun: true, reservedNames }));
  },
  apply: async (context, user, item, computed, mode) => toAppliedItem(await importRule(context, user, item.configuration, { mode }), computed),
});

// The built-in decay rules are never exported: they cannot be changed, and every platform has them
const decayRulesArgs = (ids?: string[] | null, excludedIds?: string[] | null) => ({
  orderBy: DecayRuleOrdering.Name,
  ...standardIdListArgs(ids, excludedIds, [{ key: ['built_in'], values: ['true'], operator: FilterOperator.NotEq }]),
});

const toDecayRuleItem = (rule: BasicStoreEntityDecayRule): ConfigPresetItemDefinition => ({
  id: rule.standard_id,
  label: rule.name,
  translatable: false,
  exporter: async (context, user) => exportDecayRule(context, user, rule),
});

export const decayRulesFamily: ConfigPresetFamilyDefinition = {
  importer: ruleImporter(DECAY_RULES_FAMILY_ID, importDecayRule),
  importModes: [ConfigImportMode.Overwrite, ConfigImportMode.Copy],
  defaultImportMode: ConfigImportMode.Copy,
  id: DECAY_RULES_FAMILY_ID,
  label: 'Decay rules',
  description: 'Custom decay rules, imported inactive',
  group: customizationGroup,
  directory: 'customization/decay_rules/decay_rules',
  featureFlag: CONFIG_PRESET_V2_FEATURE_FLAG,
  listItems: async (context, user, args) => {
    const { first, after, search, ids, excludedIds } = args;
    // An empty list of ids is no list: as a filter value it would match every rule
    if (ids?.length === 0) {
      return buildConfigPresetConnection(args, [], 0, false);
    }
    const page = await findDecayRulePaginated(context, user, { first, after, search, ...decayRulesArgs(ids, excludedIds) });
    const edges = page.edges.map(({ cursor, node }) => ({ cursor, node: toDecayRuleItem(node) }));
    return buildConfigPresetConnection(args, edges, page.pageInfo.globalCount, page.pageInfo.hasNextPage);
  },
  resolveItems: async (context, user, ids, excludedIds) => {
    if (ids?.length === 0) {
      return [];
    }
    const rules = await findAllDecayRules(context, user, decayRulesArgs(ids, excludedIds));
    return rules.map(toDecayRuleItem);
  },
};

const decayExclusionRulesArgs = (ids?: string[] | null, excludedIds?: string[] | null) => ({
  orderBy: DecayExclusionRuleOrdering.Name,
  ...standardIdListArgs(ids, excludedIds),
});

const toDecayExclusionRuleItem = (rule: BasicStoreEntityDecayExclusionRule): ConfigPresetItemDefinition => ({
  id: rule.standard_id,
  label: rule.name,
  translatable: false,
  exporter: async (context, user) => exportDecayExclusionRule(context, user, rule),
});

export const decayExclusionRulesFamily: ConfigPresetFamilyDefinition = {
  importer: ruleImporter(DECAY_EXCLUSION_RULES_FAMILY_ID, importDecayExclusionRule),
  importModes: [ConfigImportMode.Overwrite, ConfigImportMode.Copy],
  defaultImportMode: ConfigImportMode.Copy,
  id: DECAY_EXCLUSION_RULES_FAMILY_ID,
  label: 'Decay exclusion rules',
  description: 'Decay exclusion rules, imported inactive',
  group: customizationGroup,
  directory: 'customization/decay_rules/decay_exclusion_rules',
  featureFlag: CONFIG_PRESET_V2_FEATURE_FLAG,
  listItems: async (context, user, args) => {
    const { first, after, search, ids, excludedIds } = args;
    if (ids?.length === 0) {
      return buildConfigPresetConnection(args, [], 0, false);
    }
    const page = await findDecayExclusionRulePaginated(context, user, { first, after, search, ...decayExclusionRulesArgs(ids, excludedIds) });
    const edges = page.edges.map(({ cursor, node }) => ({ cursor, node: toDecayExclusionRuleItem(node) }));
    return buildConfigPresetConnection(args, edges, page.pageInfo.globalCount, page.pageInfo.hasNextPage);
  },
  resolveItems: async (context, user, ids, excludedIds) => {
    if (ids?.length === 0) {
      return [];
    }
    const rules = await findAllDecayExclusionRules(context, user, decayExclusionRulesArgs(ids, excludedIds));
    return rules.map(toDecayExclusionRuleItem);
  },
};
