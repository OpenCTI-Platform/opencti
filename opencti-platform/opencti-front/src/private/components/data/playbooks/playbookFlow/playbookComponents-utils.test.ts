import { describe, expect, it } from 'vitest';
import {
  computeInitialComponentConfigValues,
  filterPlaybookComponentGroups,
  groupAndSortPlaybookComponents,
  isConfigurationFieldHidden,
  isRequiredChoiceMissing,
  missingRequiredChoices,
  NodeData,
  requiredChoiceFields,
} from './playbookComponents-utils';
import { PlaybookBundleElementsToApply, type PlaybookComponent, type PlaybookComponentConfigSchema, type PlaybookConfig } from '../types/playbook-types';

describe('playbookComponents-utils', () => {
  describe('isConfigurationFieldHidden', () => {
    it('shows include_tested_entities and hides inferences for the security coverage rule', () => {
      const values = { rule: 'resolve_security_coverage' };
      expect(isConfigurationFieldHidden('include_tested_entities', values)).toBe(false);
      expect(isConfigurationFieldHidden('inferences', values)).toBe(true);
      expect(isConfigurationFieldHidden('rule', values)).toBe(false);
    });

    it.each([
      { rule: 'resolve_neighbors' },
      { rule: undefined },
    ])('hides include_tested_entities and shows inferences for the rule $rule', (values) => {
      expect(isConfigurationFieldHidden('include_tested_entities', values)).toBe(true);
      expect(isConfigurationFieldHidden('inferences', values)).toBe(false);
      expect(isConfigurationFieldHidden('rule', values)).toBe(false);
    });
  });

  describe('required choices (#8353)', () => {
    const schema = {
      type: 'object',
      required: ['organizations', 'applyToElements', 'triggerTime', 'name'],
      properties: {
        organizations: { type: 'array', items: { type: 'string', oneOf: [] } },
        applyToElements: { type: 'string', oneOf: [{ const: 'only-main', title: 'Only main' }] },
        triggerTime: { type: 'string' },
        name: { type: 'string' },
      },
    } as unknown as PlaybookComponentConfigSchema;

    it('keeps the required lists and the required strings with options, not free text', () => {
      expect(requiredChoiceFields(schema)).toEqual(['organizations', 'applyToElements']);
      expect(requiredChoiceFields(null)).toEqual([]);
    });

    it('names the required choices left empty', () => {
      expect(missingRequiredChoices(schema, { organizations: [], applyToElements: '' })).toEqual(['organizations', 'applyToElements']);
      expect(missingRequiredChoices(schema, { organizations: ['org'], applyToElements: 'only-main' })).toEqual([]);
      expect(missingRequiredChoices(schema, { organizations: [{ label: 'Org', value: 'org' }], applyToElements: 'only-main' })).toEqual([]);
    });

    it('checks one field on its own value, whatever the other required choices', () => {
      expect(isRequiredChoiceMissing(schema, 'applyToElements', 'only-main')).toBe(false);
      expect(isRequiredChoiceMissing(schema, 'organizations', ['org'])).toBe(false);
      expect(isRequiredChoiceMissing(schema, 'applyToElements', '')).toBe(true);
      expect(isRequiredChoiceMissing(schema, 'organizations', [])).toBe(true);
      expect(isRequiredChoiceMissing(schema, 'triggerTime', '')).toBe(false);
    });
  });

  describe('groupAndSortPlaybookComponents', () => {
    const playbook = (overrides: Partial<PlaybookComponent> & { id: string; name: string }): PlaybookComponent => ({
      description: '',
      icon: '',
      category: 'start_playbook',
      is_entry_point: false,
      is_internal: false,
      configuration_schema: '',
      ports: [],
      ...overrides,
    });
    it('returns empty array for empty input', () => {
      expect(groupAndSortPlaybookComponents([], false)).toEqual([]);
    });

    it('filters by is_entry_point — returns only entry-point playbooks when isEntryPoint=true', () => {
      const playbooks = [
        playbook({ id: 'PLAYBOOK_INTERNAL_MANUAL_TRIGGER', name: 'Manual Trigger', category: 'start_playbook', is_entry_point: true }),
        playbook({ id: 'PLAYBOOK_LOGGER_COMPONENT', name: 'Log data', category: 'transform_and_enrich', is_entry_point: false }),
      ];
      const result = groupAndSortPlaybookComponents(playbooks, true);
      expect(result).toHaveLength(1);
      expect(result[0].category).toBe('start_playbook');
      expect(result[0].items).toHaveLength(1);
      expect(result[0].items[0].id).toBe('PLAYBOOK_INTERNAL_MANUAL_TRIGGER');
    });

    it('filters by is_entry_point — returns only non-entry-point playbooks when isEntryPoint=false', () => {
      const playbooks = [
        playbook({ id: 'PLAYBOOK_INTERNAL_MANUAL_TRIGGER', name: 'Manual Trigger', category: 'start_playbook', is_entry_point: true }),
        playbook({ id: 'PLAYBOOK_LOGGER_COMPONENT', name: 'Log data', category: 'transform_and_enrich', is_entry_point: false }),
      ];
      const result = groupAndSortPlaybookComponents(playbooks, false);
      expect(result).toHaveLength(1);
      expect(result[0].category).toBe('transform_and_enrich');
      expect(result[0].items[0].id).toBe('PLAYBOOK_LOGGER_COMPONENT');
    });

    it('sorts components alphabetically within a group', () => {
      const playbooks = [
        playbook({ id: 'PLAYBOOK_REDUCING_COMPONENT', name: 'Reduce knowledge', category: 'transform_and_enrich', is_entry_point: false }),
        playbook({ id: 'PLAYBOOK_RULE_COMPONENT', name: 'Apply predefined rule', category: 'transform_and_enrich', is_entry_point: false }),
        playbook({ id: 'PLAYBOOK_LOGGER_COMPONENT', name: 'Log data in standard output', category: 'transform_and_enrich', is_entry_point: false }),
      ];
      const result = groupAndSortPlaybookComponents(playbooks, false);
      expect(result[0].items[0].name).toContain('Apply predefined rule');
      expect(result[0].items[1].name).toContain('Log data in standard output');
      expect(result[0].items[2].name).toContain('Reduce knowledge');
    });

    it('respects PLAYBOOK_CATEGORY_ORDER group sequence regardless of input order', () => {
      const playbooks = [
        playbook({ id: 'PLAYBOOK_NOTIFIER_COMPONENT', name: 'Send to notifier', category: 'end_playbook', is_entry_point: false }),
        playbook({ id: 'PLAYBOOK_SHARING_COMPONENT', name: 'Share with organizations', category: 'share_and_access', is_entry_point: false }),
        playbook({ id: 'PLAYBOOK_LOGGER_COMPONENT', name: 'Log data', category: 'transform_and_enrich', is_entry_point: false }),
      ];
      const result = groupAndSortPlaybookComponents(playbooks, false);
      const categories = result.map((g) => g.category);
      expect(categories).toEqual(['transform_and_enrich', 'share_and_access', 'end_playbook']);
    });

    it('omits groups that have no matching components', () => {
      const playbooks = [
        playbook({ id: 'PLAYBOOK_LOGGER_COMPONENT', name: 'Log data', category: 'transform_and_enrich', is_entry_point: false }),
      ];
      const result = groupAndSortPlaybookComponents(playbooks, false);
      expect(result).toHaveLength(1);
      expect(result[0].category).toBe('transform_and_enrich');
    });

    it('handles a single component correctly', () => {
      const playbooks = [
        playbook({ id: 'PLAYBOOK_INGESTION_COMPONENT', name: 'Send for ingestion', category: 'end_playbook', is_entry_point: false }),
      ];
      const result = groupAndSortPlaybookComponents(playbooks, false);
      expect(result).toHaveLength(1);
      expect(result[0].category).toBe('end_playbook');
      expect(result[0].items).toHaveLength(1);
    });
  });

  describe('filterPlaybookComponentGroups', () => {
    const make = (id: string, name: string, description: string, category: PlaybookComponent['category']) => ({
      id, name, description, category, icon: '', is_entry_point: false, is_internal: false, configuration_schema: '', ports: [],
    }) as PlaybookComponent;
    const groups = groupAndSortPlaybookComponents([
      make('LOG', 'Log data in standard output', 'Print bundle in platform logs', 'transform_and_enrich'),
      make('AI', 'Transform with AI agent', 'Send the STIX bundle to an AI agent', 'transform_and_enrich'),
      make('INGEST', 'Send for ingestion', 'Send STIX bundle to knowledge for ingestion', 'end_playbook'),
    ], false);

    it('keeps every group for an empty or blank search', () => {
      expect(filterPlaybookComponentGroups(groups, '')).toBe(groups);
      expect(filterPlaybookComponentGroups(groups, '   ')).toBe(groups);
    });

    it('matches every word in the name or the description, case insensitive, and drops empty groups', () => {
      const result = filterPlaybookComponentGroups(groups, 'STIX ingestion');
      expect(result.map((g) => g.category)).toEqual(['end_playbook']);
      expect(result[0].items.map((c) => c.id)).toEqual(['INGEST']);
      expect(filterPlaybookComponentGroups(groups, 'ai AGENT')[0].items.map((c) => c.id)).toEqual(['AI']);
      expect(filterPlaybookComponentGroups(groups, 'nothing like this')).toEqual([]);
    });

    it('searches the translated texts and ignores accents', () => {
      const translate = (value: string) => (value === 'Log data in standard output' ? 'Journaliser les données' : value);
      expect(filterPlaybookComponentGroups(groups, 'donnees', translate)[0].items.map((c) => c.id)).toEqual(['LOG']);
    });
  });

  describe('computeInitialComponentConfigValues', () => {
    const COMPONENT_A = { id: 'PLAYBOOK_COMPONENT_A', name: 'Component A' } as unknown as PlaybookComponent;
    const COMPONENT_B = { id: 'PLAYBOOK_COMPONENT_B', name: 'Component B' } as unknown as PlaybookComponent;

    const schemaA = {
      type: 'object',
      required: [],
      properties: {
        filters: { type: 'string', $ref: 'Filters', default: '' },
        triggerTime: { type: 'string', $ref: 'Trigger time', default: '08:00:00.000Z' },
      },
    } as unknown as PlaybookComponentConfigSchema;

    const schemaB = {
      type: 'object',
      required: [],
      properties: {
        wrap_in_container: { type: 'boolean', $ref: 'Wrap', default: true },
      },
    } as unknown as PlaybookComponentConfigSchema;

    it('uses schema defaults when there is no existing config', () => {
      const result = computeInitialComponentConfigValues({
        action: 'add',
        currentConfig: null,
        configurationSchema: schemaB,
        nodeData: undefined,
        selectedComponent: COMPONENT_B,
      });

      expect(result.name).toBe('Component B');
      expect(result.description).toBe('');
      expect((result).wrap_in_container).toBe(true);
    });

    it('uses schema defaults when action is replace', () => {
      const oldConfig = { filters: '{"mode":"and","filters":[]}', triggerTime: '10:30:00.000Z' };

      const result = computeInitialComponentConfigValues({
        action: 'replace',
        currentConfig: oldConfig,
        configurationSchema: schemaB,
        nodeData: { name: 'My node', component: COMPONENT_A } as unknown as NodeData,
        selectedComponent: COMPONENT_B,
      });

      // Should use default props of component B
      expect(result.name).toBe('Component B');
      expect(result.description).toBe('');
      expect((result).wrap_in_container).toBe(true);
      // Should not contain props of component A
      expect((result).filters).toBeUndefined();
      expect((result).triggerTime).toBeUndefined();
    });

    it('keeps existing config when action is config (editing same component)', () => {
      const existingConfig = { filters: '{"mode":"and","filters":[{"key":"type"}]}' };

      const result = computeInitialComponentConfigValues({
        action: 'config',
        currentConfig: existingConfig,
        nodeData: { name: 'My node', description: 'desc', component: COMPONENT_A } as unknown as NodeData,
        configurationSchema: schemaA,
        selectedComponent: COMPONENT_A,
      });

      expect(result.name).toBe('My node');
      expect(result.description).toBe('desc');
      expect((result).filters).toBe('{"mode":"and","filters":[{"key":"type"}]}');
    });

    it('does not leak old config properties into new component on replace', () => {
      const oldConfig = {
        filters: '{"mode":"and","filters":[]}',
        newContainer: false,
        actions: [],
        applyToElements: PlaybookBundleElementsToApply.ALL,
        wrap_in_container: false,
      } as unknown as PlaybookConfig;

      const result = computeInitialComponentConfigValues({
        action: 'replace',
        currentConfig: oldConfig,
        nodeData: { name: 'Old node', component: COMPONENT_A } as unknown as NodeData,
        selectedComponent: COMPONENT_B,
        configurationSchema: schemaB,
      });

      // Only props from new schema should be there
      expect((result).wrap_in_container).toBe(true); // default from schema B
      expect((result).triggerTime).toBeUndefined();
      expect((result).newContainer).toBeUndefined();
      expect((result).actions).toBeUndefined();
      expect((result).applyToElements).toBeUndefined();
      expect((result).filters).toBeUndefined();
    });
  });
});
