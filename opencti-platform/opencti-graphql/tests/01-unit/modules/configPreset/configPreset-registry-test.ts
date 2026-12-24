import { beforeEach, describe, expect, it, vi } from 'vitest';

// The Settings entity is read through topEntitiesList (loadEntity), the entity settings and the themes through
// fullEntitiesList, a page of themes through pageEntitiesConnection, a theme through storeLoadById
// The values of an exclusion list are a file of the storage
vi.mock('../../../../src/database/raw-file-storage', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/database/raw-file-storage')>()),
  downloadFile: vi.fn(),
}));
vi.mock('../../../../src/database/middleware-loader', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/database/middleware-loader')>()),
  topEntitiesList: vi.fn(),
  fullEntitiesList: vi.fn(),
  fullRelationsList: vi.fn(),
  fullEntitiesThroughRelationsToList: vi.fn(),
  internalFindByIds: vi.fn(),
  pageEntitiesConnection: vi.fn(),
  storeLoadById: vi.fn(),
  internalFindByIdsMapped: vi.fn(),
}));
// A family of the Enterprise Edition reads its entities through a domain that checks the license: the platform has it here
vi.mock('../../../../src/enterprise-edition/ee', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/enterprise-edition/ee')>()),
  checkEnterpriseEdition: vi.fn(),
}));
// The markings of a group are read from the cache
vi.mock('../../../../src/database/cache', async (importOriginal) => {
  const original = await importOriginal<typeof import('../../../../src/database/cache')>();
  const { ALL_MARKINGS } = await import('./configPreset-markings-fixtures');
  const { mitreConnectorUser } = await import('./configPreset-connectors-fixtures');
  const markings = new Map(ALL_MARKINGS.flatMap((marking) => [[marking.id, marking], [marking.standard_id, marking]]));
  const cached: Record<string, Map<string, unknown>> = { 'Marking-Definition': markings, User: new Map([[mitreConnectorUser.id, mitreConnectorUser]]) };
  return {
    ...original,
    getEntitiesMapFromCache: vi.fn(async (ctx, usr, type) => cached[type] ?? original.getEntitiesMapFromCache(ctx, usr, type)),
  };
});
// The capabilities of a role are read through its relations
vi.mock('../../../../src/modules/user/user-domain', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/modules/user/user-domain')>()),
  roleCapabilities: vi.fn(),
}));
// The activation of the rules is read from the cache
vi.mock('../../../../src/domain/rules', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/domain/rules')>()),
  getRules: vi.fn(),
}));

import { getRules, RULES_DECLARATION } from '../../../../src/domain/rules';
import { fullEntitiesList, fullRelationsList, internalFindByIdsMapped, pageEntitiesConnection, storeLoadById, topEntitiesList } from '../../../../src/database/middleware-loader';
import { Readable } from 'node:stream';
import { downloadFile } from '../../../../src/database/raw-file-storage';
import { PLATFORM_VERSION } from '../../../../src/config/conf';
import { buildRefRelationKey } from '../../../../src/schema/general';
import { TEMPLATE_TASK_RELATION } from '../../../../src/modules/case/case-template/case-template-types';
import { CONFIG_PRESET_FAMILIES, configPresetItemFilePath, exportConfigPresetItem } from '../../../../src/modules/configPreset/configPreset-registry';
import type { AuthContext, AuthUser } from '../../../../src/types/user';
import { builtInTheme, customTheme, otherCustomTheme, THEME_FILE_FIELDS } from './configPreset-themes-fixtures';
import { mockConfigPresetLoaders } from './configPreset-loaders-fixtures';
import { administratorRole, analystRole, ROLE_CAPABILITIES } from './configPreset-roles-fixtures';
import { administratorsGroup, analystsGroup } from './configPreset-groups-fixtures';
import { ALL_MARKINGS, customMarking, papRed, tlpAmber } from './configPreset-markings-fixtures';
import { roleCapabilities } from '../../../../src/modules/user/user-domain';
import { customLabel, otherLabel } from './configPreset-labels-fixtures';
import { dnsExclusionList, retiredExclusionList } from './configPreset-exclusionLists-fixtures';
import { disarmKillChainPhase, killChainPhase, otherKillChainPhase } from './configPreset-killChainPhases-fixtures';
import { customVocabulary, modifiedVocabulary } from './configPreset-vocabularies-fixtures';
import { customStatusTemplate, defaultStatusTemplate } from './configPreset-statusTemplates-fixtures';
import { fraudCaseTemplate, phishingCaseTemplate } from './configPreset-caseTemplates-fixtures';
import { executiveDashboard, socDashboard } from './configPreset-dashboards-fixtures';
import { mitreConnector } from './configPreset-connectors-fixtures';
import { exportConnector } from '../../../../src/modules/connector/connector-export';
import { enrichPlaybook, EXPORTED_PLAYBOOK_DEFINITION, playbookAuthor } from './configPreset-playbooks-fixtures';
import { customEmailTemplate, otherEmailTemplate } from './configPreset-emailTemplates-fixtures';
import { boardDisseminationList, socDisseminationList } from './configPreset-disseminationLists-fixtures';
import { defaultFintelDesign, nightFintelDesign, PNG_LOGO } from './configPreset-fintelDesigns-fixtures';
import { groupingFintelTemplate, reportFintelTemplate } from './configPreset-fintelTemplates-fixtures';
import { FINTEL_DESIGN_LOGO_MAX_SIZE } from '../../../../src/modules/fintelDesign/fintelDesign-logo';
import { incidentForm, reportForm } from './configPreset-formIntakes-fixtures';
import { executiveCustomView, malwareCustomView } from './configPreset-customViews-fixtures';
import { allowListDecayExclusionRule, IP_DECAY_FILTERS, ipDecayRule } from './configPreset-decayRules-fixtures';
import { OIDC_API_TOKEN, OIDC_CLIENT_SECRET, SAML_IDP_CERTIFICATE, SAML_PRIVATE_KEY } from './configPreset-authentications-fixtures';

const context = { source: 'test' } as AuthContext;
const user = { id: 'admin-id', capabilities: [{ name: 'BYPASS' }] } as AuthUser;

// A Settings entity carrying, next to the exportable fields, values that must never be exported
const storedSettings = {
  id: 'settings-id',
  internal_id: 'settings-id',
  entity_type: 'Settings',
  platform_title: 'My platform',
  platform_favicon: 'https://example.com/favicon.ico',
  platform_language: 'fr-fr',
  platform_banner_text: 'Banner',
  platform_banner_level: 'RED',
  platform_login_message: 'Welcome',
  platform_consent_message: 'Consent',
  platform_consent_confirm_text: 'I agree',
  platform_no_access_message: 'No access',
  platform_theme: customTheme.id,
  platform_whitemark: true,
  enterprise_license: '-----BEGIN CERTIFICATE----- secret',
  platform_email: 'admin@example.com',
  otp_mandatory: true,
  cert_auth: { enabled: true },
  local_auth: { enabled: true },
};

const entitySettings = [
  { target_type: 'Malware', platform_hidden_type: true, enforce_reference: true, attributes_configuration: '[]' },
  { target_type: 'Report', platform_hidden_type: false },
  { target_type: 'Channel', platform_hidden_type: true },
];

// The first rule is the only one activated
const [activatedRule, deactivatedRule] = RULES_DECLARATION;
const withRules = () => vi.mocked(getRules).mockResolvedValue(RULES_DECLARATION.map((rule) => ({ ...rule, activated: rule.id === activatedRule.id })));

const findFamily = (id: string) => CONFIG_PRESET_FAMILIES.find((family) => family.id === id)!;
const findItem = async (familyId: string, itemId: string) => (await findFamily(familyId).resolveItems(context, user, [itemId], []))[0];
const resolveAllItems = async () => (await Promise.all(CONFIG_PRESET_FAMILIES.map((family) => family.resolveItems(context, user, null, [])))).flat();
const withSettings = (settings: Record<string, unknown>) => vi.mocked(topEntitiesList).mockResolvedValue([{ ...storedSettings, ...settings }] as never);

describe('Config preset registry', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    withSettings({});
    mockConfigPresetLoaders(entitySettings);
    withRules();
    vi.mocked(internalFindByIdsMapped).mockResolvedValue({ [playbookAuthor.id]: playbookAuthor } as never);
    vi.mocked(roleCapabilities).mockImplementation(async (_ctx, _user, roleId, type = 'has-capability') => {
      return ROLE_CAPABILITIES[roleId][type].map((name) => ({ id: `${name}-id`, name })) as never;
    });
  });

  it('lists the categories of the spec table in registry order, each in its export group', async () => {
    const families = await Promise.all(CONFIG_PRESET_FAMILIES.map(async (family) => ({
      id: family.id,
      label: family.label,
      description: family.description,
      group: family.group.id,
      itemIds: (await family.resolveItems(context, user, null, [])).map((item) => item.id),
    })));
    expect(families).toEqual([
      { id: 'platform', label: 'Platform configuration', description: 'Title, favicon, default theme, language', group: 'platformSettings', itemIds: ['platform'] },
      // The themes by name, without the built-in ones
      {
        id: 'branding',
        label: 'Branding',
        description: 'Themes, colors, logos',
        group: 'platformSettings',
        itemIds: [otherCustomTheme.standard_id, customTheme.standard_id],
      },
      { id: 'messages', label: 'Messages', description: 'Banner, login and consent messages', group: 'platformSettings', itemIds: ['banner', 'login', 'consent', 'noAccess'] },
      { id: 'whitemark', label: 'Remove Filigran logos', description: '', group: 'platformSettings', itemIds: ['whitemark'] },
      { id: 'hiddenEntityTypes', label: 'Hidden entity types', description: 'Entity types hidden in the platform', group: 'dataModel', itemIds: ['hiddenEntityTypes'] },
      // The markings by definition, built-in ones included
      {
        id: 'markings',
        label: 'Markings',
        description: 'Marking definitions, their colors and orders',
        group: 'securityAccess',
        itemIds: [...ALL_MARKINGS]
          .sort((a, b) => a.definition.localeCompare(b.definition))
          .map(({ standard_id }) => standard_id),
      },
      // The roles by name, built-in ones included
      {
        id: 'roles',
        label: 'Roles',
        description: 'Roles and their capabilities',
        group: 'securityAccess',
        itemIds: [administratorRole.standard_id, analystRole.standard_id],
      },
      // The groups by name, built-in ones included
      {
        id: 'groups',
        label: 'Groups',
        description: 'Groups with their roles, markings and confidence level',
        group: 'securityAccess',
        itemIds: [administratorsGroup.standard_id, analystsGroup.standard_id],
      },
      { id: 'policies', label: 'Policies', description: 'Password policy, users visibility and main organization', group: 'securityAccess', itemIds: ['policies'] },
      { id: 'authenticationSettings', label: 'Authentication settings', description: 'Local, client certificate and headers authentications', group: 'securityAccess', itemIds: ['authenticationSettings'] },
      // The authentication providers by name, by their identifier
      {
        id: 'authenticationProviders',
        label: 'Authentications',
        description: 'Single sign-on providers without their credentials, imported disabled',
        group: 'securityAccess',
        itemIds: ['acme-sso', 'legacy'],
      },
      // The email templates by name
      {
        id: 'emailTemplates',
        label: 'Email templates',
        description: 'Email templates and their content',
        group: 'securityAccess',
        itemIds: [otherEmailTemplate.standard_id, customEmailTemplate.standard_id],
      },
      // The dissemination lists by name
      {
        id: 'disseminationLists',
        label: 'Dissemination lists',
        description: 'Dissemination lists and their emails',
        group: 'securityAccess',
        itemIds: [boardDisseminationList.standard_id, socDisseminationList.standard_id],
      },
      // The labels by value
      { id: 'labels', label: 'Labels', description: 'Labels and their colors', group: 'taxonomy', itemIds: [otherLabel.standard_id, customLabel.standard_id] },
      // The exclusion lists by name, in their own group
      {
        id: 'exclusionLists',
        label: 'Exclusion lists',
        description: 'Exclusion lists and their values',
        group: 'customization',
        itemIds: [dnsExclusionList.standard_id, retiredExclusionList.standard_id],
      },
      // By kill chain, then by order in the kill chain
      {
        id: 'killChainPhases',
        label: 'Kill chain phases',
        description: 'Kill chains, their phases and their order',
        group: 'taxonomy',
        itemIds: [disarmKillChainPhase.standard_id, otherKillChainPhase.standard_id, killChainPhase.standard_id],
      },
      // All the categories, by category
      {
        id: 'vocabularies',
        label: 'Vocabularies',
        description: 'Vocabulary categories and their entries',
        group: 'taxonomy',
        itemIds: ['case_severity_ov', 'incident_type_ov', 'integrity_level_ov', 'report_types_ov'],
      },
      // The status templates by name, the ones of the platform included
      {
        id: 'statusTemplates',
        label: 'Status templates',
        description: 'Status templates and their colors',
        group: 'taxonomy',
        itemIds: [customStatusTemplate.standard_id, defaultStatusTemplate.standard_id],
      },
      // The case templates by name
      {
        id: 'caseTemplates',
        label: 'Case templates',
        description: 'Case templates and their tasks',
        group: 'taxonomy',
        itemIds: [fraudCaseTemplate.standard_id, phishingCaseTemplate.standard_id],
      },
      // The dashboards by name, never an investigation
      { id: 'dashboards', label: 'Custom dashboards', description: '', group: 'dashboards', itemIds: [executiveDashboard.standard_id, socDashboard.standard_id] },
      // The customized overview layouts by entity type: none in the fixtures
      { id: 'overviewLayouts', label: 'Overview layouts', description: 'Widgets, order and width of the overview of the entity types', group: 'customization', itemIds: [] },
      // The customized attribute settings by entity type: none in the fixtures
      { id: 'attributes', label: 'Attributes', description: 'Mandatory attributes, default values and scales of the entity types', group: 'customization', itemIds: [] },
      // The custom views of every entity type, by name
      {
        id: 'customViews',
        label: 'Custom views',
        description: 'Custom views of the entity types and their widgets',
        group: 'customization',
        itemIds: [executiveCustomView.standard_id, malwareCustomView.standard_id],
      },
      // The published workflows: none of the entity settings of the fixtures has one
      { id: 'workflows', label: 'Workflows', description: 'Workflows of the entity types, published on import', group: 'customization', itemIds: [] },
      // The shared saved filters: the fixtures have none
      { id: 'savedFilters', label: 'Saved searches', description: 'Saved filters shared with groups, organizations or the whole platform', group: 'customization', itemIds: [] },
      // The custom decay rules by name, never a built-in one, and the decay exclusion rules by name
      { id: 'decayRules', label: 'Decay rules', description: 'Custom decay rules, imported inactive', group: 'customization', itemIds: [ipDecayRule.standard_id] },
      {
        id: 'decayExclusionRules',
        label: 'Decay exclusion rules',
        description: 'Decay exclusion rules, imported inactive',
        group: 'customization',
        itemIds: [allowListDecayExclusionRule.standard_id],
      },
      { id: 'connectors', label: 'Connectors', description: 'Managed connectors and their parameters, without their secrets', group: 'integrations', itemIds: ['mitre'] },
      // The feeds by name; the next feeds of the same name by creation date
      { id: 'rssFeeds', label: 'RSS feeds', description: 'RSS feeds and their parameters, without their state', group: 'integrations', itemIds: ['Security news', 'Security news (1)'] },
      { id: 'csvFeeds', label: 'CSV feeds', description: 'CSV feeds with their mapper, without their credentials', group: 'integrations', itemIds: [] },
      { id: 'jsonFeeds', label: 'JSON feeds', description: 'JSON feeds with their mapper, without their credentials', group: 'integrations', itemIds: [] },
      { id: 'taxiiFeeds', label: 'TAXII feeds', description: 'TAXII feeds and their parameters, without their credentials', group: 'integrations', itemIds: ['Partner/TAXII'] },
      // The form intakes by name
      {
        id: 'formIntakes',
        label: 'Form intakes',
        description: 'Form intakes and their schema',
        group: 'integrations',
        itemIds: [incidentForm.standard_id, reportForm.standard_id],
      },
      // The playbooks by name; the next playbooks of the same name by creation date
      {
        id: 'playbooks',
        label: 'Playbooks',
        description: 'Playbook definitions, created stopped',
        group: 'automationRules',
        itemIds: ['Enrich reports', 'Enrich reports (1)', 'Triage/Phishing'],
      },
      // Every rule the platform declares, by its id
      {
        id: 'ruleEngine',
        label: 'Rule engine',
        description: 'Activation of the inference rules',
        group: 'automationRules',
        itemIds: RULES_DECLARATION.map(({ id }) => id),
      },
      // The fintel designs by name
      {
        id: 'fintelDesigns',
        label: 'Fintel designs',
        description: 'Fintel designs, their colors and logos',
        group: 'customization',
        itemIds: [defaultFintelDesign.standard_id, nightFintelDesign.standard_id],
      },
      // The fintel templates of every entity type, by name
      {
        id: 'fintelTemplates',
        label: 'Fintel templates',
        description: 'Fintel templates of the entity types and their widgets',
        group: 'customization',
        itemIds: [reportFintelTemplate.standard_id, groupingFintelTemplate.standard_id],
      },
    ]);
  });

  it('marks as requiring the Enterprise Edition the families of an Enterprise Edition setting only', () => {
    expect(CONFIG_PRESET_FAMILIES.filter((family) => family.requiresEnterpriseEdition).map((family) => family.id)).toEqual(['whitemark', 'authenticationProviders', 'emailTemplates', 'disseminationLists', 'connectors', 'playbooks', 'fintelDesigns', 'fintelTemplates']);
  });

  it('translates the static labels only, never a theme name, a label value, an exclusion list name, a phase name, a vocabulary entry, a status template, a case template or a fintel design name', async () => {
    const items = await resolveAllItems();
    expect(items.map((item) => [item.label, item.translatable])).toEqual([
      ['Platform configuration', true],
      ['Customer ACME', false],
      ['SOC night', false],
      ['Banner', true],
      ['Login message', true],
      ['Consent message', true],
      ['No access message', true],
      ['Remove Filigran logos', true],
      ['Hidden entity types', true],
      ['INTERNAL:SOC', false],
      ['PAP:RED', false],
      ['TLP:AMBER', false],
      ['Administrator', false],
      ['Analyst', false],
      ['Administrators', false],
      ['Analysts', false],
      ['Policies', true],
      ['Authentication settings', true],
      ['Acme SSO', false],
      ['Legacy SAML', false],
      ['Built-In Template For Onboarding', false],
      ['Welcome analyst', false],
      ['Executive board', false],
      ['SOC analysts', false],
      ['APT', false],
      ['tlp:amber', false],
      ['Public DNS resolvers', false],
      ['Retired partners', false],
      ['disarm: plan-strategy', false],
      ['mitre-attack: initial-access', false],
      ['mitre-attack: execution', false],
      ['case_severity_ov', false],
      ['incident_type_ov', false],
      ['integrity_level_ov', false],
      ['report_types_ov', false],
      ['Escalated', false],
      ['IN_PROGRESS', false],
      ['Fraud investigation', false],
      ['Phishing triage', false],
      ['Executive summary', false],
      ['SOC overview', false],
      ['Executive overview (Report)', false],
      ['Malware triage (Malware)', false],
      ['IP short lifetime', false],
      ['Allow-listed indicators', false],
      ['MITRE', false],
      ['Security news', false],
      ['Security news', false],
      ['Partner/TAXII', false],
      ['Incident intake', false],
      ['Report intake', false],
      ['Enrich reports', false],
      ['Enrich reports', false],
      ['Triage/Phishing', false],
      ...RULES_DECLARATION.map(({ name }) => [name, true]),
      ['Filigran report', false],
      ['Night briefing', false],
      ['Executive Summary (Report)', false],
      ['Incident brief (Grouping)', false],
    ]);
  });

  it('writes one distinct JSON file per item, in the folder of its category, a theme, a label, an exclusion list, a phase, a status template, a case template or a form intake by its standard id, a vocabulary category by its name', async () => {
    const paths = (await Promise.all(CONFIG_PRESET_FAMILIES.map(async (family) => {
      const items = await family.resolveItems(context, user, null, []);
      return items.map((item) => configPresetItemFilePath(family, item));
    }))).flat();
    expect(paths).toEqual([
      'platform_settings/platform.json',
      `platform_settings/branding/${otherCustomTheme.standard_id}.json`,
      `platform_settings/branding/${customTheme.standard_id}.json`,
      'platform_settings/messages/banner.json',
      'platform_settings/messages/login.json',
      'platform_settings/messages/consent.json',
      'platform_settings/messages/noAccess.json',
      'platform_settings/whitemark.json',
      'data_model/hidden_entity_types.json',
      `security_access/markings/${customMarking.standard_id}.json`,
      `security_access/markings/${papRed.standard_id}.json`,
      `security_access/markings/${tlpAmber.standard_id}.json`,
      `security_access/roles/${administratorRole.standard_id}.json`,
      `security_access/roles/${analystRole.standard_id}.json`,
      `security_access/groups/${administratorsGroup.standard_id}.json`,
      `security_access/groups/${analystsGroup.standard_id}.json`,
      'security_access/policies.json',
      'security_access/authenticationSettings.json',
      'security_access/authentications/acme-sso.json',
      'security_access/authentications/legacy.json',
      `security_access/email_templates/${otherEmailTemplate.standard_id}.json`,
      `security_access/email_templates/${customEmailTemplate.standard_id}.json`,
      `security_access/dissemination_lists/${boardDisseminationList.standard_id}.json`,
      `security_access/dissemination_lists/${socDisseminationList.standard_id}.json`,
      `taxonomy/labels/${otherLabel.standard_id}.json`,
      `taxonomy/labels/${customLabel.standard_id}.json`,
      `customization/exclusion_lists/${dnsExclusionList.standard_id}.json`,
      `customization/exclusion_lists/${retiredExclusionList.standard_id}.json`,
      `taxonomy/kill_chain_phases/${disarmKillChainPhase.standard_id}.json`,
      `taxonomy/kill_chain_phases/${otherKillChainPhase.standard_id}.json`,
      `taxonomy/kill_chain_phases/${killChainPhase.standard_id}.json`,
      'taxonomy/vocabularies/case_severity_ov.json',
      'taxonomy/vocabularies/incident_type_ov.json',
      'taxonomy/vocabularies/integrity_level_ov.json',
      'taxonomy/vocabularies/report_types_ov.json',
      `taxonomy/status_templates/${customStatusTemplate.standard_id}.json`,
      `taxonomy/status_templates/${defaultStatusTemplate.standard_id}.json`,
      `taxonomy/case_templates/${fraudCaseTemplate.standard_id}.json`,
      `taxonomy/case_templates/${phishingCaseTemplate.standard_id}.json`,
      `dashboards/${executiveDashboard.standard_id}.json`,
      `dashboards/${socDashboard.standard_id}.json`,
      `customization/custom_views/${executiveCustomView.standard_id}.json`,
      `customization/custom_views/${malwareCustomView.standard_id}.json`,
      `customization/decay_rules/decay_rules/${ipDecayRule.standard_id}.json`,
      `customization/decay_rules/decay_exclusion_rules/${allowListDecayExclusionRule.standard_id}.json`,
      'integrations/connectors/mitre.json',
      'integrations/rss_feeds/Security news.json',
      'integrations/rss_feeds/Security news (1).json',
      'integrations/taxii_feeds/Partner_TAXII.json',
      `integrations/form_intakes/${incidentForm.standard_id}.json`,
      `integrations/form_intakes/${reportForm.standard_id}.json`,
      'automation_rules/playbooks/Enrich reports.json',
      'automation_rules/playbooks/Enrich reports (1).json',
      'automation_rules/playbooks/Triage_Phishing.json',
      ...RULES_DECLARATION.map(({ id }) => `automation_rules/rule_engine/${id}.json`),
      `customization/fintel_designs/${defaultFintelDesign.standard_id}.json`,
      `customization/fintel_designs/${nightFintelDesign.standard_id}.json`,
      `customization/fintel_templates/${reportFintelTemplate.standard_id}.json`,
      `customization/fintel_templates/${groupingFintelTemplate.standard_id}.json`,
    ]);
    expect(new Set(paths).size).toBe(paths.length);
  });

  it('uses the file name of the item when it has one', async () => {
    const family = findFamily('platform');
    const item = await findItem('platform', 'platform');
    expect(configPresetItemFilePath(family, { ...item, fileName: 'custom-name.json' })).toBe('platform_settings/custom-name.json');
  });

  describe('authentications', () => {
    const settings = findFamily('authenticationSettings');
    const providers = findFamily('authenticationProviders');
    const pageIds = async (args: Parameters<typeof providers.listItems>[2]) => (await providers.listItems(context, user, args)).edges.map(({ node }) => node.id);
    const exportProvider = async (id: string) => exportConfigPresetItem(context, user, providers, await findItem('authenticationProviders', id));
    const exportSettings = async () => exportConfigPresetItem(context, user, settings, await findItem('authenticationSettings', 'authenticationSettings'));
    const emptyOrganizations = {
      default_organizations: [],
      organizations_expr: [],
      organizations_splitter: null,
      organizations_mapping: [],
      auto_create_organizations: false,
    };

    it('exports into the Security & Access folders, the providers with the Enterprise Edition only', () => {
      expect(settings.directory).toBe('security_access');
      expect(providers.directory).toBe('security_access/authentications');
      expect(settings.requiresEnterpriseEdition).toBeFalsy();
      expect(providers.requiresEnterpriseEdition).toBe(true);
      expect(providers.importModes).toEqual(['OVERWRITE', 'COPY']);
    });

    it('exports an OpenID Connect provider without its secrets, which are asked at import', async () => {
      const file = await exportProvider('acme-sso');
      expect(file).toEqual({
        openCTI_version: PLATFORM_VERSION,
        type: 'securityAccess.authenticationProviders',
        id: 'acme-sso',
        configuration: {
          name: 'Acme SSO',
          description: 'Single sign-on of Acme',
          type: 'OIDC',
          enabled: true,
          button_label_override: null,
          identifier_override: null,
          configuration: {
            issuer: 'https://sso.acme.com',
            client_id: 'opencti',
            scopes: ['openid', 'email'],
            audience: null,
            callback_url: 'https://opencti.acme.com/auth/acme-sso/callback',
            logout_remote: false,
            logout_callback_url: null,
            use_proxy: false,
            user_info_mapping: { email_expr: 'user_info.email', name_expr: 'user_info.name', firstname_expr: null, lastname_expr: null },
            groups_mapping: {
              default_groups: [],
              groups_expr: ['tokens.id_token.groups'],
              group_splitter: null,
              groups_mapping: [{ provider: 'soc-admins', platform: 'Administrators' }],
              auto_create_groups: false,
              prevent_default_groups: false,
              extend_platform_groups: false,
            },
            organizations_mapping: emptyOrganizations,
            extra_conf: [{ type: 'String', key: 'api_token', value: '' }, { type: 'String', key: 'prompt', value: 'login' }],
          },
          required_at_import: ['client_secret', 'extra_conf:api_token'],
        },
      });
      const json = JSON.stringify(file);
      expect(json).not.toContain(OIDC_CLIENT_SECRET);
      expect(json).not.toContain(OIDC_API_TOKEN);
      expect(json).not.toMatch(/_encrypted|creator-secret-id|created_at|acme-provider-id|authenticationprovider--/);
    });

    it('exports a SAML provider without its certificate nor its private key', async () => {
      const file = await exportProvider('legacy');
      expect(file).toEqual({
        openCTI_version: PLATFORM_VERSION,
        type: 'securityAccess.authenticationProviders',
        id: 'legacy',
        configuration: {
          name: 'Legacy SAML',
          description: null,
          type: 'SAML',
          enabled: false,
          button_label_override: null,
          identifier_override: 'legacy',
          configuration: {
            issuer: 'opencti',
            entry_point: 'https://idp.acme.com/sso',
            callback_url: null,
            logout_remote: false,
            want_assertions_signed: true,
            want_authn_response_signed: true,
            sso_binding_type: null,
            force_reauthentication: null,
            identifier_format: null,
            signature_algorithm: null,
            digest_algorithm: null,
            authn_context: null,
            disable_requested_authn_context: null,
            disable_request_acs_url: null,
            skip_request_compression: null,
            user_info_mapping: { email_expr: 'mail', name_expr: 'cn', firstname_expr: null, lastname_expr: null },
            groups_mapping: {
              default_groups: [],
              groups_expr: [],
              group_splitter: null,
              groups_mapping: [],
              auto_create_groups: false,
              prevent_default_groups: false,
              extend_platform_groups: false,
            },
            organizations_mapping: emptyOrganizations,
            extra_conf: [],
          },
          required_at_import: ['idp_certificate', 'private_key'],
        },
      });
      const json = JSON.stringify(file);
      expect(json).not.toContain(SAML_PRIVATE_KEY);
      expect(json).not.toContain('BEGIN CERTIFICATE');
      expect(json).not.toMatch(/_encrypted|creator-secret-id|created_at|legacy-provider-id|authenticationprovider--/);
    });

    it('names the file of a provider by its identifier, and tells whether it is enabled and which groups it needs', async () => {
      const items = await providers.resolveItems(context, user, null, []);
      expect(items.map((item) => [item.fileName, item.isEnabled, item.dependsOn])).toEqual([
        ['acme-sso.json', true, [{ type: 'groups', id: administratorsGroup.standard_id }]],
        ['legacy.json', false, []],
      ]);
    });

    it('applies search, ids and excluded ids to the providers', async () => {
      expect(await pageIds({ search: 'LEGACY' })).toEqual(['legacy']);
      expect(await pageIds({ ids: ['acme-sso'] })).toEqual(['acme-sso']);
      expect(await pageIds({ excludedIds: ['acme-sso'] })).toEqual(['legacy']);
      expect(await pageIds({ ids: [] })).toEqual([]);
    });

    it('exports the login methods of the settings, with the lockout of the local authentication', async () => {
      withSettings({
        local_auth: { enabled: true },
        local_auth_lockout_enabled: true,
        local_auth_lockout_max_attempts: 5,
        cert_auth: { enabled: true, button_label_override: 'Certificate', groups_mapping: { default_groups: ['Administrators'] } },
        headers_auth: { enabled: false, logout_uri: 'https://sso.acme.com/logout', headers_audit: ['x-user'] },
      });
      const file = await exportSettings();
      expect(file).toMatchObject({ type: 'securityAccess.authenticationSettings', id: 'authenticationSettings' });
      expect(file.configuration).toMatchObject({
        local_auth: { enabled: true, local_auth_lockout_enabled: true, local_auth_lockout_max_attempts: 5, local_auth_lockout_admin_max_attempts: 3 },
        cert_auth: { enabled: true, description: null, button_label_override: 'Certificate', groups_mapping: { default_groups: ['Administrators'] } },
        headers_auth: { enabled: false, logout_uri: 'https://sso.acme.com/logout', headers_audit: ['x-user'] },
      });
      expect((await findItem('authenticationSettings', 'authenticationSettings')).dependsOn).toEqual([{ type: 'groups', id: administratorsGroup.standard_id }]);
    });

    it('exports null for the client certificate and headers authentications the platform does not have', async () => {
      withSettings({ cert_auth: undefined, headers_auth: undefined });
      expect((await exportSettings()).configuration).toMatchObject({ cert_auth: null, headers_auth: null });
    });
  });

  describe('dashboards', () => {
    it('exports what the dashboard is, never an internal id nor who can open it, not even everyone', async () => {
      const family = findFamily('dashboards');
      const soc = await exportConfigPresetItem(context, user, family, await findItem('dashboards', socDashboard.standard_id));
      expect(soc).toEqual({
        openCTI_version: PLATFORM_VERSION,
        type: 'dashboards.dashboards',
        id: socDashboard.standard_id,
        configuration: { name: 'SOC overview', description: 'What the SOC watches', tags: ['soc'], refresh_interval: 300 },
      });
      const executive = await exportConfigPresetItem(context, user, family, await findItem('dashboards', executiveDashboard.standard_id));
      // Shared with everyone on the platform, as the file export of a dashboard: the bundle does not say it.
      // The description, the tags and the refresh interval are written empty, so that an overwrite can clear them
      expect(executive.configuration).toEqual({ name: 'Executive summary', description: '', tags: [], refresh_interval: 0 });
      expect(JSON.stringify([soc, executive])).not.toMatch(/creator-secret-id|created_at|dashboard-id/);
    });

    it('lists the dashboards only, an investigation is a workspace that is not exported', async () => {
      const family = findFamily('dashboards');
      expect((await family.resolveItems(context, user, null, [])).map(({ label }) => label)).toEqual(['Executive summary', 'SOC overview']);
      expect((await family.resolveItems(context, user, null, [executiveDashboard.standard_id])).map(({ label }) => label)).toEqual(['SOC overview']);
      expect(await family.resolveItems(context, user, [], [])).toEqual([]);
      const page = await family.listItems(context, user, { first: 10, search: 'incident' });
      expect(page.edges).toEqual([]);
    });
  });

  describe('platform configuration', () => {
    it('exports the allowlisted platform fields and the custom default theme it depends on', async () => {
      const item = await findItem('platform', 'platform');
      expect(item.dependsOn).toEqual([{ type: 'branding', id: customTheme.standard_id }]);
      expect(await exportConfigPresetItem(context, user, findFamily('platform'), item)).toEqual({
        openCTI_version: PLATFORM_VERSION,
        type: 'platformSettings.platform',
        id: 'platform',
        configuration: {
          platform_title: 'My platform',
          platform_favicon: 'https://example.com/favicon.ico',
          platform_language: 'fr-fr',
          default_theme: { standard_id: customTheme.standard_id, name: 'SOC night' },
        },
      });
    });

    it('references the default theme the dependency was computed with, even if the default changes afterwards', async () => {
      const [item] = await findFamily('platform').resolveItems(context, user, ['platform'], []);
      expect(item.dependsOn).toEqual([{ type: 'branding', id: customTheme.standard_id }]);
      withSettings({ platform_theme: otherCustomTheme.id });
      expect((await item.exporter(context, user)).default_theme).toEqual({ standard_id: customTheme.standard_id, name: 'SOC night' });
    });

    it('references a built-in default theme without depending on it', async () => {
      withSettings({ platform_theme: builtInTheme.id });
      const item = await findItem('platform', 'platform');
      expect(item.dependsOn).toEqual([]);
      expect((await item.exporter(context, user)).default_theme).toEqual({ standard_id: builtInTheme.standard_id, name: 'Filigran Dark' });
    });

    it('exports missing fields as null, no default theme included, to keep a stable file shape', async () => {
      for (const platformTheme of [undefined, 'deleted-theme-id']) {
        vi.mocked(topEntitiesList).mockResolvedValue([{ id: 'settings-id', platform_title: 'Only title', platform_theme: platformTheme }] as never);
        const item = await findItem('platform', 'platform');
        expect(item.dependsOn).toEqual([]);
        expect(await item.exporter(context, user)).toEqual({ platform_title: 'Only title', platform_favicon: null, platform_language: null, default_theme: null });
      }
    });
  });

  describe('connectors', () => {
    const connectors = findFamily('connectors');

    it('exports a managed connector without its secrets, its runtime variables nor its state, and lists the secrets it needs', async () => {
      const file = await exportConfigPresetItem(context, user, connectors, await findItem('connectors', 'mitre'));
      expect(file).toMatchObject({ type: 'integrations.connectors', id: 'mitre' });
      expect(file.configuration).toEqual({
        name: 'MITRE',
        catalog_id: 'filigran-catalog',
        manager_contract_image: 'opencti/connector-mitre',
        confidence_level: 75,
        manager_contract_configuration: [{ key: 'MITRE_INTERVAL', value: '7' }],
        required_at_import: ['MITRE_API_KEY'],
      });
      expect(JSON.stringify(file)).not.toMatch(/encrypted-secret|runtime-token|last_run|started|mitre-user-id|mitre-connector-id/);
    });

    it('never exports a secret only known by its name, nor a parameter its contract does not have', async () => {
      const manager_contract_configuration = [
        ...mitreConnector.manager_contract_configuration,
        { key: 'MITRE_PROXY_TOKEN', value: 'plain-proxy-token' },
        { key: 'MITRE_REMOVED_PARAMETER', value: 'removed-value' },
      ];
      const configuration = await exportConnector(context, { ...mitreConnector, manager_contract_configuration } as never);
      expect(configuration.manager_contract_configuration).toEqual([{ key: 'MITRE_INTERVAL', value: '7' }]);
      expect(configuration.required_at_import).toEqual(['MITRE_API_KEY', 'MITRE_PROXY_TOKEN']);
      expect(JSON.stringify(configuration)).not.toMatch(/plain-proxy-token|removed-value/);
    });

    it('lists the managed connectors only, by name', async () => {
      const ids = async (args: Parameters<typeof connectors.listItems>[2]) => (await connectors.listItems(context, user, args)).edges.map(({ node }) => node.id);
      expect(await ids({})).toEqual(['mitre']);
      expect(await ids({ excludedIds: ['mitre'] })).toEqual([]);
      expect(await ids({ ids: ['external'] })).toEqual([]);
    });
  });

  describe('feeds', () => {
    const rssFeeds = findFamily('rssFeeds');
    const taxiiFeeds = findFamily('taxiiFeeds');

    it('exports an RSS feed by name, with its markings by standard id and the confidence of its user, without its user nor its state', async () => {
      const item = await findItem('rssFeeds', 'Security news');
      expect(item.dependsOn).toEqual([{ type: 'markings', id: customMarking.standard_id }]);
      const file = await exportConfigPresetItem(context, user, rssFeeds, item);
      expect(file).toMatchObject({ type: 'integrations.rssFeeds', id: 'Security news' });
      expect(file.configuration).toEqual({
        name: 'Security news',
        description: 'Daily news',
        scheduling_period: 'PT1H',
        uri: 'https://news.example.com/rss',
        ssl_verify: null,
        confidence_level: 75,
        report_types: ['threat-report'],
        markings: [{ standard_id: customMarking.standard_id, definition_type: customMarking.definition_type, definition: customMarking.definition }],
        author: null,
      });
      expect(JSON.stringify(file)).not.toMatch(/mitre-user-id|current_state_date|2026-03-01|ingestion_running|security-news-id/);
    });

    it('exports the next feed of the same name as a copy, by creation date', async () => {
      const file = await exportConfigPresetItem(context, user, rssFeeds, await findItem('rssFeeds', 'Security news (1)'));
      expect(file.configuration).toMatchObject({ name: 'Security news', uri: 'https://other-news.example.com/rss' });
    });

    it('exports a TAXII feed with its authentication type, never its credentials nor its cursor', async () => {
      const item = await findItem('taxiiFeeds', 'Partner/TAXII');
      expect(item.fileName).toEqual('Partner_TAXII.json');
      const file = await exportConfigPresetItem(context, user, taxiiFeeds, item);
      expect(file.configuration).toMatchObject({ name: 'Partner/TAXII', authentication_type: 'basic', version: 'v21', collection: 'collection-id' });
      expect(JSON.stringify(file)).not.toMatch(/encrypted-credentials|authentication_value|cursor/);
    });

    it('lists the feeds by name, searched on their name', async () => {
      const ids = async (args: Parameters<typeof rssFeeds.listItems>[2]) => (await rssFeeds.listItems(context, user, args)).edges.map(({ node }) => node.id);
      expect(await ids({})).toEqual(['Security news', 'Security news (1)']);
      expect(await ids({ first: 1 })).toEqual(['Security news']);
      expect(await ids({ first: 1, after: 'Security news' })).toEqual(['Security news (1)']);
      expect(await ids({ excludedIds: ['Security news'] })).toEqual(['Security news (1)']);
      expect(await ids({ search: 'other' })).toEqual([]);
    });
  });

  describe('whitemark', () => {
    it('exports the whitemark setting alone', async () => {
      const family = findFamily('whitemark');
      const item = await findItem('whitemark', 'whitemark');
      expect(await exportConfigPresetItem(context, user, family, item)).toEqual({
        openCTI_version: PLATFORM_VERSION,
        type: 'platformSettings.whitemark',
        id: 'whitemark',
        configuration: { platform_whitemark: true },
      });
    });

    it.each([[true, true], [false, false], [undefined, null], [null, null]])('lists the whitemark %s as enabled: %s, a setting that is not set being neither', async (platformWhitemark, isEnabled) => {
      withSettings({ platform_whitemark: platformWhitemark });
      expect((await findItem('whitemark', 'whitemark')).isEnabled).toBe(isEnabled);
    });

    it('exports a whitemark that is not set as null, to keep a stable file shape', async () => {
      withSettings({ platform_whitemark: undefined });
      expect(await (await findItem('whitemark', 'whitemark')).exporter(context, user)).toEqual({ platform_whitemark: null });
    });
  });

  describe('playbooks', () => {
    it('exports the definition as it is, its users referenced by standard id, never its running state', async () => {
      const exported = await exportConfigPresetItem(context, user, findFamily('playbooks'), await findItem('playbooks', 'Enrich reports'));
      expect(exported).toEqual({
        openCTI_version: PLATFORM_VERSION,
        type: 'automationRules.playbooks',
        id: 'Enrich reports',
        configuration: {
          name: 'Enrich reports',
          description: enrichPlaybook.description,
          playbook_start: 'node-start',
          playbook_definition: EXPORTED_PLAYBOOK_DEFINITION,
        },
      });
      expect(internalFindByIdsMapped).toHaveBeenCalledWith(context, expect.anything(), [playbookAuthor.id], { type: 'User', baseData: true });
    });

    it('keeps a user the platform does not find as it is', async () => {
      vi.mocked(internalFindByIdsMapped).mockResolvedValueOnce({} as never);
      const exported = await exportConfigPresetItem(context, user, findFamily('playbooks'), await findItem('playbooks', 'Enrich reports'));
      expect(exported.configuration.playbook_definition).toEqual(enrichPlaybook.playbook_definition);
    });

    it('lists every playbook of a name, however many share it', async () => {
      const homonyms = Array.from({ length: 105 }, (_, index) => ({ ...enrichPlaybook, id: `homonym-${index}`, internal_id: `homonym-${index}`, created_at: `2026-01-01T00:00:${String(index).padStart(3, '0')}Z` }));
      vi.mocked(fullEntitiesList).mockResolvedValueOnce(homonyms as never);
      const items = await findFamily('playbooks').resolveItems(context, user, null, []);
      expect(items).toHaveLength(105);
      expect(new Set(items.map(({ id }) => id)).size).toBe(105);
      expect(items.map(({ id }) => id)).toContain('Enrich reports (104)');
    });

    it('searches the playbooks by name', async () => {
      const page = await findFamily('playbooks').listItems(context, user, { first: 10, search: 'triage' });
      expect(page.edges.map(({ node }) => node.id)).toEqual(['Triage/Phishing']);
    });
  });

  describe('rule engine', () => {
    it('exports the activation of a rule alone, under the id of the rule', async () => {
      const family = findFamily('ruleEngine');
      expect(await exportConfigPresetItem(context, user, family, await findItem('ruleEngine', activatedRule.id))).toEqual({
        openCTI_version: PLATFORM_VERSION,
        type: 'automationRules.ruleEngine',
        id: activatedRule.id,
        configuration: { active: true },
      });
      expect((await exportConfigPresetItem(context, user, family, await findItem('ruleEngine', deactivatedRule.id))).configuration).toEqual({ active: false });
    });

    it('lists each rule as enabled or not, as the platform runs it', async () => {
      expect((await findItem('ruleEngine', activatedRule.id)).isEnabled).toBe(true);
      expect((await findItem('ruleEngine', deactivatedRule.id)).isEnabled).toBe(false);
    });
  });

  describe('messages', () => {
    it('exports each message with its allowlisted fields only', async () => {
      const family = findFamily('messages');
      const files = await Promise.all((await family.resolveItems(context, user, null, [])).map((item) => exportConfigPresetItem(context, user, family, item)));
      expect(files.map(({ type, id, configuration }) => ({ type, id, configuration }))).toEqual([
        { type: 'platformSettings.messages', id: 'banner', configuration: { platform_banner_text: 'Banner', platform_banner_level: 'RED' } },
        { type: 'platformSettings.messages', id: 'login', configuration: { platform_login_message: 'Welcome' } },
        { type: 'platformSettings.messages', id: 'consent', configuration: { platform_consent_message: 'Consent', platform_consent_confirm_text: 'I agree' } },
        { type: 'platformSettings.messages', id: 'noAccess', configuration: { platform_no_access_message: 'No access' } },
      ]);
    });

    it('neither lists nor exports a message that is not set, and keeps the ones that are', async () => {
      withSettings({ platform_banner_text: '', platform_banner_level: null, platform_no_access_message: null, platform_consent_message: null, platform_consent_confirm_text: null });
      const messages = findFamily('messages');
      expect((await messages.resolveItems(context, user, null, [])).map((item) => item.id)).toEqual(['login']);
      const page = await messages.listItems(context, user, { first: 10 });
      expect(page.edges.map(({ node }) => node.id)).toEqual(['login']);
      expect(page.pageInfo.globalCount).toBe(1);
      expect(await messages.resolveItems(context, user, ['banner'], [])).toEqual([]);
    });

    it('does not count a level or a confirm text alone as a message', async () => {
      withSettings({ platform_login_message: null, platform_banner_text: null, platform_banner_level: 'GREEN', platform_consent_message: null, platform_consent_confirm_text: 'I agree', platform_no_access_message: '' });
      const messages = findFamily('messages');
      expect(await messages.resolveItems(context, user, null, [])).toEqual([]);
      expect((await messages.listItems(context, user, { first: 10 })).edges).toEqual([]);
      // The qualifier is exported with its message
      withSettings({ platform_banner_text: 'Maintenance', platform_banner_level: 'GREEN' });
      const [banner] = await messages.resolveItems(context, user, ['banner'], []);
      expect(await banner.exporter(context, user)).toEqual({ platform_banner_text: 'Maintenance', platform_banner_level: 'GREEN' });
    });

    it('pages the messages with the cursor of the last one', async () => {
      withSettings({ platform_banner_text: 'b', platform_login_message: 'l', platform_consent_message: 'c', platform_no_access_message: 'n' });
      const messages = findFamily('messages');
      const first = await messages.listItems(context, user, { first: 3 });
      expect(first.edges.map(({ node }) => node.id)).toEqual(['banner', 'login', 'consent']);
      expect(first.pageInfo).toMatchObject({ hasNextPage: true, endCursor: 'consent', globalCount: 4 });
      const next = await messages.listItems(context, user, { first: 3, after: first.pageInfo.endCursor });
      expect(next.edges.map(({ node }) => node.id)).toEqual(['noAccess']);
      expect(next.pageInfo).toMatchObject({ hasNextPage: false, globalCount: 4 });
    });

    it('has no item when no message is set', async () => {
      withSettings({
        platform_banner_text: null,
        platform_banner_level: null,
        platform_login_message: '',
        platform_consent_message: null,
        platform_consent_confirm_text: null,
        platform_no_access_message: null,
      });
      const page = await findFamily('messages').listItems(context, user, { first: 10 });
      expect(page.edges).toEqual([]);
      expect(page.pageInfo.globalCount).toBe(0);
    });
  });

  it('exports the sorted list of hidden entity types only', async () => {
    const file = await exportConfigPresetItem(context, user, findFamily('hiddenEntityTypes'), await findItem('hiddenEntityTypes', 'hiddenEntityTypes'));
    expect(file).toMatchObject({ type: 'dataModel.hiddenEntityTypes', id: 'hiddenEntityTypes' });
    expect(file.configuration).toEqual({ hidden_entity_types: ['Channel', 'Malware'] });
  });

  describe('email templates', () => {
    const emailTemplates = findFamily('emailTemplates');
    const pageIds = async (args: Parameters<typeof emailTemplates.listItems>[2]) => (await emailTemplates.listItems(context, user, args)).edges.map(({ node }) => node.id);

    it('requires the Enterprise Edition and exports into the Security & Access folder', () => {
      expect(emailTemplates.requiresEnterpriseEdition).toBe(true);
      expect(emailTemplates.directory).toBe('security_access/email_templates');
      expect(emailTemplates.importModes).toEqual(['OVERWRITE', 'COPY']);
    });

    it('exports an email template in the import format only, with its standard id', async () => {
      const file = await exportConfigPresetItem(context, user, emailTemplates, await findItem('emailTemplates', customEmailTemplate.standard_id));
      expect(file).toEqual({
        openCTI_version: PLATFORM_VERSION,
        type: 'securityAccess.emailTemplates',
        id: customEmailTemplate.standard_id,
        configuration: {
          name: 'Welcome analyst',
          description: 'Onboarding message for new analysts',
          email_object: 'Welcome to OpenCTI',
          sender_email: 'CTI team',
          template_body: '<p>Hello $user.firstname</p>',
        },
      });
      expect(JSON.stringify(file)).not.toMatch(/creator-secret-id|created_at|custom-email-template-id/);
    });

    it('exports an empty description for a template that has none, so the import clears the one of the target', async () => {
      vi.mocked(fullEntitiesList).mockResolvedValueOnce([{ ...customEmailTemplate, description: null }] as never);
      const file = await exportConfigPresetItem(context, user, emailTemplates, await findItem('emailTemplates', customEmailTemplate.standard_id));
      expect(file.configuration).toHaveProperty('description', '');
    });

    it('opens the first page with the email templates by name, and counts them', async () => {
      const page = await emailTemplates.listItems(context, user, { first: 1 });
      expect(pageEntitiesConnection).toHaveBeenCalledWith(context, user, ['EmailTemplate'], {
        first: 1,
        after: undefined,
        search: undefined,
        orderBy: 'name',
        orderMode: 'asc',
        filters: { mode: 'and', filters: [], filterGroups: [] },
      });
      expect(page.edges.map(({ node }) => [node.id, node.label, node.translatable])).toEqual([[otherEmailTemplate.standard_id, 'Built-In Template For Onboarding', false]]);
      expect(page.pageInfo).toMatchObject({ hasNextPage: true, endCursor: page.edges[0].cursor, globalCount: 2 });
    });

    it('applies search, ids and excluded ids to the email templates', async () => {
      expect(await pageIds({ search: 'welcome' })).toEqual([customEmailTemplate.standard_id]);
      expect(await pageIds({ ids: [otherEmailTemplate.standard_id] })).toEqual([otherEmailTemplate.standard_id]);
      expect(await pageIds({ excludedIds: [otherEmailTemplate.standard_id] })).toEqual([customEmailTemplate.standard_id]);
      vi.mocked(pageEntitiesConnection).mockClear();
      // No ids: no query, whose empty filter would match every template
      expect(await pageIds({ ids: [] })).toEqual([]);
      expect(pageEntitiesConnection).not.toHaveBeenCalled();
    });

    it('resolves the email templates to export, with the same rules as the listing', async () => {
      const ids = async (selected: string[] | null, excluded: string[]) => (await emailTemplates.resolveItems(context, user, selected, excluded)).map((item) => item.id);
      expect(await ids(null, [])).toEqual([otherEmailTemplate.standard_id, customEmailTemplate.standard_id]);
      expect(await ids(null, [otherEmailTemplate.standard_id])).toEqual([customEmailTemplate.standard_id]);
      expect(await ids([customEmailTemplate.standard_id], [])).toEqual([customEmailTemplate.standard_id]);
      vi.mocked(fullEntitiesList).mockClear();
      expect(await ids([], [])).toEqual([]);
      expect(fullEntitiesList).not.toHaveBeenCalled();
    });
  });

  describe('decay rules and decay exclusion rules', () => {
    const decayRules = findFamily('decayRules');
    const decayExclusionRules = findFamily('decayExclusionRules');

    it('are two families of the customization group, in one folder, behind CONFIG_PRESET_V2, that add a copy by default', () => {
      [decayRules, decayExclusionRules].forEach((family) => {
        expect(family.group.id).toBe('customization');
        expect(family.importModes).toEqual(['OVERWRITE', 'COPY']);
        expect(family.defaultImportMode).toBe('COPY');
        expect(family.featureFlag).toBe('CONFIG_PRESET_V2');
        expect(family.requiresEnterpriseEdition).toBeUndefined();
      });
      expect(decayRules.directory).toBe('customization/decay_rules/decay_rules');
      expect(decayExclusionRules.directory).toBe('customization/decay_rules/decay_exclusion_rules');
    });

    it('exports a custom decay rule in the import format only, without its state', async () => {
      const file = await exportConfigPresetItem(context, user, decayRules, await findItem('decayRules', ipDecayRule.standard_id));
      expect(file).toEqual({
        openCTI_version: PLATFORM_VERSION,
        type: 'customization.decayRules',
        id: ipDecayRule.standard_id,
        configuration: {
          name: 'IP short lifetime',
          description: 'Fraud IPs live a few days',
          order: 5,
          decay_lifetime: 30,
          decay_pound: 0.5,
          decay_points: [60, 40],
          decay_revoke_score: 20,
          decay_filters: IP_DECAY_FILTERS,
        },
      });
      expect(JSON.stringify(file)).not.toMatch(/creator-secret-id|created_at|ip-decay-rule-id|"active"|built_in/);
    });

    it('exports a decay exclusion rule in the import format only, without its state', async () => {
      const file = await exportConfigPresetItem(context, user, decayExclusionRules, await findItem('decayExclusionRules', allowListDecayExclusionRule.standard_id));
      expect(file).toEqual({
        openCTI_version: PLATFORM_VERSION,
        type: 'customization.decayExclusionRules',
        id: allowListDecayExclusionRule.standard_id,
        configuration: {
          name: 'Allow-listed indicators',
          description: 'Never decay the allow-listed indicators',
          decay_exclusion_filters: IP_DECAY_FILTERS,
        },
      });
      expect(JSON.stringify(file)).not.toMatch(/"active"/);
    });

    it('exports no filters for a rule without, and an empty description for a rule that has none', async () => {
      vi.mocked(fullEntitiesList).mockResolvedValueOnce([{ ...ipDecayRule, description: null, decay_filters: null }] as never);
      const file = await exportConfigPresetItem(context, user, decayRules, await findItem('decayRules', ipDecayRule.standard_id));
      expect(file.configuration).toMatchObject({ description: '', decay_filters: null });
    });

    it('never lists nor resolves a built-in decay rule', async () => {
      const page = await decayRules.listItems(context, user, { first: 10 });
      expect(page.edges.map(({ node }) => node.id)).toEqual([ipDecayRule.standard_id]);
      expect(vi.mocked(pageEntitiesConnection).mock.lastCall?.[3]).toMatchObject({
        filters: { filters: [{ key: ['built_in'], values: ['true'], operator: 'not_eq' }] },
      });
      expect((await decayRules.resolveItems(context, user, null, [])).map(({ id }) => id)).toEqual([ipDecayRule.standard_id]);
      vi.mocked(fullEntitiesList).mockClear();
      expect(await decayRules.resolveItems(context, user, [], [])).toEqual([]);
      expect(fullEntitiesList).not.toHaveBeenCalled();
    });
  });

  describe('dissemination lists', () => {
    const disseminationLists = findFamily('disseminationLists');
    const pageIds = async (args: Parameters<typeof disseminationLists.listItems>[2]) => (await disseminationLists.listItems(context, user, args)).edges.map(({ node }) => node.id);

    it('requires the Enterprise Edition and exports into the Security & Access folder', () => {
      expect(disseminationLists.requiresEnterpriseEdition).toBe(true);
      expect(disseminationLists.directory).toBe('security_access/dissemination_lists');
      expect(disseminationLists.importModes).toEqual(['OVERWRITE', 'COPY']);
    });

    it('exports a dissemination list in the import format only, with its standard id', async () => {
      const file = await exportConfigPresetItem(context, user, disseminationLists, await findItem('disseminationLists', socDisseminationList.standard_id));
      expect(file).toEqual({
        openCTI_version: PLATFORM_VERSION,
        type: 'securityAccess.disseminationLists',
        id: socDisseminationList.standard_id,
        configuration: {
          name: 'SOC analysts',
          description: 'Analysts of the security operations center',
          emails: ['analyst.one@example.com', 'analyst.two@example.com'],
        },
      });
      expect(JSON.stringify(file)).not.toMatch(/creator-secret-id|created_at|soc-dissemination-list-id/);
    });

    it('exports an empty description for a list that has none, so the import clears the one of the target', async () => {
      vi.mocked(fullEntitiesList).mockResolvedValueOnce([{ ...socDisseminationList, description: null }] as never);
      const file = await exportConfigPresetItem(context, user, disseminationLists, await findItem('disseminationLists', socDisseminationList.standard_id));
      expect(file.configuration).toHaveProperty('description', '');
    });

    it('opens the first page with the dissemination lists by name, and counts them', async () => {
      const page = await disseminationLists.listItems(context, user, { first: 1 });
      expect(pageEntitiesConnection).toHaveBeenCalledWith(context, user, ['DisseminationList'], {
        first: 1,
        after: undefined,
        search: undefined,
        orderBy: 'name',
        orderMode: 'asc',
        filters: { mode: 'and', filters: [], filterGroups: [] },
      });
      expect(page.edges.map(({ node }) => [node.id, node.label, node.translatable])).toEqual([[boardDisseminationList.standard_id, 'Executive board', false]]);
      expect(page.pageInfo).toMatchObject({ hasNextPage: true, endCursor: page.edges[0].cursor, globalCount: 2 });
    });

    it('applies search, ids and excluded ids to the dissemination lists', async () => {
      expect(await pageIds({ search: 'soc' })).toEqual([socDisseminationList.standard_id]);
      expect(await pageIds({ ids: [boardDisseminationList.standard_id] })).toEqual([boardDisseminationList.standard_id]);
      expect(await pageIds({ excludedIds: [boardDisseminationList.standard_id] })).toEqual([socDisseminationList.standard_id]);
      vi.mocked(pageEntitiesConnection).mockClear();
      // No ids: no query, whose empty filter would match every list
      expect(await pageIds({ ids: [] })).toEqual([]);
      expect(pageEntitiesConnection).not.toHaveBeenCalled();
    });

    it('resolves the dissemination lists to export, with the same rules as the listing', async () => {
      const ids = async (selected: string[] | null, excluded: string[]) => (await disseminationLists.resolveItems(context, user, selected, excluded)).map((item) => item.id);
      expect(await ids(null, [])).toEqual([boardDisseminationList.standard_id, socDisseminationList.standard_id]);
      expect(await ids(null, [boardDisseminationList.standard_id])).toEqual([socDisseminationList.standard_id]);
      expect(await ids([socDisseminationList.standard_id], [])).toEqual([socDisseminationList.standard_id]);
      vi.mocked(fullEntitiesList).mockClear();
      expect(await ids([], [])).toEqual([]);
      expect(fullEntitiesList).not.toHaveBeenCalled();
    });
  });

  describe('form intakes', () => {
    const formIntakes = findFamily('formIntakes');
    const pageIds = async (args: Parameters<typeof formIntakes.listItems>[2]) => (await formIntakes.listItems(context, user, args)).edges.map(({ node }) => node.id);

    it('is exported into the Integrations folder and offers to overwrite a form or to add a copy of it', () => {
      expect(formIntakes.directory).toBe('integrations/form_intakes');
      expect(formIntakes.importModes).toEqual(['OVERWRITE', 'COPY']);
    });

    it('lists the state of the form, and exports the import format only, with the standard id of the form', async () => {
      expect((await findItem('formIntakes', incidentForm.standard_id)).isEnabled).toBe(true);
      expect((await findItem('formIntakes', reportForm.standard_id)).isEnabled).toBe(false);
      const file = await exportConfigPresetItem(context, user, formIntakes, await findItem('formIntakes', incidentForm.standard_id));
      expect(file).toMatchObject({
        type: 'integrations.formIntakes',
        id: incidentForm.standard_id,
        configuration: { name: 'Incident intake', description: 'Reports an incident', active: true },
      });
      expect(typeof (file.configuration as { form_schema: unknown }).form_schema).toBe('object');
      expect(JSON.stringify(file)).not.toMatch(/creator|created_at|internal_id/);
    });

    it('applies ids and excluded ids to the form intakes, and lists none for an empty list of ids', async () => {
      expect(await pageIds({ ids: [reportForm.standard_id] })).toEqual([reportForm.standard_id]);
      expect(await pageIds({ excludedIds: [reportForm.standard_id] })).toEqual([incidentForm.standard_id]);
      vi.mocked(pageEntitiesConnection).mockClear();
      // No ids: no query, whose empty filter would match every form
      expect(await pageIds({ ids: [] })).toEqual([]);
      expect(pageEntitiesConnection).not.toHaveBeenCalled();
    });

    it('resolves the form intakes to export, with the same rules as the listing', async () => {
      const ids = async (selected: string[] | null, excluded: string[]) => (await formIntakes.resolveItems(context, user, selected, excluded)).map((item) => item.id);
      expect(await ids(null, [reportForm.standard_id])).toEqual([incidentForm.standard_id]);
      expect(await ids([reportForm.standard_id], [])).toEqual([reportForm.standard_id]);
      vi.mocked(fullEntitiesList).mockClear();
      expect(await ids([], [])).toEqual([]);
      expect(fullEntitiesList).not.toHaveBeenCalled();
    });
  });

  describe('labels', () => {
    const labels = findFamily('labels');
    const pageIds = async (args: Parameters<typeof labels.listItems>[2]) => (await labels.listItems(context, user, args)).edges.map(({ node }) => node.id);

    it('exports a label in the label import format only: its value and its color', async () => {
      const file = await exportConfigPresetItem(context, user, labels, await findItem('labels', customLabel.standard_id));
      expect(file).toEqual({
        openCTI_version: PLATFORM_VERSION,
        type: 'taxonomy.labels',
        id: customLabel.standard_id,
        configuration: { value: 'tlp:amber', color: '#ffc107' },
      });
      expect(JSON.stringify(file)).not.toMatch(/creator-secret-id|created_at|custom-label-id/);
    });

    it('leaves a missing color out, so the import gives the label its own', async () => {
      vi.mocked(fullEntitiesList).mockResolvedValueOnce([{ ...customLabel, color: null }] as never);
      const file = await exportConfigPresetItem(context, user, labels, await findItem('labels', customLabel.standard_id));
      expect(file.configuration).toEqual({ value: 'tlp:amber' });
    });

    it('opens the first page with the labels by value, and counts them', async () => {
      const page = await labels.listItems(context, user, { first: 1 });
      expect(pageEntitiesConnection).toHaveBeenCalledWith(context, user, ['Label'], {
        first: 1,
        after: undefined,
        search: undefined,
        orderBy: 'value',
        orderMode: 'asc',
        filters: { mode: 'and', filters: [], filterGroups: [] },
      });
      expect(page.edges.map(({ node }) => [node.id, node.label, node.translatable])).toEqual([[otherLabel.standard_id, 'APT', false]]);
      expect(page.pageInfo).toMatchObject({ hasNextPage: true, endCursor: page.edges[0].cursor, globalCount: 2 });
      const all = await labels.listItems(context, user, { first: 10 });
      expect(all.pageInfo).toMatchObject({ hasNextPage: false, globalCount: 2 });
    });

    it('applies search, ids and excluded ids to the labels', async () => {
      expect(await pageIds({ search: 'tlp' })).toEqual([customLabel.standard_id]);
      expect(await pageIds({ ids: [otherLabel.standard_id] })).toEqual([otherLabel.standard_id]);
      expect(await pageIds({ excludedIds: [otherLabel.standard_id] })).toEqual([customLabel.standard_id]);
      vi.mocked(pageEntitiesConnection).mockClear();
      // No ids: no label query, whose empty filter would match every label
      expect(await pageIds({ ids: [] })).toEqual([]);
      expect(pageEntitiesConnection).not.toHaveBeenCalled();
    });

    it('resolves the labels to export, with the same rules as the listing', async () => {
      const ids = async (selected: string[] | null, excluded: string[]) => (await labels.resolveItems(context, user, selected, excluded)).map((item) => item.id);
      expect(await ids(null, [])).toEqual([otherLabel.standard_id, customLabel.standard_id]);
      expect(await ids(null, [otherLabel.standard_id])).toEqual([customLabel.standard_id]);
      expect(await ids([customLabel.standard_id], [])).toEqual([customLabel.standard_id]);
      vi.mocked(fullEntitiesList).mockClear();
      expect(await ids([], [])).toEqual([]);
      expect(fullEntitiesList).not.toHaveBeenCalled();
    });
  });

  describe('exclusion lists', () => {
    const lists = findFamily('exclusionLists');
    const pageIds = async (args: Parameters<typeof lists.listItems>[2]) => (await lists.listItems(context, user, args)).edges.map(({ node }) => node.id);

    it('exports an exclusion list in the import format only, and points to its values file next to it', async () => {
      const file = await exportConfigPresetItem(context, user, lists, await findItem('exclusionLists', dnsExclusionList.standard_id));
      expect(file).toEqual({
        openCTI_version: PLATFORM_VERSION,
        type: 'customization.exclusionLists',
        id: dnsExclusionList.standard_id,
        configuration: { name: 'Public DNS resolvers', description: 'Well-known resolvers', enabled: true, exclusion_list_entity_types: ['IPv4-Addr'] },
        attachment: `customization/exclusion_lists/${dnsExclusionList.standard_id}.txt`,
      });
      expect(JSON.stringify(file)).not.toMatch(/creator-secret-id|created_at|dns-exclusion-list-id|exclusionLists\/|values_count|file_size/);
    });

    it('exports a disabled list without description with its state and its types', async () => {
      const file = await exportConfigPresetItem(context, user, lists, await findItem('exclusionLists', retiredExclusionList.standard_id));
      expect(file.configuration).toEqual({ name: 'Retired partners', enabled: false, exclusion_list_entity_types: ['Domain-Name', 'Hostname'] });
    });

    it('reads the values of a list byte for byte from the storage, by the file of the list', async () => {
      const bytes = Buffer.from('8.8.8.8\r\n1.1.1.1\n\u00e9\n');
      vi.mocked(downloadFile).mockResolvedValue(Readable.from([bytes.subarray(0, 5), bytes.subarray(5)]) as never);
      const item = await findItem('exclusionLists', dnsExclusionList.standard_id);
      expect(item.attachment?.name).toBe(`${dnsExclusionList.standard_id}.txt`);
      expect(await item.attachment!.read(context, user)).toEqual(bytes);
      expect(downloadFile).toHaveBeenCalledWith(dnsExclusionList.file_id);
    });

    it('refuses to export a list whose file is missing from the storage, instead of exporting it without its values', async () => {
      vi.mocked(downloadFile).mockResolvedValue(null);
      const item = await findItem('exclusionLists', dnsExclusionList.standard_id);
      await expect(item.attachment!.read(context, user)).rejects.toThrow('The file of the values of an exclusion list is missing from the storage');
    });

    it('opens the first page with the exclusion lists by name, and counts them', async () => {
      const page = await lists.listItems(context, user, { first: 1 });
      expect(pageEntitiesConnection).toHaveBeenCalledWith(context, user, ['ExclusionList'], {
        first: 1,
        after: undefined,
        search: undefined,
        orderBy: 'name',
        orderMode: 'asc',
        filters: { mode: 'and', filters: [], filterGroups: [] },
      });
      expect(page.edges.map(({ node }) => [node.id, node.label, node.translatable])).toEqual([[dnsExclusionList.standard_id, 'Public DNS resolvers', false]]);
      expect(page.pageInfo).toMatchObject({ hasNextPage: true, endCursor: page.edges[0].cursor, globalCount: 2 });
    });

    it('applies search, ids and excluded ids to the exclusion lists', async () => {
      expect(await pageIds({ search: 'retired' })).toEqual([retiredExclusionList.standard_id]);
      expect(await pageIds({ ids: [dnsExclusionList.standard_id] })).toEqual([dnsExclusionList.standard_id]);
      expect(await pageIds({ excludedIds: [dnsExclusionList.standard_id] })).toEqual([retiredExclusionList.standard_id]);
      vi.mocked(pageEntitiesConnection).mockClear();
      // No ids: no query, whose empty filter would match every list
      expect(await pageIds({ ids: [] })).toEqual([]);
      expect(pageEntitiesConnection).not.toHaveBeenCalled();
    });

    it('resolves the exclusion lists to export, with the same rules as the listing', async () => {
      const ids = async (selected: string[] | null, excluded: string[]) => (await lists.resolveItems(context, user, selected, excluded)).map((item) => item.id);
      expect(await ids(null, [])).toEqual([dnsExclusionList.standard_id, retiredExclusionList.standard_id]);
      expect(await ids(null, [dnsExclusionList.standard_id])).toEqual([retiredExclusionList.standard_id]);
      vi.mocked(fullEntitiesList).mockClear();
      expect(await ids([], [])).toEqual([]);
      expect(fullEntitiesList).not.toHaveBeenCalled();
    });
  });

  describe('kill chain phases', () => {
    const phases = findFamily('killChainPhases');
    const pageIds = async (args: Parameters<typeof phases.listItems>[2]) => (await phases.listItems(context, user, args)).edges.map(({ node }) => node.id);

    it('exports a phase in the phase import format only: its names and its order', async () => {
      const file = await exportConfigPresetItem(context, user, phases, await findItem('killChainPhases', killChainPhase.standard_id));
      expect(file).toEqual({
        openCTI_version: PLATFORM_VERSION,
        type: 'taxonomy.killChainPhases',
        id: killChainPhase.standard_id,
        configuration: { kill_chain_name: 'mitre-attack', phase_name: 'execution', x_opencti_order: 2 },
      });
      expect(JSON.stringify(file)).not.toMatch(/creator-secret-id|created_at|phase-id"/);
    });

    it('exports an order of 0, which is an order, and leaves a missing one out', async () => {
      const [first] = await phases.resolveItems(context, user, [disarmKillChainPhase.standard_id], []);
      expect(await first.exporter(context, user)).toEqual({ kill_chain_name: 'disarm', phase_name: 'plan-strategy', x_opencti_order: 0 });
      vi.mocked(fullEntitiesList).mockResolvedValueOnce([{ ...killChainPhase, x_opencti_order: null }] as never);
      const [second] = await phases.resolveItems(context, user, [killChainPhase.standard_id], []);
      expect(await second.exporter(context, user)).toEqual({ kill_chain_name: 'mitre-attack', phase_name: 'execution' });
    });

    it('opens the first page with the phases by kill chain then by order, and counts them', async () => {
      const page = await phases.listItems(context, user, { first: 2 });
      expect(pageEntitiesConnection).toHaveBeenCalledWith(context, user, ['Kill-Chain-Phase'], {
        first: 2,
        after: undefined,
        search: undefined,
        orderBy: ['kill_chain_name', 'x_opencti_order'],
        orderMode: 'asc',
        filters: { mode: 'and', filters: [], filterGroups: [] },
      });
      expect(page.edges.map(({ node }) => [node.id, node.label, node.translatable])).toEqual([
        [disarmKillChainPhase.standard_id, 'disarm: plan-strategy', false],
        [otherKillChainPhase.standard_id, 'mitre-attack: initial-access', false],
      ]);
      expect(page.pageInfo).toMatchObject({ hasNextPage: true, endCursor: page.edges[1].cursor, globalCount: 3 });
    });

    it('applies search, ids and excluded ids to the phases', async () => {
      expect(await pageIds({ search: 'execution' })).toEqual([killChainPhase.standard_id]);
      expect(await pageIds({ ids: [otherKillChainPhase.standard_id] })).toEqual([otherKillChainPhase.standard_id]);
      expect(await pageIds({ excludedIds: [disarmKillChainPhase.standard_id, killChainPhase.standard_id] })).toEqual([otherKillChainPhase.standard_id]);
      vi.mocked(pageEntitiesConnection).mockClear();
      // No ids: no phase query, whose empty filter would match every phase
      expect(await pageIds({ ids: [] })).toEqual([]);
      expect(pageEntitiesConnection).not.toHaveBeenCalled();
    });

    it('resolves the phases to export, with the same rules as the listing', async () => {
      const ids = async (selected: string[] | null, excluded: string[]) => (await phases.resolveItems(context, user, selected, excluded)).map((item) => item.id);
      expect(await ids(null, [])).toEqual([disarmKillChainPhase.standard_id, otherKillChainPhase.standard_id, killChainPhase.standard_id]);
      expect(await ids(null, [disarmKillChainPhase.standard_id])).toEqual([otherKillChainPhase.standard_id, killChainPhase.standard_id]);
      vi.mocked(fullEntitiesList).mockClear();
      expect(await ids([], [])).toEqual([]);
      expect(fullEntitiesList).not.toHaveBeenCalled();
    });
  });

  describe('vocabularies', () => {
    const vocabularies = findFamily('vocabularies');
    const pageIds = async (args: Parameters<typeof vocabularies.listItems>[2]) => (await vocabularies.listItems(context, user, args)).edges.map(({ node }) => node.id);

    it('exports a category with all its entries, in the vocabulary import format only', async () => {
      const file = await exportConfigPresetItem(context, user, vocabularies, await findItem('vocabularies', 'report_types_ov'));
      // The entry of the platform nobody modified (threat-report) is in it, the category of the entries is the one of the file
      expect(file).toEqual({
        openCTI_version: PLATFORM_VERSION,
        type: 'taxonomy.vocabularies',
        id: 'report_types_ov',
        configuration: {
          category: 'report_types_ov',
          entries: [
            { name: 'threat-report', description: '', aliases: [], order: 0 },
            { name: 'fimi-report', description: 'Foreign information manipulation', aliases: ['fimi'], order: 5 },
          ],
        },
      });
      expect(JSON.stringify(file)).not.toMatch(/creator-secret-id|created_at|builtIn|custom-vocabulary-id|vocabulary--/);
    });

    it('exports an entry of the platform that was modified, with its values', async () => {
      const [category] = await vocabularies.resolveItems(context, user, ['integrity_level_ov'], []);
      expect(await category.exporter(context, user)).toEqual({
        category: 'integrity_level_ov',
        entries: [{ name: 'high', description: 'Our own description of a high integrity', aliases: ['elevated'], order: 3 }],
      });
    });

    it('exports an empty description, no aliases and an order of 0, which are values, and leaves a missing one out', async () => {
      const [category] = await vocabularies.resolveItems(context, user, ['case_severity_ov'], []);
      expect(await category.exporter(context, user)).toEqual({ category: 'case_severity_ov', entries: [{ name: 'sev-x', description: '', aliases: [], order: 0 }] });
      vi.mocked(fullEntitiesList).mockResolvedValueOnce([{ ...customVocabulary, description: null, order: undefined }] as never);
      const [missing] = await vocabularies.resolveItems(context, user, ['report_types_ov'], []);
      expect(await missing.exporter(context, user)).toEqual({ category: 'report_types_ov', entries: [{ name: 'fimi-report', aliases: ['fimi'] }] });
    });

    it('lists all the categories, by name, and counts them', async () => {
      const page = await vocabularies.listItems(context, user, { first: 2 });
      expect(fullEntitiesList).toHaveBeenCalledWith(context, user, ['Vocabulary'], { orderBy: ['category', 'order', 'name'], orderMode: 'asc' });
      expect(page.edges.map(({ node }) => [node.id, node.label, node.translatable])).toEqual([
        ['case_severity_ov', 'case_severity_ov', false],
        ['incident_type_ov', 'incident_type_ov', false],
      ]);
      // The category of the entry nobody modified (incident_type_ov) is listed and counted like the others
      expect(page.pageInfo).toMatchObject({ hasNextPage: true, endCursor: 'incident_type_ov', globalCount: 4 });
      const next = await vocabularies.listItems(context, user, { first: 2, after: page.pageInfo.endCursor });
      expect(next.edges.map(({ node }) => node.id)).toEqual(['integrity_level_ov', 'report_types_ov']);
      expect(next.pageInfo).toMatchObject({ hasNextPage: false, globalCount: 4 });
    });

    it('lists a category once, whatever its number of entries', async () => {
      vi.mocked(fullEntitiesList).mockResolvedValueOnce([modifiedVocabulary, customVocabulary, { ...customVocabulary, name: 'second-custom' }] as never);
      expect(await pageIds({})).toEqual(['integrity_level_ov', 'report_types_ov']);
    });

    it('applies search, ids and excluded ids to the categories', async () => {
      expect(await pageIds({ search: 'REPORT' })).toEqual(['report_types_ov']);
      expect(await pageIds({ search: 'integrity' })).toEqual(['integrity_level_ov']);
      // A category without entry is not an item, even when it is asked for
      expect(await pageIds({ ids: ['incident_type_ov', 'report_types_ov', 'opinion_ov'] })).toEqual(['incident_type_ov', 'report_types_ov']);
      expect(await pageIds({ excludedIds: ['report_types_ov', 'case_severity_ov'] })).toEqual(['incident_type_ov', 'integrity_level_ov']);
      expect(await pageIds({ ids: [] })).toEqual([]);
    });

    it('resolves the categories to export, with the same rules as the listing', async () => {
      const ids = async (selected: string[] | null, excluded: string[]) => (await vocabularies.resolveItems(context, user, selected, excluded)).map((item) => item.id);
      expect(await ids(null, [])).toEqual(['case_severity_ov', 'incident_type_ov', 'integrity_level_ov', 'report_types_ov']);
      expect(await ids(null, ['integrity_level_ov'])).toEqual(['case_severity_ov', 'incident_type_ov', 'report_types_ov']);
      expect(await ids(['report_types_ov', 'incident_type_ov', 'opinion_ov'], [])).toEqual(['incident_type_ov', 'report_types_ov']);
      expect(await ids([], [])).toEqual([]);
    });
  });

  describe('status templates', () => {
    const templates = findFamily('statusTemplates');
    const pageIds = async (args: Parameters<typeof templates.listItems>[2]) => (await templates.listItems(context, user, args)).edges.map(({ node }) => node.id);

    it('exports a status template in the import format only: its name and its color', async () => {
      const file = await exportConfigPresetItem(context, user, templates, await findItem('statusTemplates', customStatusTemplate.standard_id));
      expect(file).toEqual({
        openCTI_version: PLATFORM_VERSION,
        type: 'taxonomy.statusTemplates',
        id: customStatusTemplate.standard_id,
        configuration: { name: 'Escalated', color: '#e91e63' },
      });
      expect(JSON.stringify(file)).not.toMatch(/creator-secret-id|created_at|escalated-template-id/);
    });

    it('opens the first page with the status templates by name, the ones of the platform included, and counts them', async () => {
      const page = await templates.listItems(context, user, { first: 1 });
      expect(pageEntitiesConnection).toHaveBeenCalledWith(context, user, ['StatusTemplate'], {
        first: 1,
        after: undefined,
        search: undefined,
        orderBy: 'name',
        orderMode: 'asc',
        filters: { mode: 'and', filters: [], filterGroups: [] },
      });
      expect(page.edges.map(({ node }) => [node.id, node.label, node.translatable])).toEqual([[customStatusTemplate.standard_id, 'Escalated', false]]);
      expect(page.pageInfo).toMatchObject({ hasNextPage: true, endCursor: page.edges[0].cursor, globalCount: 2 });
    });

    it('applies search, ids and excluded ids to the status templates', async () => {
      expect(await pageIds({ search: 'progress' })).toEqual([defaultStatusTemplate.standard_id]);
      expect(await pageIds({ ids: [customStatusTemplate.standard_id] })).toEqual([customStatusTemplate.standard_id]);
      expect(await pageIds({ excludedIds: [customStatusTemplate.standard_id] })).toEqual([defaultStatusTemplate.standard_id]);
      vi.mocked(pageEntitiesConnection).mockClear();
      // No ids: no query, whose empty filter would match every template
      expect(await pageIds({ ids: [] })).toEqual([]);
      expect(pageEntitiesConnection).not.toHaveBeenCalled();
    });

    it('resolves the status templates to export, with the same rules as the listing', async () => {
      const ids = async (selected: string[] | null, excluded: string[]) => (await templates.resolveItems(context, user, selected, excluded)).map((item) => item.id);
      expect(await ids(null, [])).toEqual([customStatusTemplate.standard_id, defaultStatusTemplate.standard_id]);
      expect(await ids(null, [customStatusTemplate.standard_id])).toEqual([defaultStatusTemplate.standard_id]);
      vi.mocked(fullEntitiesList).mockClear();
      expect(await ids([], [])).toEqual([]);
      expect(fullEntitiesList).not.toHaveBeenCalled();
    });
  });

  describe('case templates', () => {
    const templates = findFamily('caseTemplates');
    const pageIds = async (args: Parameters<typeof templates.listItems>[2]) => (await templates.listItems(context, user, args)).edges.map(({ node }) => node.id);

    it('exports a case template with its tasks by name, in the import format only, and takes its random id as the id of the item', async () => {
      const file = await exportConfigPresetItem(context, user, templates, await findItem('caseTemplates', phishingCaseTemplate.standard_id));
      expect(file).toEqual({
        openCTI_version: PLATFORM_VERSION,
        type: 'taxonomy.caseTemplates',
        id: phishingCaseTemplate.standard_id,
        configuration: {
          name: 'Phishing triage',
          description: 'Triage of a phishing report',
          // By name, and a task without description has none
          tasks: [{ name: 'Block sender', description: 'Block the sender domain' }, { name: 'Notify users' }],
        },
      });
      expect(JSON.stringify(file)).not.toMatch(/creator-secret-id|created_at|case-template-id|task-id|task-template--/);
    });

    it('exports a case template without description and without task as a name and an empty list of tasks', async () => {
      const file = await exportConfigPresetItem(context, user, templates, await findItem('caseTemplates', fraudCaseTemplate.standard_id));
      expect(file.configuration).toEqual({ name: 'Fraud investigation', tasks: [] });
    });

    it('reads the tasks of the template the way the platform reads them to create the tasks of a case', async () => {
      await exportConfigPresetItem(context, user, templates, await findItem('caseTemplates', phishingCaseTemplate.standard_id));
      expect(fullEntitiesList).toHaveBeenCalledWith(context, user, ['Task-Template'], {
        filters: { mode: 'and', filters: [{ key: [buildRefRelationKey(TEMPLATE_TASK_RELATION)], values: [phishingCaseTemplate.id] }], filterGroups: [] },
      });
    });

    it('opens the first page with the case templates by name, and counts them', async () => {
      const page = await templates.listItems(context, user, { first: 1 });
      expect(pageEntitiesConnection).toHaveBeenCalledWith(context, user, ['Case-Template'], {
        first: 1,
        after: undefined,
        search: undefined,
        orderBy: 'name',
        orderMode: 'asc',
        filters: { mode: 'and', filters: [], filterGroups: [] },
      });
      expect(page.edges.map(({ node }) => [node.id, node.label, node.translatable])).toEqual([[fraudCaseTemplate.standard_id, 'Fraud investigation', false]]);
      expect(page.pageInfo).toMatchObject({ hasNextPage: true, endCursor: page.edges[0].cursor, globalCount: 2 });
    });

    it('applies search, ids and excluded ids to the case templates', async () => {
      expect(await pageIds({ search: 'phishing' })).toEqual([phishingCaseTemplate.standard_id]);
      expect(await pageIds({ ids: [fraudCaseTemplate.standard_id] })).toEqual([fraudCaseTemplate.standard_id]);
      expect(await pageIds({ excludedIds: [fraudCaseTemplate.standard_id] })).toEqual([phishingCaseTemplate.standard_id]);
      vi.mocked(pageEntitiesConnection).mockClear();
      // No ids: no query, whose empty filter would match every template
      expect(await pageIds({ ids: [] })).toEqual([]);
      expect(pageEntitiesConnection).not.toHaveBeenCalled();
    });

    it('resolves the case templates to export, with the same rules as the listing', async () => {
      const ids = async (selected: string[] | null, excluded: string[]) => (await templates.resolveItems(context, user, selected, excluded)).map((item) => item.id);
      expect(await ids(null, [])).toEqual([fraudCaseTemplate.standard_id, phishingCaseTemplate.standard_id]);
      expect(await ids(null, [fraudCaseTemplate.standard_id])).toEqual([phishingCaseTemplate.standard_id]);
      vi.mocked(fullEntitiesList).mockClear();
      expect(await ids([], [])).toEqual([]);
      expect(fullEntitiesList).not.toHaveBeenCalled();
    });
  });

  describe('custom views', () => {
    const views = findFamily('customViews');

    it('exports a view in the import format only, without whether it is enabled or the default of its entity type', async () => {
      const item = await findItem('customViews', executiveCustomView.standard_id);
      const file = await exportConfigPresetItem(context, user, views, item);
      expect(file).toEqual({
        openCTI_version: PLATFORM_VERSION,
        type: 'customization.customViews',
        id: executiveCustomView.standard_id,
        configuration: {
          name: 'Executive overview',
          target_entity_type: 'Report',
          description: 'The view of the executives',
          manifest: executiveCustomView.manifest,
        },
      });
      expect(JSON.stringify(file)).not.toMatch(/creator-secret-id|created_at|executive-custom-view-id|"enabled"|"default"|"slug"/);
    });

    it('exports a view without description nor manifest with an empty description, so that an overwrite clears it, and no manifest', async () => {
      const item = await findItem('customViews', malwareCustomView.standard_id);
      const file = await exportConfigPresetItem(context, user, views, item);
      expect(file.configuration).toEqual({ name: 'Malware triage', target_entity_type: 'Malware', description: '' });
    });

    it('lists the views by name, with their entity type in the label, and finds them by standard id', async () => {
      const page = await views.listItems(context, user, { first: 10 });
      expect(page.edges.map(({ node }) => [node.id, node.label, node.translatable])).toEqual([
        [executiveCustomView.standard_id, 'Executive overview (Report)', false],
        [malwareCustomView.standard_id, 'Malware triage (Malware)', false],
      ]);
      const ids = async (selected: string[] | null, excluded: string[]) => (await views.resolveItems(context, user, selected, excluded)).map((item) => item.id);
      expect(await ids(null, [])).toEqual([executiveCustomView.standard_id, malwareCustomView.standard_id]);
      expect(await ids(null, [executiveCustomView.standard_id])).toEqual([malwareCustomView.standard_id]);
      vi.mocked(fullEntitiesList).mockClear();
      vi.mocked(pageEntitiesConnection).mockClear();
      // No ids: no query, whose empty filter would match every view
      expect(await ids([], [])).toEqual([]);
      expect((await views.listItems(context, user, { first: 10, ids: [] })).edges).toEqual([]);
      expect(fullEntitiesList).not.toHaveBeenCalled();
      expect(pageEntitiesConnection).not.toHaveBeenCalled();
    });
  });

  describe('fintel templates', () => {
    const templates = findFamily('fintelTemplates');

    it('exports a template in the import format only, its widgets as the file export writes them, and whether it is the default of its type', async () => {
      const file = await exportConfigPresetItem(context, user, templates, await findItem('fintelTemplates', reportFintelTemplate.standard_id));
      expect(file).toEqual({
        openCTI_version: PLATFORM_VERSION,
        type: 'customization.fintelTemplates',
        id: reportFintelTemplate.standard_id,
        configuration: {
          standard_id: reportFintelTemplate.standard_id,
          name: 'Executive Summary',
          settings_types: ['Report'],
          description: 'The summary of a report',
          instance_filters: null,
          template_content: '<p>$containerRepresentative</p>',
          start_date: '2026-01-02T00:00:00.000Z',
          // The filters as objects, as the file export writes them
          fintel_template_widgets: [{
            variable_name: 'widgetSelfAttributes',
            widget: {
              id: 'report-widget-id',
              type: 'attribute',
              perspective: null,
              dataSelection: [{
                instance_id: 'SELF_ID',
                columns: [{ label: 'Representative', attribute: 'representative.main', variableName: 'containerRepresentative' }],
                filters: {},
                dynamicFrom: {},
                dynamicTo: {},
              }],
              parameters: { title: 'Attributes of the instance' },
            },
          }],
          default: true,
          include_cover_page_by_default: true,
          include_back_page_by_default: false,
        },
      });
      expect(JSON.stringify(file)).not.toMatch(/creator-secret-id|created_at|report-fintel-template-id/);
    });

    it('writes every key of a template, an empty one included, so that an overwrite makes the template the one of the bundle', async () => {
      const file = await exportConfigPresetItem(context, user, templates, await findItem('fintelTemplates', groupingFintelTemplate.standard_id));
      expect(file.configuration).toEqual({
        standard_id: groupingFintelTemplate.standard_id,
        name: 'Incident brief',
        settings_types: ['Grouping'],
        description: '',
        instance_filters: null,
        template_content: '',
        // Not published
        start_date: null,
        fintel_template_widgets: [],
        default: false,
        include_cover_page_by_default: true,
        include_back_page_by_default: true,
      });
    });

    it('names a template with its entity type, marks the default of its type, and makes no template depend on another', async () => {
      const page = await templates.listItems(context, user, { first: 10 });
      expect(page.edges.map(({ node }) => [node.id, node.label, node.translatable, node.isDefault, node.dependsOn])).toEqual([
        [reportFintelTemplate.standard_id, 'Executive Summary (Report)', false, true, []],
        [groupingFintelTemplate.standard_id, 'Incident brief (Grouping)', false, false, []],
      ]);
      const ids = async (selected: string[] | null, excluded: string[]) => (await templates.resolveItems(context, user, selected, excluded)).map((item) => item.id);
      expect(await ids(null, [reportFintelTemplate.standard_id])).toEqual([groupingFintelTemplate.standard_id]);
      vi.mocked(fullEntitiesList).mockClear();
      vi.mocked(pageEntitiesConnection).mockClear();
      // No ids: no query, whose empty filter would match every template
      expect(await ids([], [])).toEqual([]);
      expect((await templates.listItems(context, user, { first: 10, ids: [] })).edges).toEqual([]);
      expect(fullEntitiesList).not.toHaveBeenCalled();
      expect(pageEntitiesConnection).not.toHaveBeenCalled();
    });
  });

  describe('fintel designs', () => {
    const designs = findFamily('fintelDesigns');

    it('exports a design in the import format only, says whether it is the default, and points to its logo next to it', async () => {
      const item = await findItem('fintelDesigns', defaultFintelDesign.standard_id);
      const file = await exportConfigPresetItem(context, user, designs, item);
      expect(file).toEqual({
        openCTI_version: PLATFORM_VERSION,
        type: 'customization.fintelDesigns',
        id: defaultFintelDesign.standard_id,
        configuration: {
          standard_id: defaultFintelDesign.standard_id,
          name: 'Filigran report',
          description: 'The design of the reports',
          gradiantFromColor: '#00020c',
          gradiantToColor: '#001bda',
          textColor: '#ffffff',
          default: true,
        },
        attachment: `customization/fintel_designs/${defaultFintelDesign.standard_id}.logo`,
      });
      expect(JSON.stringify(file)).not.toMatch(/creator-secret-id|created_at|default-fintel-design-id|fintelDesigns\//);
    });

    it('exports a design without logo nor description without attachment, and as not the default', async () => {
      const item = await findItem('fintelDesigns', nightFintelDesign.standard_id);
      const file = await exportConfigPresetItem(context, user, designs, item);
      expect(file.configuration).toEqual({
        standard_id: nightFintelDesign.standard_id,
        name: 'Night briefing',
        gradiantFromColor: '#00020c',
        gradiantToColor: '#001bda',
        default: false,
      });
      expect(file.attachment).toBeUndefined();
      expect(item.attachment).toBeUndefined();
    });

    it('marks the default design, which no design depends on: it can be left out of the export', async () => {
      const [first, second] = await designs.resolveItems(context, user, null, []);
      expect([first.id, first.isDefault, first.dependsOn]).toEqual([defaultFintelDesign.standard_id, true, []]);
      expect([second.id, second.isDefault, second.dependsOn]).toEqual([nightFintelDesign.standard_id, false, []]);
      // The same on a page of the dialog
      const page = await designs.listItems(context, user, { first: 10 });
      expect(page.edges.map(({ node }) => [node.id, node.isDefault, node.dependsOn])).toEqual([
        [defaultFintelDesign.standard_id, true, []],
        [nightFintelDesign.standard_id, false, []],
      ]);
    });

    it('marks no design when the platform has no default design', async () => {
      mockConfigPresetLoaders(entitySettings);
      vi.mocked(fullEntitiesList).mockImplementation(async (_ctx, _user, types, args) => {
        const filters = (args as { filters?: { filters: { key: string[] }[] } })?.filters?.filters ?? [];
        return (types?.[0] === 'FintelDesign' && !filters.some(({ key }) => key[0] === 'default') ? [nightFintelDesign] : []) as never;
      });
      const [item] = await designs.resolveItems(context, user, null, []);
      expect([item.id, item.isDefault, item.dependsOn]).toEqual([nightFintelDesign.standard_id, false, []]);
    });

    it('reads the logo of a design byte for byte from the storage, by its own key', async () => {
      vi.mocked(downloadFile).mockResolvedValue(Readable.from([PNG_LOGO.subarray(0, 4), PNG_LOGO.subarray(4)]) as never);
      const item = await findItem('fintelDesigns', defaultFintelDesign.standard_id);
      expect(await item.attachment!.read(context, user)).toEqual(PNG_LOGO);
      expect(downloadFile).toHaveBeenCalledWith('fintelDesigns/default-fintel-design-id');
    });

    it('refuses to export a design whose logo is missing, too large or not an image, instead of exporting it without its logo, and names it', async () => {
      const item = await findItem('fintelDesigns', defaultFintelDesign.standard_id);
      vi.mocked(downloadFile).mockResolvedValue(null);
      await expect(item.attachment!.read(context, user)).rejects.toThrow('The logo of the fintel design "Filigran report" is missing from the storage');
      vi.mocked(downloadFile).mockResolvedValue(Readable.from([Buffer.alloc(FINTEL_DESIGN_LOGO_MAX_SIZE + 1)]) as never);
      await expect(item.attachment!.read(context, user)).rejects.toThrow('The logo of the fintel design "Filigran report" is too large');
      vi.mocked(downloadFile).mockResolvedValue(Readable.from([Buffer.from('not an image')]) as never);
      await expect(item.attachment!.read(context, user)).rejects.toThrow('The logo of the fintel design "Filigran report" is not a supported image');
    });

    it('never reads a logo that is not the own file of the design', async () => {
      vi.mocked(fullEntitiesList).mockResolvedValue([{ ...defaultFintelDesign, file_id: 'import/global/secret.png' }] as never);
      const [item] = await designs.resolveItems(context, user, [defaultFintelDesign.standard_id], []);
      await expect(item.attachment!.read(context, user)).rejects.toThrow('The logo of the fintel design "Filigran report" is not its own file');
      expect(downloadFile).not.toHaveBeenCalled();
    });
  });

  describe('branding', () => {
    const branding = findFamily('branding');
    const pageIds = async (args: Parameters<typeof branding.listItems>[2]) => (await branding.listItems(context, user, args)).edges.map(({ node }) => node.id);

    it('exports a theme in the theme import format, with its standard id', async () => {
      const fullTheme = { ...customTheme, theme_login_aside_gradient_start: '#111111', theme_login_aside_gradient_end: '#222222', theme_login_aside_image: 'https://example.com/aside.png' };
      vi.mocked(fullEntitiesList).mockResolvedValueOnce([fullTheme] as never);
      const file = await exportConfigPresetItem(context, user, branding, await findItem('branding', customTheme.standard_id));
      expect(file).toMatchObject({ type: 'platformSettings.branding', id: customTheme.standard_id });
      expect(Object.keys(file.configuration).sort()).toEqual([...THEME_FILE_FIELDS].sort());
      expect(file.configuration).toMatchObject({ standard_id: customTheme.standard_id, name: 'SOC night', theme_logo: 'data:image/png;base64,AAAA', theme_logo_collapsed: '' });
      expect(JSON.stringify(file)).not.toMatch(/creator-secret-id|created_at|built_in|custom-theme-id/);
    });

    it('leaves the missing values of a theme out, so the import gives them their default', async () => {
      const file = await exportConfigPresetItem(context, user, branding, await findItem('branding', customTheme.standard_id));
      const emptyFields = ['theme_login_aside_gradient_start', 'theme_login_aside_gradient_end', 'theme_login_aside_image'];
      expect(Object.keys(file.configuration).sort()).toEqual(THEME_FILE_FIELDS.filter((field) => !emptyFields.includes(field)).sort());
    });

    it('opens the first page with the themes by name, and counts them', async () => {
      const page = await branding.listItems(context, user, { first: 1 });
      // The built-in themes are filtered out by the query, so the count and the pages do not include them
      const notBuiltIn = { mode: 'and', filters: [{ key: ['built_in'], values: ['true'], operator: 'not_eq' }], filterGroups: [] };
      expect(pageEntitiesConnection).toHaveBeenCalledWith(context, user, ['Theme'], { first: 1, after: undefined, search: undefined, orderBy: 'name', orderMode: 'asc', filters: notBuiltIn });
      expect(page.edges.map(({ node }) => node.id)).toEqual([otherCustomTheme.standard_id]);
      // The next page and its cursor come from the themes
      expect(page.pageInfo).toMatchObject({ hasNextPage: true, endCursor: page.edges[0].cursor, globalCount: 2 });
      const all = await branding.listItems(context, user, { first: 10 });
      expect(all.pageInfo).toMatchObject({ hasNextPage: false, globalCount: 2 });
      expect(all.edges.map(({ node }) => [node.id, node.isDefault ?? false])).toEqual([[otherCustomTheme.standard_id, false], [customTheme.standard_id, true]]);
    });

    it('lists the themes after a cursor, still counting all of them', async () => {
      const page = await branding.listItems(context, user, { first: 2, after: 'cursor' });
      expect(vi.mocked(pageEntitiesConnection).mock.calls[0][3]).toMatchObject({ first: 2, after: 'cursor' });
      expect(page.pageInfo.globalCount).toBe(2);
    });

    it('applies search, ids and excluded ids to the themes', async () => {
      expect(await pageIds({ search: 'soc' })).toEqual([customTheme.standard_id]);
      expect((await branding.listItems(context, user, { search: 'soc' })).pageInfo.globalCount).toBe(1);
      // The built-in themes are not found by their name
      expect(await pageIds({ search: 'filigran' })).toEqual([]);
      expect(await pageIds({ ids: [customTheme.standard_id] })).toEqual([customTheme.standard_id]);
      expect(await pageIds({ excludedIds: [customTheme.standard_id] })).toEqual([otherCustomTheme.standard_id]);
      // A built-in theme is not an item, even when it is asked for
      expect(await pageIds({ ids: [builtInTheme.standard_id] })).toEqual([]);
      vi.mocked(pageEntitiesConnection).mockClear();
      // No ids: no theme query, whose empty filter would match every theme
      expect(await pageIds({ ids: [] })).toEqual([]);
      expect(pageEntitiesConnection).not.toHaveBeenCalled();
    });

    it('marks the default theme', async () => {
      const page = await branding.listItems(context, user, {});
      expect(page.edges.filter(({ node }) => node.isDefault).map(({ node }) => node.id)).toEqual([customTheme.standard_id]);
    });

    it('resolves the themes to export, with the same rules as the listing', async () => {
      const ids = async (selected: string[] | null, excluded: string[]) => (await branding.resolveItems(context, user, selected, excluded)).map((item) => item.id);
      expect(await ids(null, [])).toEqual([otherCustomTheme.standard_id, customTheme.standard_id]);
      expect(await ids(null, [otherCustomTheme.standard_id])).toEqual([customTheme.standard_id]);
      // A built-in theme is not an item, even when it is asked for
      expect(await ids([customTheme.standard_id, builtInTheme.standard_id], [])).toEqual([customTheme.standard_id]);
      vi.mocked(fullEntitiesList).mockClear();
      expect(await ids([], [])).toEqual([]);
      expect(fullEntitiesList).not.toHaveBeenCalled();
    });
  });

  describe('roles', () => {
    const roles = findFamily('roles');
    const pageIds = async (args: Parameters<typeof roles.listItems>[2]) => (await roles.listItems(context, user, args)).edges.map(({ node }) => node.id);

    it('exports a role in the role import format: its capabilities by name, sorted, and never its ids', async () => {
      const file = await exportConfigPresetItem(context, user, roles, await findItem('roles', analystRole.standard_id));
      expect(file).toMatchObject({ type: 'securityAccess.roles', id: analystRole.standard_id });
      expect(file.configuration).toEqual({
        name: 'Analyst',
        // A missing description or flag is written with its default, to keep a stable file shape
        description: '',
        can_manage_sensitive_config: false,
        capabilities: ['EXPLORE', 'KNOWLEDGE', 'KNOWLEDGE_KNUPDATE'],
        capabilities_in_draft: ['KNOWLEDGE_KNUPDATE'],
      });
      expect(JSON.stringify(file)).not.toMatch(/creator-secret-id|created_at|analyst-role-id|-id"/);
    });

    it('exports a built-in role like any other', async () => {
      const file = await exportConfigPresetItem(context, user, roles, await findItem('roles', administratorRole.standard_id));
      expect(file.configuration).toMatchObject({ name: 'Administrator', capabilities: ['BYPASS'], capabilities_in_draft: [] });
    });

    it('opens the first page with the roles by name, and counts them', async () => {
      const page = await roles.listItems(context, user, { first: 1 });
      const noFilter = { mode: 'and', filters: [], filterGroups: [] };
      expect(pageEntitiesConnection).toHaveBeenCalledWith(context, user, ['Role'], { first: 1, after: undefined, search: undefined, orderBy: 'name', orderMode: 'asc', filters: noFilter });
      expect(page.edges.map(({ node }) => [node.id, node.label, node.translatable])).toEqual([[administratorRole.standard_id, 'Administrator', false]]);
      expect(page.pageInfo).toMatchObject({ hasNextPage: true, endCursor: page.edges[0].cursor, globalCount: 2 });
    });

    it('applies search, ids and excluded ids to the roles', async () => {
      expect(await pageIds({ search: 'analy' })).toEqual([analystRole.standard_id]);
      expect(await pageIds({ ids: [analystRole.standard_id] })).toEqual([analystRole.standard_id]);
      expect(await pageIds({ excludedIds: [analystRole.standard_id] })).toEqual([administratorRole.standard_id]);
      vi.mocked(pageEntitiesConnection).mockClear();
      // No ids: no role query, whose empty filter would match every role
      expect(await pageIds({ ids: [] })).toEqual([]);
      expect(pageEntitiesConnection).not.toHaveBeenCalled();
    });

    it('resolves the roles to export, with the same rules as the listing', async () => {
      const ids = async (selected: string[] | null, excluded: string[]) => (await roles.resolveItems(context, user, selected, excluded)).map((item) => item.id);
      expect(await ids(null, [])).toEqual([administratorRole.standard_id, analystRole.standard_id]);
      expect(await ids(null, [administratorRole.standard_id])).toEqual([analystRole.standard_id]);
      expect(await ids([analystRole.standard_id], [])).toEqual([analystRole.standard_id]);
      vi.mocked(fullEntitiesList).mockClear();
      expect(await ids([], [])).toEqual([]);
      expect(fullEntitiesList).not.toHaveBeenCalled();
    });
  });

  describe('markings', () => {
    const markings = findFamily('markings');

    it('exports a marking with its definition, color and order, never its ids nor its creator', async () => {
      const file = await exportConfigPresetItem(context, user, markings, await findItem('markings', customMarking.standard_id));
      expect(file).toMatchObject({ type: 'securityAccess.markings', id: customMarking.standard_id });
      expect(file.configuration).toEqual({ definition_type: 'INTERNAL', definition: 'INTERNAL:SOC', x_opencti_color: '#123456', x_opencti_order: 7 });
      expect(JSON.stringify(file)).not.toMatch(/creator-secret-id|created_at|custom-marking-id/);
    });

    it('lists, resolves and exports a built-in marking like any other', async () => {
      const listed = (await markings.listItems(context, user, { first: 10 })).edges.map(({ node }) => node.id);
      expect(listed).toEqual([customMarking.standard_id, papRed.standard_id, tlpAmber.standard_id]);
      const [item] = await markings.resolveItems(context, user, [tlpAmber.standard_id], []);
      expect(item.id).toEqual(tlpAmber.standard_id);
      expect((await exportConfigPresetItem(context, user, markings, item)).configuration).toEqual({
        definition_type: 'TLP',
        definition: 'TLP:AMBER',
        x_opencti_color: null,
        x_opencti_order: 0,
      });
    });
  });

  describe('groups', () => {
    const groups = findFamily('groups');
    const pageIds = async (args: Parameters<typeof groups.listItems>[2]) => (await groups.listItems(context, user, args)).edges.map(({ node }) => node.id);

    it('exports a group in the group import format: its roles and markings by standard id, never its ids nor its members', async () => {
      const file = await exportConfigPresetItem(context, user, groups, await findItem('groups', administratorsGroup.standard_id));
      expect(file).toMatchObject({ type: 'securityAccess.groups', id: administratorsGroup.standard_id });
      const amber = { standard_id: tlpAmber.standard_id, definition_type: 'TLP', definition: 'TLP:AMBER' };
      const red = { standard_id: papRed.standard_id, definition_type: 'PAP', definition: 'PAP:RED' };
      expect(file.configuration).toEqual({
        name: 'Administrators',
        description: 'Administrator group',
        default_assignation: false,
        auto_integration_assignation: [],
        no_creators: false,
        restrict_delete: true,
        auto_new_marking: true,
        group_confidence_level: { max_confidence: 100, overrides: [{ entity_type: 'Report', max_confidence: 80 }] },
        default_hidden_types: ['Channel', 'Malware'],
        default_dashboard: null,
        roles: [{ standard_id: administratorRole.standard_id, name: 'Administrator' }],
        allowed_markings: [amber, red].sort((a, b) => a.standard_id.localeCompare(b.standard_id)),
        // A default marking that no longer exists is left out
        default_marking: [{ entity_type: 'GLOBAL', values: [amber] }],
        max_shareable_markings: [{ type: 'TLP', value: amber }, { type: 'PAP', value: 'none' }, { type: 'Deleted', value: 'none' }],
      });
      expect(JSON.stringify(file)).not.toMatch(/creator-secret-id|created_at|-group-id|-role-id|tlp-amber-id|deleted-marking-id/);
    });

    it('exports a group with none of the optional values set with their defaults, to keep a stable file shape', async () => {
      const file = await exportConfigPresetItem(context, user, groups, await findItem('groups', analystsGroup.standard_id));
      expect(file.configuration).toMatchObject({
        description: '',
        default_assignation: false,
        auto_integration_assignation: [],
        group_confidence_level: null,
        default_hidden_types: [],
        default_dashboard: null,
        allowed_markings: [],
        default_marking: [],
        max_shareable_markings: [],
      });
    });

    it('depends on its roles, read once for the groups of a page, its markings too', async () => {
      const page = await groups.listItems(context, user, { first: 10 });
      expect(page.edges.map(({ node }) => [node.id, node.dependsOn])).toEqual([
        [administratorsGroup.standard_id, [{ type: 'roles', id: administratorRole.standard_id }]],
        [analystsGroup.standard_id, [{ type: 'roles', id: analystRole.standard_id }]],
      ]);
      expect(fullRelationsList).toHaveBeenCalledTimes(2);
      expect(fullEntitiesList).toHaveBeenCalledWith(context, user, ['Role'], { ids: [administratorRole.id, analystRole.id] });
    });

    it('depends on the markings it refers to that are not built-in', async () => {
      vi.mocked(fullRelationsList).mockImplementation(async (_ctx, _user, type) => {
        return (type === 'accesses-to' ? [{ fromId: analystsGroup.id, toId: customMarking.id }, { fromId: analystsGroup.id, toId: tlpAmber.id }] : []) as never;
      });
      const page = await groups.listItems(context, user, { first: 10 });
      const analysts = page.edges.find(({ node }) => node.id === analystsGroup.standard_id)!.node;
      expect(analysts.dependsOn).toEqual([{ type: 'markings', id: customMarking.standard_id }]);
    });

    it('applies search, ids and excluded ids to the groups', async () => {
      expect(await pageIds({ search: 'analy' })).toEqual([analystsGroup.standard_id]);
      expect(await pageIds({ ids: [analystsGroup.standard_id] })).toEqual([analystsGroup.standard_id]);
      expect(await pageIds({ excludedIds: [analystsGroup.standard_id] })).toEqual([administratorsGroup.standard_id]);
      vi.mocked(pageEntitiesConnection).mockClear();
      // No ids: no group query, whose empty filter would match every group
      expect(await pageIds({ ids: [] })).toEqual([]);
      expect(pageEntitiesConnection).not.toHaveBeenCalled();
    });

    it('resolves the groups to export, with the same rules as the listing', async () => {
      const ids = async (selected: string[] | null, excluded: string[]) => (await groups.resolveItems(context, user, selected, excluded)).map((item) => item.id);
      expect(await ids(null, [])).toEqual([administratorsGroup.standard_id, analystsGroup.standard_id]);
      expect(await ids(null, [administratorsGroup.standard_id])).toEqual([analystsGroup.standard_id]);
      vi.mocked(fullEntitiesList).mockClear();
      expect(await ids([], [])).toEqual([]);
      expect(fullEntitiesList).not.toHaveBeenCalled();
    });
  });

  describe('policies', () => {
    const passwordPolicy = {
      password_policy_min_length: 12,
      password_policy_max_length: 64,
      password_policy_min_symbols: 1,
      password_policy_min_numbers: 2,
      password_policy_min_words: 0,
      password_policy_min_lowercase: 1,
      password_policy_min_uppercase: 1,
      password_policy_validity_days: 90,
    };

    it('exports the policies and the main organization by standard id, never the messages nor the authentication', async () => {
      withSettings({ ...passwordPolicy, view_all_users: false, platform_organization: 'organization-id' });
      const organization = { id: 'organization-id', standard_id: 'identity--11111111-2222-4333-8444-555555555555', name: 'Filigran' };
      vi.mocked(storeLoadById).mockResolvedValueOnce(organization as never);
      const file = await exportConfigPresetItem(context, user, findFamily('policies'), await findItem('policies', 'policies'));
      expect(file).toMatchObject({ type: 'securityAccess.policies', id: 'policies' });
      expect(file.configuration).toEqual({
        ...passwordPolicy,
        view_all_users: false,
        platform_organization: { standard_id: organization.standard_id, name: 'Filigran' },
      });
    });

    it('exports a policy that is not set with the value the platform applies, so that it replaces the policy of the target', async () => {
      const file = await exportConfigPresetItem(context, user, findFamily('policies'), await findItem('policies', 'policies'));
      expect(file.configuration).toEqual({
        ...Object.fromEntries(Object.keys(passwordPolicy).map((key) => [key, 0])),
        view_all_users: false,
        platform_organization: null,
      });
    });
  });

  it('pages a singleton category, filtered by ids, excluded ids and search', async () => {
    const platform = findFamily('platform');
    const ids = async (args: Parameters<typeof platform.listItems>[2]) => (await platform.listItems(context, user, args)).edges.map(({ node }) => node.id);
    expect((await platform.listItems(context, user, { first: 10 })).pageInfo).toMatchObject({ hasNextPage: false, globalCount: 1 });
    expect(await ids({ search: 'CONFIG' })).toEqual(['platform']);
    // The search does not apply to static items
    expect(await ids({ search: 'messages' })).toEqual(['platform']);
    expect(await ids({ ids: ['platform'] })).toEqual(['platform']);
    expect(await ids({ ids: [] })).toEqual([]);
    expect(await ids({ excludedIds: ['platform'] })).toEqual([]);
  });

  it('never exports secret or license values', async () => {
    const files = await Promise.all(CONFIG_PRESET_FAMILIES.map(async (family) => {
      const items = await family.resolveItems(context, user, null, []);
      const serialized = JSON.stringify(await Promise.all(items.map((item) => exportConfigPresetItem(context, user, family, item))));
      // The authentication files name the login methods and the credentials to give at import: these keys only are set aside
      const allowedKeys: Record<string, RegExp> = {
        authenticationSettings: /"(local_auth(_lockout_[a-z_]+)?|cert_auth)"/g,
        authenticationProviders: /"client_secret"/g,
      };
      return allowedKeys[family.id] ? serialized.replace(allowedKeys[family.id], '""') : serialized;
    }));
    const serialized = files.join();
    [
      'secret', 'enterprise_license', 'admin@example.com', 'cert_auth', 'local_auth', 'otp_mandatory', 'platform_theme', 'creator_id',
      OIDC_CLIENT_SECRET, OIDC_API_TOKEN, SAML_PRIVATE_KEY, 'BEGIN CERTIFICATE', SAML_IDP_CERTIFICATE.split('\n')[1], '_encrypted',
    ].forEach((forbidden) => {
      expect(serialized).not.toContain(forbidden);
    });
  });
});
