import { CONFIG_PRESET_V2_FEATURE_FLAG } from '../../../config/conf';
import type { AuthContext, AuthUser } from '../../../types/user';
import { findMappedGroupIds } from '../../authenticationProvider/authentication-config-import';
import { findAllAuthenticationProvider, resolveProviderIdentifier } from '../../authenticationProvider/authenticationProvider-domain';
import { exportAuthenticationProvider } from '../../authenticationProvider/authenticationProvider-export';
import { importAuthenticationProvider } from '../../authenticationProvider/authenticationProvider-import';
import type { MappingConfiguration } from '../../authenticationProvider/authenticationProvider-types';
import { exportAuthenticationSettings, findAuthenticationSettings } from '../../authenticationProvider/authenticationSettings-export';
import { importAuthenticationSettings } from '../../authenticationProvider/authenticationSettings-import';
import { ConfigImportMode } from '../../configImport/configImport-types';
import type { ConfigPresetFamilyDefinition, ConfigPresetItemDefinition } from '../configPreset-types';
import { type ConfigPresetImporter, configPresetPlanKey, configPresetTargets } from '../import/configPreset-import-types';
import { matchesListArgs, pageConfigPresetItems, plannedNamesOf, securityAccessGroup, staticFamily, toAppliedItem, toComputedItem } from './common-configPreset-registry';
import { GROUPS_FAMILY_ID } from './groups-configPreset-registry';

export const AUTHENTICATION_SETTINGS_FAMILY_ID = 'authenticationSettings';
export const AUTHENTICATION_PROVIDERS_FAMILY_ID = 'authenticationProviders';

const SETTINGS_LABEL = 'Authentication settings';
const LOCAL_AUTH_PLANNED = 'local';
const CERT_AUTH_DISABLED = 'cert_disabled';
const HEADERS_AUTH_DISABLED = 'headers_disabled';
const plannedSettingsOf = (plan: Parameters<typeof plannedNamesOf>[0]) => plannedNamesOf(plan, AUTHENTICATION_SETTINGS_FAMILY_ID);
const plannedDisabledOf = (plan: Parameters<typeof plannedNamesOf>[0]) => plannedNamesOf(plan, `${AUTHENTICATION_PROVIDERS_FAMILY_ID}/disabled`);

const toGroupReferences = (ids: string[]) => ids.map((id) => ({ type: GROUPS_FAMILY_ID, id }));

const settingsItems = async (context: AuthContext, user: AuthUser): Promise<ConfigPresetItemDefinition[]> => {
  const { cert_auth, headers_auth } = await findAuthenticationSettings(context);
  const groupIds = await findMappedGroupIds(context, user, [cert_auth?.groups_mapping, headers_auth?.groups_mapping]);
  return [{
    id: AUTHENTICATION_SETTINGS_FAMILY_ID,
    label: SETTINGS_LABEL,
    translatable: true,
    dependsOn: toGroupReferences([...new Set(groupIds.flat())]),
    exporter: (ctx) => exportAuthenticationSettings(ctx),
  }];
};

const settingsImporter: ConfigPresetImporter = {
  compute: async (context, user, item, plan, mode) => {
    const label = { label: SETTINGS_LABEL, translatable: true };
    if (item.id !== AUTHENTICATION_SETTINGS_FAMILY_ID) {
      return { ...label, exists: true, conflict: false, status: 'failed', reason: 'Unexpected item id' };
    }
    const groupTargets = configPresetTargets(plan, GROUPS_FAMILY_ID);
    const result = await importAuthenticationSettings(context, user, item.configuration, { mode, dryRun: true, groupTargets, groupNames: plan.groupNames });
    if (result.status === 'overwritten') {
      const planned = plannedSettingsOf(plan);
      [
        result.enablesLocalAuth && LOCAL_AUTH_PLANNED,
        result.disablesCert && CERT_AUTH_DISABLED,
        result.disablesHeaders && HEADERS_AUTH_DISABLED,
      ].forEach((key) => key && planned.add(key));
    }
    return toComputedItem(label, result);
  },
  apply: async (context, user, item, computed, mode, plan) => {
    const groupTargets = configPresetTargets(plan, GROUPS_FAMILY_ID);
    return toAppliedItem(await importAuthenticationSettings(context, user, item.configuration, { mode, groupTargets }), computed);
  },
};

// The login methods held by the settings (local, client certificate, headers). Before the providers: the local authentication it turns on
// lets an import disable them
export const authenticationSettingsFamily: ConfigPresetFamilyDefinition = {
  ...staticFamily({
    id: AUTHENTICATION_SETTINGS_FAMILY_ID,
    label: SETTINGS_LABEL,
    description: 'Local, client certificate and headers authentications',
    group: securityAccessGroup,
    directory: 'security_access',
  }, settingsItems),
  importer: settingsImporter,
  featureFlag: CONFIG_PRESET_V2_FEATURE_FLAG,
};

// The identifier of a provider is unique on a platform and the same on every one: it is its id in the bundle
const providerItems = async (context: AuthContext, user: AuthUser): Promise<ConfigPresetItemDefinition[]> => {
  // A name without any latin letter or digit gives an empty identifier: such a provider cannot be reached by the login either
  const providers = (await findAllAuthenticationProvider(context, user)).filter((provider) => !!resolveProviderIdentifier(provider));
  const groupIds = await findMappedGroupIds(context, user, providers.map(({ configuration }) => (configuration as MappingConfiguration).groups_mapping));
  return providers
    .map((provider, index): ConfigPresetItemDefinition => ({
      id: resolveProviderIdentifier(provider),
      label: provider.name,
      translatable: false,
      fileName: `${encodeURIComponent(resolveProviderIdentifier(provider))}.json`,
      isEnabled: provider.enabled ?? false,
      dependsOn: toGroupReferences(groupIds[index]),
      exporter: async () => exportAuthenticationProvider(provider),
    }))
    .sort((a, b) => a.label.localeCompare(b.label) || a.id.localeCompare(b.id));
};

const providersImporter: ConfigPresetImporter = {
  compute: async (context, user, item, plan, mode) => {
    const { name, identifier_override: override } = item.configuration;
    const validName = typeof name === 'string' && name.trim() ? name.trim() : undefined;
    const label = { label: validName ?? item.id, translatable: false };
    const identifier = validName && resolveProviderIdentifier({ name: validName, identifier_override: typeof override === 'string' && override ? override : null });
    if (validName && identifier !== item.id) {
      return { ...label, exists: false, conflict: false, status: 'failed', reason: 'The id of the authentication provider does not match its identifier' };
    }
    const result = await importAuthenticationProvider(context, user, item.configuration, {
      mode,
      dryRun: true,
      reservedIdentifiers: plannedNamesOf(plan, AUTHENTICATION_PROVIDERS_FAMILY_ID),
      disabledProviderIds: plannedDisabledOf(plan),
      isLocalAuthPlanned: plannedSettingsOf(plan).has(LOCAL_AUTH_PLANNED),
      withoutCert: plannedSettingsOf(plan).has(CERT_AUTH_DISABLED),
      withoutHeaders: plannedSettingsOf(plan).has(HEADERS_AUTH_DISABLED),
      groupTargets: configPresetTargets(plan, GROUPS_FAMILY_ID),
      groupNames: plan.groupNames,
      credentials: plan.credentials?.get(configPresetPlanKey(AUTHENTICATION_PROVIDERS_FAMILY_ID, item.id)),
    });
    return { ...toComputedItem(label, result), credentials: result.credentials };
  },
  apply: async (context, user, item, computed, mode, plan) => {
    const result = await importAuthenticationProvider(context, user, item.configuration, {
      mode,
      groupTargets: configPresetTargets(plan, GROUPS_FAMILY_ID),
      credentials: plan.credentials?.get(configPresetPlanKey(AUTHENTICATION_PROVIDERS_FAMILY_ID, item.id)),
    });
    return toAppliedItem(result, computed);
  },
};

// The authentication providers (OpenID Connect, SAML, LDAP) without their secrets and certificates, which are asked at import. Always imported
// disabled. The wizard only: the Authentications screen has neither an export nor an import
export const authenticationProvidersFamily: ConfigPresetFamilyDefinition = {
  importer: providersImporter,
  importModes: [ConfigImportMode.Overwrite, ConfigImportMode.Copy],
  id: AUTHENTICATION_PROVIDERS_FAMILY_ID,
  label: 'Authentications',
  description: 'Single sign-on providers without their credentials, imported disabled',
  group: securityAccessGroup,
  directory: 'security_access/authentications',
  requiresEnterpriseEdition: true,
  featureFlag: CONFIG_PRESET_V2_FEATURE_FLAG,
  listItems: async (context, user, args) => {
    const searched = args.search?.trim().toLowerCase();
    const items = (await providerItems(context, user)).filter((item) => matchesListArgs(item, args) && (!searched || item.label.toLowerCase().includes(searched)));
    return pageConfigPresetItems(items, args);
  },
  resolveItems: async (context, user, ids, excludedIds) => {
    return (await providerItems(context, user)).filter((item) => matchesListArgs(item, { ids, excludedIds }));
  },
};
