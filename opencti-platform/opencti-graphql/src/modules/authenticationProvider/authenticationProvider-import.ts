import type { AuthContext, AuthUser } from '../../types/user';
import type { BasicStoreSettings } from '../../types/settings';
import type { LdapConfigurationInput, OidcConfigurationInput, SamlConfigurationInput } from '../../generated/graphql';
import { getSettingsFromDatabase } from '../../domain/settings';
import { ConfigImportMode, type ConfigImportOptions, type ConfigImportResult } from '../configImport/configImport-types';
import {
  CONFIG_IMPORT_UNCHANGED_REASON,
  configImportReasonValue,
  configImportValidationReason,
  freeConfigImportName,
  joinConfigImportReasons,
} from '../configImport/configImport-utils';
import type { ConfigPresetImportCredential } from '../configPreset/import/configPreset-import-types';
import { getBaseUrl } from '../../config/conf';
import { addAuthenticationProvider, editAuthenticationProvider, findAllAuthenticationProvider, resolveProviderIdentifier } from './authenticationProvider-domain';
import { AUTHENTICATION_DESTINATION_CHANGED_REASON, resolveAuthenticationCredentials } from './authenticationProvider-credentials';
import { type AuthenticationProviderImportConfiguration, authenticationProviderImportSchema } from './authenticationProvider-import-schema';
import type { BasicStoreEntityAuthenticationProvider } from './authenticationProvider-types';
import {
  AUTHENTICATION_ENV_MANAGED_REASON,
  AUTHENTICATION_LOCKOUT_REASON,
  hasRemainingLoginMethod,
  isSameAuthenticationValue,
  resolveAuthenticationMapping,
} from './authentication-config-import';
import { isAuthenticationForcedFromEnv } from './providers-configuration';
import { firstSamlCertificate, joinSamlIdpCertificates } from './saml-pem-utils';

export interface AuthenticationProviderImportOptions extends ConfigImportOptions {
  // The identifiers the earlier items of the same dry run take
  reservedIdentifiers?: Set<string>;
  // The internal ids of the providers the earlier items of the same dry run disable
  disabledProviderIds?: Set<string>;
  // The same dry run turns the local authentication on
  isLocalAuthPlanned?: boolean;
  // The same dry run disables the client certificate or the headers authentication
  withoutCert?: boolean;
  withoutHeaders?: boolean;
  // The standard id each group of the bundle is written under by the same import
  groupTargets?: Map<string, string | null>;
  groupNames?: Map<string, string>;
  credentials?: Record<string, string>;
}

export type AuthenticationProviderImportCode = 'invalid' | 'env_managed' | 'exists' | 'unchanged' | 'duplicate' | 'name_conflict' | 'type_mismatch' | 'credentials_required' | 'lockout';

export type AuthenticationProviderImportResult = ConfigImportResult<AuthenticationProviderImportConfiguration, AuthenticationProviderImportCode>
  & { credentials?: ConfigPresetImportCredential[] };

export const AUTHENTICATION_PROVIDER_IMPORTED_DISABLED_REASON = 'Imported disabled: enable it after a login test';
export const AUTHENTICATION_PROVIDER_DISABLED_REASON = 'Overwritten and disabled: enable it after a login test';

const currentConfigurationOf = (provider: BasicStoreEntityAuthenticationProvider<any>, keys: string[]) => {
  const { configuration } = provider;
  return Object.fromEntries(keys.map((key) => {
    if (key === 'idp_certificate') {
      return [key, joinSamlIdpCertificates(configuration[key] ?? '')];
    }
    return [key, key === 'signing_cert' || key === 'decryption_cert' ? firstSamlCertificate(configuration[key]) : configuration[key]];
  }));
};

// The one place where an authentication provider is imported from a configuration bundle. Its identifier is its identity: overwrite patches the
// provider that has it, else creates it; copy creates it under a free name and identifier. Whatever the bundle says, what is written is disabled:
// a wrong mapping or secret never opens the platform nor locks its users out before an administrator has tested it
export const importAuthenticationProvider = async (
  context: AuthContext,
  user: AuthUser,
  bundleConfiguration: unknown,
  options: AuthenticationProviderImportOptions,
): Promise<AuthenticationProviderImportResult> => {
  const { mode, dryRun = false, reservedIdentifiers, disabledProviderIds, isLocalAuthPlanned, withoutCert, withoutHeaders, groupTargets, groupNames } = options;
  const givenValues = options.credentials ?? {};
  const liveContext = { ...context, draft_context: '' };
  const parsed = authenticationProviderImportSchema.safeParse(bundleConfiguration);
  if (!parsed.success) {
    return { status: 'failed', code: 'invalid', reason: configImportValidationReason(parsed.error), exists: false };
  }
  const { data } = parsed;
  const { name, type } = data;
  const identifierOverride = data.identifier_override || undefined;
  const identifier = resolveProviderIdentifier({ name, identifier_override: identifierOverride });
  if (!identifier) {
    return { status: 'failed', code: 'invalid', reason: 'The authentication provider has no identifier', exists: false, configuration: data };
  }
  if (isAuthenticationForcedFromEnv()) {
    return { status: 'skipped', code: 'env_managed', reason: AUTHENTICATION_ENV_MANAGED_REASON, exists: false, configuration: data };
  }

  const providers = await findAllAuthenticationProvider(liveContext, user) as BasicStoreEntityAuthenticationProvider<any>[];
  const existing = providers.find((provider) => resolveProviderIdentifier(provider) === identifier);
  const target = existing?.type === type ? existing : undefined;
  // What an overwrite would keep, whatever the mode: the user can switch an item to it after the preview
  const { credentials } = resolveAuthenticationCredentials(data, givenValues, target);
  const refused = (status: 'failed' | 'skipped', code: AuthenticationProviderImportCode, reason: string): AuthenticationProviderImportResult => (
    { status, code, reason, exists: !!existing, configuration: data, credentials }
  );

  const { configuration: mapped, reasons: mappingReasons } = await resolveAuthenticationMapping(liveContext, user, data.configuration, { groupTargets, groupNames, dryRun });
  const callbackReason = (writtenIdentifier: string) => {
    const { callback_url: callbackUrl } = data.configuration as { callback_url?: string | null };
    const isExpected = !callbackUrl || callbackUrl === `${getBaseUrl()}/auth/${writtenIdentifier}/callback`;
    return isExpected ? undefined : `Callback URL to check: ${configImportReasonValue(callbackUrl)}`;
  };
  const prepare = (overwritten?: BasicStoreEntityAuthenticationProvider<any>) => {
    const resolved = resolveAuthenticationCredentials(data, givenValues, overwritten);
    const plain = { ...mapped, ...resolved.certificates, extra_conf: resolved.extraConf } as Record<string, unknown>;
    ['client_secret', 'private_key', 'decryption_pvk', 'bind_credentials'].forEach((field) => delete plain[field]);
    const destinationReason = resolved.destinationChanged ? AUTHENTICATION_DESTINATION_CHANGED_REASON : undefined;
    const refusal = resolved.missing.length > 0
      ? refused('failed', 'credentials_required', joinConfigImportReasons([destinationReason, `Configuration to provide: ${resolved.missing.join(', ')}`]) as string)
      : undefined;
    const configuration = { ...plain, ...resolved.secrets } as unknown as OidcConfigurationInput | SamlConfigurationInput | LdapConfigurationInput;
    return { refusal, plain, configuration, destinationReason, secretsChanged: resolved.secretsChanged };
  };
  const baseOf = (writtenName: string, writtenOverride?: string) => ({
    name: writtenName,
    description: data.description,
    enabled: false,
    button_label_override: data.button_label_override,
    identifier_override: writtenOverride ?? null,
  });

  if (mode === ConfigImportMode.Copy) {
    const taken = new Set([...providers.map(resolveProviderIdentifier), ...(reservedIdentifiers ?? [])]);
    const overrideOf = (candidate: string) => {
      const copy = candidate.slice(name.length).match(/^ \((\d+)\)$/)?.[1];
      return identifierOverride && copy ? `${identifierOverride}-${copy}` : identifierOverride;
    };
    const identifierOf = (candidate: string) => resolveProviderIdentifier({ name: candidate, identifier_override: overrideOf(candidate) });
    const copyName = await freeConfigImportName(name, async (candidate) => taken.has(identifierOf(candidate)));
    if (!copyName) {
      return refused('failed', 'name_conflict', 'Authentication provider identifier already exists');
    }
    const { refusal, configuration } = prepare();
    if (refusal) {
      return refusal;
    }
    const copyIdentifier = identifierOf(copyName);
    if (dryRun) {
      reservedIdentifiers?.add(copyIdentifier);
    } else {
      await addAuthenticationProvider(liveContext, user, { base: baseOf(copyName, overrideOf(copyName)), configuration }, type);
    }
    const copyReason = copyName === name ? undefined : `Added as "${configImportReasonValue(copyName)}"`;
    const reason = joinConfigImportReasons([copyReason, AUTHENTICATION_PROVIDER_IMPORTED_DISABLED_REASON, ...mappingReasons, callbackReason(copyIdentifier)]);
    return { status: 'created', exists: !!existing, configuration: data, reason, credentials };
  }

  if (reservedIdentifiers?.has(identifier)) {
    return refused('failed', 'duplicate', 'Another authentication provider of the bundle has this identifier');
  }
  if (dryRun) {
    reservedIdentifiers?.add(identifier);
  }
  if (existing && mode === ConfigImportMode.Add) {
    return refused('failed', 'exists', 'Authentication provider already exists');
  }
  if (existing && !target) {
    return refused('failed', 'type_mismatch', 'An authentication provider of another type has this identifier');
  }
  const { refusal, plain, configuration, destinationReason, secretsChanged } = prepare(target);
  if (refusal) {
    return refusal;
  }
  if (!target) {
    if (!dryRun) {
      await addAuthenticationProvider(liveContext, user, { base: baseOf(name, identifierOverride), configuration }, type);
    }
    const reason = joinConfigImportReasons([AUTHENTICATION_PROVIDER_IMPORTED_DISABLED_REASON, ...mappingReasons, callbackReason(identifier)]);
    return { status: 'created', exists: false, configuration: data, reason, credentials };
  }

  const { enabled: _enabled, ...base } = baseOf(name, identifierOverride);
  const { description, button_label_override, identifier_override } = target;
  const isSameBase = isSameAuthenticationValue(base, { name: target.name, description, button_label_override, identifier_override });
  if (!secretsChanged && isSameBase && isSameAuthenticationValue(plain, currentConfigurationOf(target, Object.keys(plain)))) {
    return refused('skipped', 'unchanged', joinConfigImportReasons([CONFIG_IMPORT_UNCHANGED_REASON, ...mappingReasons]) as string);
  }
  if (target.enabled) {
    const settings = await getSettingsFromDatabase(liveContext) as unknown as BasicStoreSettings;
    const disabled = new Set([...(disabledProviderIds ?? []), target.internal_id]);
    // The family of the providers is only available with the Enterprise Edition
    if (!hasRemainingLoginMethod(settings, providers, { isEnterpriseEdition: true, disabledProviderIds: disabled, isLocalAuthPlanned, withoutCert, withoutHeaders })) {
      return refused('failed', 'lockout', AUTHENTICATION_LOCKOUT_REASON);
    }
    if (dryRun) {
      disabledProviderIds?.add(target.internal_id);
    }
  }
  if (!dryRun) {
    await editAuthenticationProvider(liveContext, user, target.internal_id, { base: baseOf(name, identifierOverride), configuration }, type);
  }
  const stateReason = target.enabled ? AUTHENTICATION_PROVIDER_DISABLED_REASON : AUTHENTICATION_PROVIDER_IMPORTED_DISABLED_REASON;
  const reason = joinConfigImportReasons([stateReason, destinationReason, ...mappingReasons, callbackReason(identifier)]);
  return { status: 'overwritten', exists: true, configuration: data, reason, credentials };
};
