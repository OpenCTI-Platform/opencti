import { z } from 'zod';
import { isEnterpriseEdition } from '../../enterprise-edition/ee';
import { getSettings } from '../../domain/settings';
import {
  LOCAL_AUTH_LOCKOUT_DURATION_LIMIT,
  LOCAL_AUTH_LOCKOUT_MAX_ATTEMPTS_LIMIT,
  LOCAL_AUTH_LOCKOUT_WINDOW_LIMIT,
  updateCertAuth,
  updateHeaderAuth,
  updateLocalAuth,
} from '../../domain/setting-auth';
import { type CertAuthConfigInput, type HeadersAuthConfigInput, LocalAuthLockoutFinalAction } from '../../generated/graphql';
import type { BasicStoreSettings } from '../../types/settings';
import type { AuthContext, AuthUser } from '../../types/user';
import { ConfigImportMode, type ConfigImportOptions, type ConfigImportResult } from '../configImport/configImport-types';
import { CONFIG_IMPORT_UNCHANGED_REASON, configImportValidationReason, joinConfigImportReasons } from '../configImport/configImport-utils';
import {
  AUTHENTICATION_ENV_MANAGED_REASON,
  AUTHENTICATION_LOCKOUT_REASON,
  hasRemainingLoginMethod,
  isSameAuthenticationValue,
  resolveAuthenticationMapping,
} from './authentication-config-import';
import { findAllAuthenticationProvider } from './authenticationProvider-domain';
import { authenticationMappingShape } from './authenticationProvider-import-schema';
import { findAuthenticationSettings, localAuthLockoutOf } from './authenticationSettings-export';
import { isAuthenticationForcedFromEnv } from './providers-configuration';

const attempts = z.number().int().min(1).max(LOCAL_AUTH_LOCKOUT_MAX_ATTEMPTS_LIMIT).nullish();

const methodShape = {
  enabled: z.boolean().nullish(),
  description: z.string().nullish(),
  button_label_override: z.string().nullish(),
  ...authenticationMappingShape,
};

const authenticationSettingsSchema = z.strictObject({
  local_auth: z.strictObject({
    enabled: z.boolean().nullish(),
    local_auth_lockout_enabled: z.boolean().nullish(),
    local_auth_lockout_max_attempts: attempts,
    local_auth_lockout_admin_max_attempts: attempts,
    local_auth_lockout_final_action: z.enum(LocalAuthLockoutFinalAction).nullish(),
    local_auth_lockout_window: z.number().int().min(0).max(LOCAL_AUTH_LOCKOUT_WINDOW_LIMIT).nullish(),
    local_auth_lockout_duration: z.number().int().min(1).max(LOCAL_AUTH_LOCKOUT_DURATION_LIMIT).nullish(),
  }).nullish(),
  cert_auth: z.strictObject(methodShape).nullish(),
  headers_auth: z.strictObject({ ...methodShape, logout_uri: z.string().nullish(), headers_audit: z.array(z.string()).nullish() }).nullish(),
});

export type AuthenticationSettingsImportConfiguration = z.infer<typeof authenticationSettingsSchema>;

export type AuthenticationSettingsImportCode = 'invalid' | 'env_managed' | 'not_overwrite' | 'nothing_to_import' | 'unchanged' | 'lockout';

export type AuthenticationSettingsImportResult = ConfigImportResult<AuthenticationSettingsImportConfiguration, AuthenticationSettingsImportCode> & {
  // The import turns the local authentication on: the providers of the same import can then be disabled
  enablesLocalAuth?: boolean;
  // The import writes the client certificate or the headers authentication, always disabled: the providers of the same import cannot count on it
  disablesCert?: boolean;
  disablesHeaders?: boolean;
};

export interface AuthenticationSettingsImportOptions extends ConfigImportOptions {
  groupTargets?: Map<string, string | null>;
  groupNames?: Map<string, string>;
}

export const LOCAL_AUTH_KEPT_REASON = 'The local authentication stays enabled';
export const CERT_AUTH_DISABLED_REASON = 'The client certificate authentication is imported disabled: enable it after a login test';
export const HEADERS_AUTH_DISABLED_REASON = 'The headers authentication is imported disabled: enable it after a login test';
export const AUTHENTICATION_METHODS_REQUIRE_EE_REASON = 'The client certificate and headers authentications require the Enterprise Edition';

type AuthenticationMethod = NonNullable<AuthenticationSettingsImportConfiguration['cert_auth']> | NonNullable<AuthenticationSettingsImportConfiguration['headers_auth']>;

// The authentication settings of the platform, which always exist. An import never turns the local authentication off, and a login method it
// changes (client certificate, headers) is written disabled, as the providers are
export const importAuthenticationSettings = async (
  context: AuthContext,
  user: AuthUser,
  bundleConfiguration: unknown,
  { mode, dryRun = false, groupTargets, groupNames }: AuthenticationSettingsImportOptions,
): Promise<AuthenticationSettingsImportResult> => {
  const parsed = authenticationSettingsSchema.safeParse(bundleConfiguration);
  if (!parsed.success) {
    return { status: 'failed', code: 'invalid', reason: configImportValidationReason(parsed.error), exists: true };
  }
  const { data } = parsed;
  const result = (status: 'failed' | 'skipped', code: AuthenticationSettingsImportCode, reason: string): AuthenticationSettingsImportResult => (
    { status, code, reason, exists: true, configuration: data }
  );
  if (isAuthenticationForcedFromEnv()) {
    return result('skipped', 'env_managed', AUTHENTICATION_ENV_MANAGED_REASON);
  }
  if (mode !== ConfigImportMode.Overwrite) {
    return result('skipped', 'not_overwrite', 'Already exists');
  }
  if (!data.local_auth && !data.cert_auth && !data.headers_auth) {
    return result('skipped', 'nothing_to_import', 'Nothing to import');
  }

  const liveContext = { ...context, draft_context: '' };
  const settings: BasicStoreSettings = await findAuthenticationSettings(liveContext);
  const hasEnterpriseEdition = await isEnterpriseEdition(liveContext);

  const { enabled: isLocalInBundle, ...bundleLockout } = data.local_auth ?? {};
  const currentLockout = localAuthLockoutOf(settings);
  const lockout = Object.fromEntries(Object.entries(bundleLockout).filter(([key, value]) => value !== null && value !== undefined && value !== currentLockout[key]));
  const enablesLocalAuth = isLocalInBundle === true && !settings.local_auth?.enabled;
  const isLocalChanged = enablesLocalAuth || Object.keys(lockout).length > 0;

  const resolveMethod = async <T extends AuthenticationMethod>(bundleMethod: T | null | undefined, current: BasicStoreSettings['cert_auth'] | BasicStoreSettings['headers_auth']) => {
    if (!bundleMethod) {
      return undefined;
    }
    const { configuration, reasons } = await resolveAuthenticationMapping(liveContext, user, bundleMethod, { groupTargets, groupNames, dryRun });
    const { enabled: _enabled, ...next } = configuration;
    const stored = Object.fromEntries(Object.keys(next).map((key) => [key, (current as Record<string, unknown> | undefined)?.[key]]));
    if (isSameAuthenticationValue(next, stored)) {
      return undefined;
    }
    return { input: { ...configuration, enabled: false }, reasons, isShown: bundleMethod.enabled === true || current?.enabled === true };
  };
  const changedCert = await resolveMethod(data.cert_auth, settings.cert_auth);
  const changedHeaders = await resolveMethod(data.headers_auth, settings.headers_auth);
  const cert = hasEnterpriseEdition ? changedCert : undefined;
  const headers = hasEnterpriseEdition ? changedHeaders : undefined;

  const keptReasons = [
    isLocalInBundle === false && settings.local_auth?.enabled ? LOCAL_AUTH_KEPT_REASON : undefined,
    !hasEnterpriseEdition && (changedCert || changedHeaders) ? AUTHENTICATION_METHODS_REQUIRE_EE_REASON : undefined,
  ];
  if (!isLocalChanged && !cert && !headers) {
    return result('skipped', 'unchanged', joinConfigImportReasons([CONFIG_IMPORT_UNCHANGED_REASON, ...keptReasons]) as string);
  }
  const disablesMethod = (!!cert && settings.cert_auth?.enabled) || (!!headers && settings.headers_auth?.enabled);
  if (disablesMethod) {
    const providers = await findAllAuthenticationProvider(liveContext, user);
    const remaining = { isEnterpriseEdition: hasEnterpriseEdition, isLocalAuthPlanned: enablesLocalAuth, withoutCert: !!cert, withoutHeaders: !!headers };
    if (!hasRemainingLoginMethod(settings, providers, remaining)) {
      return result('failed', 'lockout', AUTHENTICATION_LOCKOUT_REASON);
    }
  }
  if (!dryRun) {
    const { id } = await getSettings(liveContext) as unknown as BasicStoreSettings;
    // The local authentication first: it is on before another method is disabled
    if (isLocalChanged) {
      await updateLocalAuth(liveContext, user, id, { enabled: enablesLocalAuth || !!settings.local_auth?.enabled, ...lockout });
    }
    if (cert) {
      await updateCertAuth(liveContext, user, id, cert.input as CertAuthConfigInput);
    }
    if (headers) {
      await updateHeaderAuth(liveContext, user, id, headers.input as HeadersAuthConfigInput);
    }
  }
  const mappingReasons = [...new Set([...(cert?.reasons ?? []), ...(headers?.reasons ?? [])])];
  const reason = joinConfigImportReasons([
    ...keptReasons,
    cert?.isShown ? CERT_AUTH_DISABLED_REASON : undefined,
    headers?.isShown ? HEADERS_AUTH_DISABLED_REASON : undefined,
    ...mappingReasons,
  ]);
  return { status: 'overwritten', exists: true, configuration: data, reason, enablesLocalAuth, disablesCert: !!cert, disablesHeaders: !!headers };
};
