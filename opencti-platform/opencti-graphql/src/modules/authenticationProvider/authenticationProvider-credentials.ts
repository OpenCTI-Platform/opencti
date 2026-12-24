import { AuthenticationProviderType, type ExtraConfEntryInput, ExtraConfEntryType, type OverrideSecretValueInput } from '../../generated/graphql';
import type { ConfigPresetImportCredential } from '../configPreset/import/configPreset-import-types';
import { isSameUriDestination, isSensitiveParameterName } from '../ingestion/ingestion-uri-credentials';
import { buildSecretInfos, getAvailableSecrets, secretFieldsByType } from './authenticationProvider-domain';
import type { AuthenticationProviderImportConfiguration } from './authenticationProvider-import-schema';
import type { BasicStoreEntityAuthenticationProvider } from './authenticationProvider-types';
import { firstSamlCertificate, joinSamlIdpCertificates, restoreSamlPemLines } from './saml-pem-utils';

export const AUTHENTICATION_DESTINATION_CHANGED_REASON = 'The provider points to another server: the stored credentials are not kept';

type StoredProvider = BasicStoreEntityAuthenticationProvider<any>;

const CERTIFICATE_FIELDS: Record<AuthenticationProviderType, string[]> = {
  [AuthenticationProviderType.Oidc]: [],
  [AuthenticationProviderType.Saml]: ['idp_certificate', 'signing_cert', 'decryption_cert'],
  [AuthenticationProviderType.Ldap]: [],
};

// Without them the provider cannot start, whatever the bundle says
const MANDATORY_FIELDS: Record<AuthenticationProviderType, string[]> = {
  [AuthenticationProviderType.Oidc]: ['client_secret'],
  [AuthenticationProviderType.Saml]: ['idp_certificate'],
  [AuthenticationProviderType.Ldap]: [],
};

const FIELD_DESCRIPTIONS: Record<string, string> = {
  client_secret: 'Client secret of the OpenID Connect provider',
  private_key: 'Private key of the platform, in PEM format',
  decryption_pvk: 'Private key to decrypt the assertions, in PEM format',
  bind_credentials: 'Password of the LDAP bind user',
  idp_certificate: 'Certificate of the identity provider, in PEM format',
  signing_cert: 'Signing certificate of the platform, in PEM format',
  decryption_cert: 'Decryption certificate of the platform, in PEM format',
};

const EXTRA_CONF_PREFIX = 'extra_conf:';

// One key per entry: the entries of a same key are the values of a list
const extraConfCredentialKeys = (entries: { key: string }[]) => {
  const counts = new Map<string, number>();
  return entries.map(({ key }) => {
    const count = (counts.get(key) ?? 0) + 1;
    counts.set(key, count);
    return `${EXTRA_CONF_PREFIX}${key}${count > 1 ? `#${count}` : ''}`;
  });
};

// token_endpoint_auth_method, id_token_signed_response_alg...: parameters about a secret, not secrets
const PUBLIC_PARAMETER_NAME = /(method|methods|alg|enc|endpoint|url|uri|type|types)$/i;
const SECRET_PARAMETER_NAME = /cert|pvk|passphrase/i;
const isSensitiveExtraConf = ({ type, key, value }: { type: string; key: string; value: string }) => {
  if (type !== ExtraConfEntryType.String || value === '') {
    return false;
  }
  return value.includes('-----BEGIN') || (!PUBLIC_PARAMETER_NAME.test(key) && (isSensitiveParameterName(key) || SECRET_PARAMETER_NAME.test(key)));
};

const storedCertificate = (field: string, configuration: Record<string, any>) => {
  const value = configuration[field];
  return (field === 'idp_certificate' ? joinSamlIdpCertificates(value ?? '') : firstSamlCertificate(value)) || undefined;
};

// What the export leaves out of a configuration, and what it says instead: the names of the external secrets, the blank parameters
// and the keys to give at import
export const sanitizeExportedCredentials = (provider: StoredProvider) => {
  const { type, configuration } = provider;
  const secretInfos = Object.entries(buildSecretInfos(type, configuration));
  const secretReferences = Object.fromEntries(secretInfos
    .filter(([, { external_secret_name }]) => !!external_secret_name)
    .map(([field, { external_secret_name }]) => [field, { external_secret_name }]));
  const entries: ExtraConfEntryInput[] = configuration.extra_conf ?? [];
  const entryKeys = extraConfCredentialKeys(entries);
  const required = new Set([
    ...MANDATORY_FIELDS[type],
    ...secretInfos.filter(([field]) => configuration[`${field}_encrypted`]).map(([field]) => field),
    ...CERTIFICATE_FIELDS[type].filter((field) => !!storedCertificate(field, configuration)),
    ...entryKeys.filter((_key, index) => isSensitiveExtraConf(entries[index])),
  ]);
  return {
    secretReferences,
    extraConf: entries.map(({ type: entryType, key, value }, index) => ({ type: entryType, key, value: required.has(entryKeys[index]) ? '' : value })),
    requiredAtImport: [...required].filter((key) => !(key in secretReferences)),
  };
};

// An additional parameter replaces the field of the same name when the LDAP strategy starts
const ldapUrlOf = ({ url, extra_conf }: { url: string; extra_conf?: ExtraConfEntryInput[] | null }) => (extra_conf ?? []).findLast(({ key }) => key === 'url')?.value ?? url;

const withoutTrailingSlash = (uri?: string | null) => (uri ?? '').replace(/\/+$/, '');

const isSameDestination = (data: AuthenticationProviderImportConfiguration, target: StoredProvider) => {
  // The keys and certificates of a SAML provider are never sent to the identity provider
  if (data.type === AuthenticationProviderType.Saml) {
    return true;
  }
  // The issuer of another realm on the same server has its own token endpoint: the whole issuer is compared
  if (data.type === AuthenticationProviderType.Oidc) {
    return withoutTrailingSlash(data.configuration.issuer) === withoutTrailingSlash(target.configuration.issuer);
  }
  const [next, current] = [ldapUrlOf(data.configuration), ldapUrlOf(target.configuration)];
  return next === current || isSameUriDestination(next, current);
};

export interface ResolvedAuthenticationCredentials {
  credentials: ConfigPresetImportCredential[];
  missing: string[];
  destinationChanged: boolean;
  // A secret is given, or no longer the one of the target
  secretsChanged: boolean;
  // The credentials in the input format of the domain: a secret that is absent is kept
  secrets: Record<string, OverrideSecretValueInput>;
  certificates: Record<string, string | undefined>;
  extraConf: ExtraConfEntryInput[];
}

// The credentials a bundle does not carry: the value given, else the external secret it names when the platform defines it, else the one
// of the provider an overwrite targets. A provider moved to another server keeps none of its secrets, so that they are never sent to it
export const resolveAuthenticationCredentials = (
  data: AuthenticationProviderImportConfiguration,
  givenValues: Record<string, string>,
  target?: StoredProvider,
): ResolvedAuthenticationCredentials => {
  const { type, required_at_import: listed } = data;
  const configuration = data.configuration as Record<string, any>;
  const destinationChanged = !!target && !isSameDestination(data, target);
  const kept = destinationChanged ? undefined : target;
  const targetSecrets = target ? buildSecretInfos(type, target.configuration) : {};
  const isStored = (field: string) => !!(target?.configuration[`${field}_encrypted`] || target?.configuration[`${field}_ref`]);
  const availableSecrets = new Set(getAvailableSecrets().map(({ secret_name }) => secret_name));
  const isRequired = (field: string) => listed.includes(field) || MANDATORY_FIELDS[type].includes(field);
  const credentials: ConfigPresetImportCredential[] = [];
  const missing: string[] = [];
  const ask = (key: string, description: string, stored: boolean, secret: boolean) => {
    credentials.push({ key, description, required: true, stored, secret, type: 'string' });
    if (!givenValues[key] && !stored) {
      missing.push(key);
    }
  };
  let secretsChanged = false;

  const secrets: Record<string, OverrideSecretValueInput> = {};
  secretFieldsByType[type].forEach((field) => {
    const reference = configuration[field]?.external_secret_name as string | undefined;
    if (reference && availableSecrets.has(reference)) {
      secrets[field] = { external_secret_name: reference };
      secretsChanged ||= targetSecrets[field]?.external_secret_name !== reference;
      return;
    }
    if (reference || isRequired(field)) {
      ask(field, reference ? `External secret not defined on this platform: ${reference}` : FIELD_DESCRIPTIONS[field], !!kept && isStored(field), true);
      if (givenValues[field]) {
        const value = type === AuthenticationProviderType.Saml ? restoreSamlPemLines(givenValues[field]) : givenValues[field];
        secrets[field] = { new_value_cleartext: value };
        secretsChanged = true;
        return;
      }
    }
    if (destinationChanged && isStored(field)) {
      secrets[field] = {};
      secretsChanged = true;
    }
  });

  const certificates = Object.fromEntries(CERTIFICATE_FIELDS[type].map((field) => {
    const stored = kept ? storedCertificate(field, kept.configuration) : undefined;
    if (!isRequired(field)) {
      return [field, stored];
    }
    ask(field, FIELD_DESCRIPTIONS[field], !!stored, false);
    const given = givenValues[field] ? restoreSamlPemLines(givenValues[field]) : undefined;
    secretsChanged ||= !!given && given !== stored;
    return [field, given ?? stored];
  }));

  const storedEntries: ExtraConfEntryInput[] = kept?.configuration.extra_conf ?? [];
  const storedKeys = extraConfCredentialKeys(storedEntries);
  const entries = data.configuration.extra_conf;
  const entryKeys = extraConfCredentialKeys(entries);
  const extraConf = entries.map((entry, index) => {
    const key = entryKeys[index];
    if (entry.value !== '' || !listed.includes(key)) {
      return entry;
    }
    const stored = storedEntries[storedKeys.indexOf(key)]?.value ?? '';
    ask(key, `Value of the additional parameter ${entry.key}`, stored !== '', true);
    return { ...entry, value: givenValues[key] || stored };
  });

  return { credentials, missing, destinationChanged, secretsChanged, secrets, certificates, extraConf };
};
