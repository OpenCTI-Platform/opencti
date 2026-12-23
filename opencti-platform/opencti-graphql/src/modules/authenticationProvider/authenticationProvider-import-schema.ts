import { z } from 'zod';
import { AuthenticationProviderType, ExtraConfEntryType } from '../../generated/graphql';

const flag = z.boolean().nullish().transform((value) => value ?? false);
const text = z.string().nullish().transform((value) => value ?? '');
const requiredText = z.string().trim().min(1, 'A value is required');
const optionalText = z.string().nullish();
const list = z.array(z.string()).nullish().transform((value) => value ?? []);
const optionalList = z.array(z.string()).nullish();
const mappingEntries = z.array(z.strictObject({ provider: z.string(), platform: z.string() })).nullish().transform((value) => value ?? []);

export const authenticationMappingShape = {
  user_info_mapping: z.strictObject({
    email_expr: z.string(),
    name_expr: z.string(),
    firstname_expr: optionalText,
    lastname_expr: optionalText,
  }),
  groups_mapping: z.strictObject({
    default_groups: list,
    groups_expr: list,
    group_splitter: optionalText,
    groups_mapping: mappingEntries,
    auto_create_groups: flag,
    prevent_default_groups: flag,
    extend_platform_groups: flag,
  }),
  organizations_mapping: z.strictObject({
    default_organizations: list,
    organizations_expr: list,
    organizations_splitter: optionalText,
    organizations_mapping: mappingEntries,
    auto_create_organizations: flag,
  }),
};

const extraConf = z.array(z.strictObject({ type: z.enum(ExtraConfEntryType), key: z.string(), value: z.string() }))
  .nullish()
  .transform((value) => value ?? []);
// A secret held outside the platform goes by its name; a secret the platform stores is never in a bundle
const secretReference = z.strictObject({ external_secret_name: requiredText }).optional();

const oidcConfigurationSchema = z.strictObject({
  issuer: requiredText,
  client_id: requiredText,
  client_secret: secretReference,
  scopes: list,
  audience: optionalText,
  callback_url: optionalText,
  logout_remote: flag,
  logout_callback_url: optionalText,
  use_proxy: flag,
  ...authenticationMappingShape,
  extra_conf: extraConf,
});

const samlConfigurationSchema = z.strictObject({
  issuer: requiredText,
  entry_point: requiredText,
  private_key: secretReference,
  decryption_pvk: secretReference,
  callback_url: optionalText,
  logout_remote: flag,
  want_assertions_signed: z.boolean(),
  want_authn_response_signed: z.boolean(),
  sso_binding_type: optionalText,
  force_reauthentication: flag,
  identifier_format: optionalText,
  signature_algorithm: optionalText,
  digest_algorithm: optionalText,
  authn_context: optionalList,
  disable_requested_authn_context: flag,
  disable_request_acs_url: flag,
  skip_request_compression: flag,
  ...authenticationMappingShape,
  extra_conf: extraConf,
});

const ldapConfigurationSchema = z.strictObject({
  url: requiredText,
  bind_dn: text,
  bind_credentials: secretReference,
  search_base: text,
  search_filter: text,
  group_base: text,
  group_filter: text,
  allow_self_signed: flag,
  search_attributes: optionalList,
  username_field: optionalText,
  password_field: optionalText,
  credentials_lookup: optionalText,
  group_search_attributes: optionalList,
  ...authenticationMappingShape,
  extra_conf: extraConf,
});

const baseShape = {
  name: z.string().trim().min(2, 'Name must have at least 2 characters'),
  description: optionalText,
  enabled: flag,
  button_label_override: optionalText,
  identifier_override: optionalText,
  // The keys of the credentials the export left out
  required_at_import: z.array(z.string()).default([]),
};

export const authenticationProviderImportSchema = z.discriminatedUnion('type', [
  z.strictObject({ ...baseShape, type: z.literal(AuthenticationProviderType.Oidc), configuration: oidcConfigurationSchema }),
  z.strictObject({ ...baseShape, type: z.literal(AuthenticationProviderType.Saml), configuration: samlConfigurationSchema }),
  z.strictObject({ ...baseShape, type: z.literal(AuthenticationProviderType.Ldap), configuration: ldapConfigurationSchema }),
]);

export type AuthenticationProviderImportConfiguration = z.infer<typeof authenticationProviderImportSchema>;

// The allowlist of the export: a key that is not in the schema never leaves the platform
export const AUTHENTICATION_CONFIGURATION_KEYS: Record<AuthenticationProviderType, string[]> = {
  [AuthenticationProviderType.Oidc]: Object.keys(oidcConfigurationSchema.shape),
  [AuthenticationProviderType.Saml]: Object.keys(samlConfigurationSchema.shape),
  [AuthenticationProviderType.Ldap]: Object.keys(ldapConfigurationSchema.shape),
};
