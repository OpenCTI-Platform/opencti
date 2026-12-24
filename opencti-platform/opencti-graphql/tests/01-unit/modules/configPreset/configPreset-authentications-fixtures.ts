import type { BasicStoreEntityAuthenticationProvider } from '../../../../src/modules/authenticationProvider/authenticationProvider-types';

export const OIDC_CLIENT_SECRET = 'encrypted-oidc-client-secret-value';
export const OIDC_API_TOKEN = 'extra-conf-api-token-value';
export const SAML_PRIVATE_KEY = 'encrypted-saml-private-key-value';
export const SAML_IDP_CERTIFICATE = '-----BEGIN CERTIFICATE-----\nTUlJQ2lkcENlcnRpZmljYXRl\n-----END CERTIFICATE-----';

const userInfoMapping = { email_expr: 'user_info.email', name_expr: 'user_info.name' };
const groupsMapping = {
  default_groups: [],
  groups_expr: ['tokens.id_token.groups'],
  groups_mapping: [{ provider: 'soc-admins', platform: 'Administrators' }],
  auto_create_groups: false,
  prevent_default_groups: false,
  extend_platform_groups: false,
};
const organizationsMapping = {
  default_organizations: [],
  organizations_expr: [],
  organizations_mapping: [],
  auto_create_organizations: false,
};

export const oidcProvider = {
  id: 'acme-provider-id',
  internal_id: 'acme-provider-id',
  standard_id: 'authenticationprovider--1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d',
  entity_type: 'AuthenticationProvider',
  creator_id: ['creator-secret-id'],
  created_at: '2026-01-01T00:00:00.000Z',
  name: 'Acme SSO',
  description: 'Single sign-on of Acme',
  type: 'OIDC',
  enabled: true,
  configuration: {
    issuer: 'https://sso.acme.com',
    client_id: 'opencti',
    client_secret_encrypted: OIDC_CLIENT_SECRET,
    scopes: ['openid', 'email'],
    callback_url: 'https://opencti.acme.com/auth/acme-sso/callback',
    logout_remote: false,
    use_proxy: false,
    user_info_mapping: userInfoMapping,
    groups_mapping: groupsMapping,
    organizations_mapping: organizationsMapping,
    extra_conf: [
      { type: 'String', key: 'api_token', value: OIDC_API_TOKEN },
      { type: 'String', key: 'prompt', value: 'login' },
    ],
  },
} as unknown as BasicStoreEntityAuthenticationProvider;

export const samlProvider = {
  ...oidcProvider,
  id: 'legacy-provider-id',
  internal_id: 'legacy-provider-id',
  standard_id: 'authenticationprovider--6f5e4d3c-2b1a-4f9e-8d7c-6b5a4f3e2d1c',
  name: 'Legacy SAML',
  description: null,
  type: 'SAML',
  enabled: false,
  identifier_override: 'legacy',
  configuration: {
    issuer: 'opencti',
    entry_point: 'https://idp.acme.com/sso',
    idp_certificate: SAML_IDP_CERTIFICATE,
    private_key_encrypted: SAML_PRIVATE_KEY,
    logout_remote: false,
    want_assertions_signed: true,
    want_authn_response_signed: true,
    user_info_mapping: { email_expr: 'mail', name_expr: 'cn' },
    groups_mapping: { ...groupsMapping, groups_expr: [], groups_mapping: [] },
    organizations_mapping: organizationsMapping,
    extra_conf: [],
  },
} as unknown as BasicStoreEntityAuthenticationProvider;

export const ALL_AUTHENTICATION_PROVIDERS = [oidcProvider, samlProvider];
