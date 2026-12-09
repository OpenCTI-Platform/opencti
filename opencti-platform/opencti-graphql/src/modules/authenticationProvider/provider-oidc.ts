import { getBaseUrl, getPlatformHttpProxyAgent } from '../../config/conf';
import type { Request } from 'express';
import { allowInsecureRequests, buildEndSessionUrl, ClientSecretBasic, customFetch, discovery as oidcDiscovery, fetchUserInfo, skipSubjectCheck } from 'openid-client';
import type { ClientAuth, CustomFetch } from 'openid-client';
import { fetch } from 'undici';
import type { AuthenticateOptions, StrategyOptionsWithRequest, VerifyFunctionWithRequest } from 'openid-client/passport';
import { Strategy as OpenIDStrategy } from 'openid-client/passport';
import type { AuthenticateCallback } from 'passport';
import * as R from 'ramda';
import { jwtDecode } from 'jwt-decode';
import { AuthType } from './providers-configuration';
import type { OidcStoreConfiguration, ProviderMeta } from './authenticationProvider-types';
import { type AuthenticationProviderLogger } from './providers-logger';
import { memoize } from '../../utils/memoize';
import { createMapper } from './mappings-utils';
import { flatExtraConf, retrieveSecrets } from './authenticationProvider-domain';
import { handleProviderLogin } from './providers';
import { decodeOidcState, encodeOidcState } from '../../http/httpUtils';

const buildProxiedFetch = (issuerUrl: URL): CustomFetch => {
  const dispatcher = getPlatformHttpProxyAgent(issuerUrl.toString(), true);
  return (url, options) => fetch(url, { ...options, dispatcher }) as Promise<Response>;
};

// openid-client v6 ignores token_endpoint_auth_method in metadata and defaults to client_secret_post
export const buildClientAuthentication = (
  logger: AuthenticationProviderLogger,
  extraConf: Record<string, unknown>,
  clientSecret: string,
): ClientAuth | undefined => {
  const method = extraConf.token_endpoint_auth_method;
  if (method === 'client_secret_basic') {
    return ClientSecretBasic(clientSecret);
  }
  if (method !== undefined && method !== 'client_secret_post') {
    logger.warn('Unsupported token_endpoint_auth_method, falling back to client_secret_post', { token_endpoint_auth_method: method });
  }
  return undefined;
};

// OpenID Connect Core 1.0 §5.3.2 states: "The sub Claim in the UserInfo Response MUST be
// verified to exactly match the sub Claim in the ID Token." openid-client exposes a
// skipSubjectCheck sentinel that disables this verification. We pass the ID token sub by
// default so the library runs the §5.3.2 check, and only fall back to skipSubjectCheck
// when the ID token is missing a sub, when the operator opts out via extra_conf, or when
// the ID token itself is not parseable (an older IdP returning a non-JWT access-token-only
// response reaches this verify before fetchUserInfo runs).
export const resolveExpectedSubject = (
  extraConf: Record<string, unknown>,
  idTokenSub: string | undefined,
): string | typeof skipSubjectCheck => {
  if (extraConf.skip_userinfo_subject_check === true) return skipSubjectCheck;
  return typeof idTokenSub === 'string' && idTokenSub.length > 0 ? idTokenSub : skipSubjectCheck;
};

export const createOpenIdStrategy = async (logger: AuthenticationProviderLogger, meta: ProviderMeta, conf: OidcStoreConfiguration) => {
  const secretsProvider = await retrieveSecrets(conf);
  const client_secret = await secretsProvider.mandatory('client_secret');
  const callbackURL = conf.callback_url || `${getBaseUrl()}/auth/${meta.identifier}/callback`;
  const extraConf = flatExtraConf(conf.extra_conf);
  const mapper = createMapper(conf);

  const issuer = new URL(conf.issuer);
  const customFetchImpl = conf.use_proxy ? buildProxiedFetch(issuer) : undefined;
  const clientAuthentication = buildClientAuthentication(logger, extraConf, client_secret);

  if (extraConf.skip_userinfo_subject_check === true) {
    logger.warn(
      'skip_userinfo_subject_check is enabled: the OIDC Core §5.3.2 UserInfo sub check is bypassed for this provider',
      { identifier: meta.identifier },
    );
  }

  const config = await oidcDiscovery(
    issuer,
    conf.client_id,
    {
      ...extraConf,
      client_secret,
    },
    clientAuthentication,
    {
      [customFetch]: customFetchImpl,
      execute: [allowInsecureRequests],
    },
  );

  const options: StrategyOptionsWithRequest = {
    config,
    scope: R.uniq(conf.scopes.length > 0 ? conf.scopes : ['openid', 'email', 'profile']).join(' '),
    callbackURL,
    passReqToCallback: true,
    ...extraConf,
  };

  const tryJwtDecode = (token: string | undefined) => {
    if (token) {
      try {
        return jwtDecode(token);
      } catch {
        return { error: 'Token is not a valid JWT' };
      }
    }
    return undefined;
  };

  const verify: VerifyFunctionWithRequest = async (req: Request, tokens, verified: AuthenticateCallback) => {
    logger.info('Successfully logged on IdP', {
      tokens: {
        access_token: tryJwtDecode(tokens.access_token),
        id_token: tryJwtDecode(tokens.id_token),
        refresh_token: tryJwtDecode(tokens.refresh_token),
      },
      scope: tokens.scope,
    });

    const sessionNonce = req.session?.nonce;
    const state = decodeOidcState(req.query?.state as string);
    if (sessionNonce !== state?.nonce) {
      logger.warn('Nonce mismatch in OIDC state parameter', { sessionNonce, stateNonce: state?.nonce });
      return verified(new Error('Invalid state parameter'));
    }

    try {
      // OIDC Core 1.0 §5.3.2: match the UserInfo sub against the ID token sub when both are available.
      // `tryJwtDecode` returns `{ error: ... }` without a `sub` on decode failures, so reading
      // `sub` directly surfaces the claim on success and falls through to skipSubjectCheck
      // otherwise, without conflating a decode-failure sentinel with a legitimate ID token
      // that happens to carry its own `error` claim.
      const idTokenClaims = tokens.id_token ? (tryJwtDecode(tokens.id_token) as { sub?: string } | undefined) : undefined;
      const idTokenSub = typeof idTokenClaims?.sub === 'string' ? idTokenClaims.sub : undefined;
      const expectedSubject = resolveExpectedSubject(extraConf, idTokenSub);

      const user_info = memoize(async () => {
        const userInfo = await fetchUserInfo(config, tokens.access_token, expectedSubject);
        logger.info('User info fetched', userInfo);
        return userInfo;
      });

      const context = {
        tokens: (name: string) => typeof tokens[name] === 'string' ? jwtDecode(tokens[name]) : undefined,
        user_info,
      };

      const providerLoginInfo = await mapper(context);
      const user = await handleProviderLogin(logger, providerLoginInfo);
      return verified(null, user);
    } catch (e) {
      const err = e instanceof Error ? e : Error(String(e));
      return verified(err);
    }
  };

  const openIDStrategy = new OpenIDStrategy(options, verify);

  const { audience } = conf;

  // Always override authorizationRequestParams to relay application state (referer)
  // through the OIDC state parameter, similar to how SAML uses RelayState.
  // With openid-client v6, the state parameter is no longer always generated
  // (PKCE is used instead), so we must set it explicitly to relay the referer.
  const originalParams = openIDStrategy.authorizationRequestParams.bind(openIDStrategy);
  openIDStrategy.authorizationRequestParams = (req: Request, options: AuthenticateOptions) => {
    const params = originalParams(req, options) as URLSearchParams;
    if (audience) {
      params.set('audience', audience);
    }

    const session = req.session;
    if (session) {
      const referer = session.referer ?? '';
      const { nonce, state } = encodeOidcState(referer);
      session.nonce = nonce;
      params.set('state', state);
      params.set('nonce', nonce);
    }
    return params;
  };

  const logout = (_: Request, callback: (err: Error | null, uri: string) => void) => {
    const logoutCallbackUrl = conf.logout_callback_url;
    const endSessionEndpoint = config.serverMetadata().end_session_endpoint;
    if (endSessionEndpoint) {
      const params: Record<string, string> = {};
      if (logoutCallbackUrl) {
        params.post_logout_redirect_uri = logoutCallbackUrl;
      }

      const logoutUrl = buildEndSessionUrl(config, params);
      return callback(null, logoutUrl.href);
    }

    const endpointUri = `${conf.issuer}/oidc/logout`;
    const url = new URL(endpointUri);

    if (logoutCallbackUrl) {
      url.searchParams.set('post_logout_redirect_uri', logoutCallbackUrl);
    }
    return callback(null, url.href);
  };
  Object.assign(openIDStrategy, { logout });

  return {
    strategy: openIDStrategy,
    auth_type: AuthType.AUTH_SSO,
    logout_remote: conf.logout_remote,
  };
};
