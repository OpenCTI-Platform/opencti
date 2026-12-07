import bytes from 'bytes';
import nconf from 'nconf';
import { booleanConf, DEV_MODE } from '../config/conf';
import { stringArrayConf, stringListConf } from '../config/conf-utils';

const PUBLIC_AUTH_DOMAINS: string = nconf.get('app:public_dashboard_authorized_domains') ?? '';
export const getPublicAuthorizedDomainsFromConfiguration = () => {
  return PUBLIC_AUTH_DOMAINS.trim();
};

// Global HTTP hardening, fallback for the HTTP protections that do not define their own option.
// Disabled by default for now, it will be enabled by default in an upcoming version.
const HTTP_SECURE_BY_DEFAULT: boolean = booleanConf('app:http:secure_by_default', false);
export const isHttpSecureByDefault = () => {
  return HTTP_SECURE_BY_DEFAULT;
};

// Reverse proxies whose X-Forwarded-For header gives the client IP address, on top of loopback:
// IP addresses, CIDR ranges or the loopback, linklocal and uniquelocal names.
// An array in the configuration file, or a comma-separated string in the TRUST_PROXY_ADDRESSES environment variable.
const TRUST_PROXY_ADDRESSES_RAW: unknown = nconf.get('trust_proxy_addresses');
const TRUST_PROXY_ADDRESSES: string[] = stringListConf('trust_proxy_addresses');
export const getTrustProxyAddresses = () => {
  return TRUST_PROXY_ADDRESSES;
};
// Configured values that are not strings, left out of the list above: refused at startup.
// A falsy value (unset, null, false, 0, empty string) still means no listed proxy, as before.
const MALFORMED_TRUST_PROXY_ADDRESSES: unknown[] = Array.isArray(TRUST_PROXY_ADDRESSES_RAW)
  ? TRUST_PROXY_ADDRESSES_RAW.filter((entry) => typeof entry !== 'string')
  : (!TRUST_PROXY_ADDRESSES_RAW || typeof TRUST_PROXY_ADDRESSES_RAW === 'string' ? [] : [TRUST_PROXY_ADDRESSES_RAW]);
export const getMalformedTrustProxyAddresses = () => {
  return MALFORMED_TRUST_PROXY_ADDRESSES;
};

// When false, X-Forwarded-For is also trusted from every link-local and private (unique local) address.
const TRUST_ONLY_LISTED_PROXIES: boolean = booleanConf('app:http:trust_only_listed_proxies', HTTP_SECURE_BY_DEFAULT);
export const isTrustOnlyListedProxies = () => {
  return TRUST_ONLY_LISTED_PROXIES;
};

// When true, any website can read the public live streams from the browser of its visitors (Access-Control-Allow-Origin: *),
// including a platform only reachable from an internal network. Authenticated streams are never readable cross-origin.
const ALLOW_CROSS_ORIGIN_PUBLIC_STREAMS: boolean = booleanConf('app:http:allow_cross_origin_public_streams', !HTTP_SECURE_BY_DEFAULT);
export const isCrossOriginPublicStreamAllowed = () => {
  return ALLOW_CROSS_ORIGIN_PUBLIC_STREAMS;
};

const IS_HTTP_ALLOWED: boolean = booleanConf('app:allow_unsecure_http_resources', !HTTP_SECURE_BY_DEFAULT);
export const isUnsecureHttpResourceAllowed = () => {
  return IS_HTTP_ALLOWED;
};

// The script snippet is inline HTML: the CSP allows inline scripts only when a snippet is configured.
const IS_SCRIPT_SNIPPET_CONFIGURED: boolean = (nconf.get('app:script_snippet')?.trim() ?? '') !== '';
export const isScriptSnippetConfigured = () => {
  return IS_SCRIPT_SNIPPET_CONFIGURED;
};

// upgrade-insecure-requests also makes the browser load the platform's own resources over HTTPS,
// which breaks a platform served over plain HTTP: only an explicit app:allow_unsecure_http_resources=false sends it, not the switch.
const UPGRADE_INSECURE_REQUESTS: boolean = !booleanConf('app:allow_unsecure_http_resources', true);
export const isUpgradeInsecureRequestsEnabled = () => {
  return UPGRADE_INSECURE_REQUESTS;
};

export const isDevMode = () => {
  return DEV_MODE;
};

const RATE_PROTECTION_IP_SKIP_LIST: string[] = stringArrayConf('app:rate_protection:ip_skip_list');
export const getRateProtectionIpSkipList = () => {
  return RATE_PROTECTION_IP_SKIP_LIST;
};

const RATE_PROTECTION_IP_SKIP_RANGES: string[] = stringArrayConf('app:rate_protection:ip_skip_ranges');
export const getRateProtectionIpSkipRanges = () => {
  return RATE_PROTECTION_IP_SKIP_RANGES;
};

const RATE_PROTECTION_USER_AGENT_SKIP_PREFIXES: string[] = stringArrayConf('app:rate_protection:user_agent_skip_prefixes');
export const getRateProtectionUserAgentSkipPrefixes = () => {
  return RATE_PROTECTION_USER_AGENT_SKIP_PREFIXES;
};

const RATE_PROTECTION_TIME_WINDOW: number = nconf.get('app:rate_protection:time_window') ?? (HTTP_SECURE_BY_DEFAULT ? 60 : 1);
export const getRateProtectionTimeWindowMs = () => {
  return RATE_PROTECTION_TIME_WINDOW < 1 ? 1000 : RATE_PROTECTION_TIME_WINDOW * 1000;
};

const RATE_PROTECTION_MAX_REQUESTS: number = nconf.get('app:rate_protection:max_requests') ?? (HTTP_SECURE_BY_DEFAULT ? 30000 : 10000);
export const getRateProtectionMaxRequests = () => {
  return RATE_PROTECTION_MAX_REQUESTS;
};

// Limit of the JSON bodies (GraphQL, TAXII, REST), also applied to the GraphQL multipart 'operations' field.
const MAX_PAYLOAD_BODY_SIZE: string | number = nconf.get('app:max_payload_body_size') || (HTTP_SECURE_BY_DEFAULT ? '10mb' : '50mb');
export const getMaxPayloadBodySize = () => {
  return MAX_PAYLOAD_BODY_SIZE;
};
// Same limit in bytes, as parsed by express.json, for the TAXII API root to advertise what it accepts.
export const getMaxPayloadBodySizeInBytes = () => {
  return bytes.parse(MAX_PAYLOAD_BODY_SIZE);
};

// Number of redirects followed by the outgoing requests of the platform HTTP client (feeds, synchronizers, notifiers...).
// A value from a JSON file stays a string. Anything but a non-negative safe integer falls back to the default.
const HTTP_MAX_REDIRECTS_RAW: unknown = nconf.get('app:http:max_redirects');
const HTTP_MAX_REDIRECTS_CONF: string = String(HTTP_MAX_REDIRECTS_RAW).trim();
const HTTP_MAX_REDIRECTS_PARSED: number = /^\d+$/.test(HTTP_MAX_REDIRECTS_CONF) ? Number(HTTP_MAX_REDIRECTS_CONF) : NaN;
const IS_HTTP_MAX_REDIRECTS_VALID: boolean = Number.isSafeInteger(HTTP_MAX_REDIRECTS_PARSED);
const HTTP_MAX_REDIRECTS: number = IS_HTTP_MAX_REDIRECTS_VALID ? HTTP_MAX_REDIRECTS_PARSED : (HTTP_SECURE_BY_DEFAULT ? 5 : 21);
export const getHttpMaxRedirects = () => {
  return HTTP_MAX_REDIRECTS;
};
// Configured value replaced by the default, reported at startup so the admin knows it is not applied.
export const getInvalidHttpMaxRedirects = (): string | undefined => {
  const isConfigured = HTTP_MAX_REDIRECTS_RAW !== undefined && HTTP_MAX_REDIRECTS_CONF !== '';
  return isConfigured && !IS_HTTP_MAX_REDIRECTS_VALID ? HTTP_MAX_REDIRECTS_CONF : undefined;
};

// Node.js defaults keepAliveTimeout to 5s, which is lower than the idle timeout of most load
// balancers and reverse proxies (AWS ALB defaults to 60s). The platform then closes sockets the
// load balancer still considers usable, producing intermittent 502 for the clients. Defaulting
// above the usual 60s idle timeout removes the race for standard deployments.
const KEEP_ALIVE_TIMEOUT: number = nconf.get('app:keep_alive_timeout') ?? 65000;
export const getKeepAliveTimeout = () => {
  return KEEP_ALIVE_TIMEOUT;
};
