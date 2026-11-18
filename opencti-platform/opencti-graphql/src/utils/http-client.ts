import http from 'node:http';
import https from 'node:https';
import axios, { AxiosHeaders, type AxiosRequestConfig, type HeadersDefaults, type RawAxiosRequestHeaders } from 'axios';
import { Agent as HttpAgent } from 'http';
import { Agent as HttpsAgent } from 'https';
import { isIP } from 'node:net';
import { getPlatformHttpProxyAgent, TLS_REJECT_UNAUTHORIZED } from '../config/conf';
import { fromBase64, isNotEmptyField } from '../database/utils';
import { getHttpMaxRedirects } from '../http/httpConfig';
import { buildDestinationLookup, checkDestination, checkUrlDestination } from './internal-destination';

export class OpenCTIHeaders extends AxiosHeaders {}

export interface Certificates {
  cert: string;
  key: string;
  ca: string;
}
export interface GetHttpClient {
  baseURL?: string;
  rejectUnauthorized?: boolean | null;
  timeout?: number;
  responseType: 'json' | 'arraybuffer' | 'text' | 'stream';
  headers?: RawAxiosRequestHeaders | AxiosHeaders | Partial<HeadersDefaults>;
  certificates?: Certificates;
  auth?: {
    username: string;
    password: string;
  };
  beforeRedirect?: (options: Record<string, any>, responseDetails: Record<string, any>, requestDetails: Record<string, any>) => void;
  // Largest response body accepted, in bytes after decompression: axios stops reading and rejects beyond it
  maxContentLength?: number;
  // Destination configured by the platform administrator (XTM Hub, XTM One, RabbitMQ management...): internal networks are not checked
  trusted?: boolean;
  // Feature named in the logs and errors when the destination is an internal network address
  feature?: string;
}

// Extract the HTTP response from an axios-like error if present.
// Returns null when the error is not an HTTP response error.
// Usage: const httpErr = getResponseError(e); if (httpErr) { httpErr.status ... }
export interface HttpResponseError {
  status: number;
  data: any;
  headers: Record<string, any>;
  message: string;
}
export const getResponseError = (error: unknown): HttpResponseError | null => {
  if (axios.isAxiosError(error) && error.response) {
    return {
      status: error.response.status,
      data: error.response.data,
      headers: error.response.headers as Record<string, any>,
      message: error.message,
    };
  }
  return null;
};

// If uri is already absolute (e.g. after a redirect), don't prepend baseURL
// Using this regex avoids mis-detecting a `http://` fragment in the query string as a URI scheme
const toAbsoluteUri = (uri: string, baseURL: string | undefined) => ((baseURL && !/^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//.test(uri)) ? `${baseURL}${uri}` : uri);

const buildHttpAgentOpts = (uri: string, baseURL: string | undefined, defaultHttpAgent: HttpAgent, defaultHttpsAgent: HttpsAgent) => {
  const agentUri = toAbsoluteUri(uri, baseURL);
  return {
    httpAgent: getPlatformHttpProxyAgent(agentUri) ?? defaultHttpAgent,
    httpsAgent: getPlatformHttpProxyAgent(agentUri) ?? defaultHttpsAgent,
    proxy: false, // Disable direct proxy protocol in http adapter
  };
};
const DEFAULT_FEATURE = 'Outbound request';

type BeforeRedirect = NonNullable<GetHttpClient['beforeRedirect']>;

// The socket lookup checks the host names of every hop, redirects included: a hop given as an IP address is checked here
const buildGuardedBeforeRedirect = (feature: string, beforeRedirect: GetHttpClient['beforeRedirect']): BeforeRedirect => {
  return (options, responseDetails, requestDetails) => {
    const hostname = String(options.hostname ?? (typeof options.href === 'string' ? new URL(options.href).hostname : '')).replace(/^\[|\]$/g, '');
    if (isIP(hostname) !== 0) {
      checkDestination({ feature, hostname, address: hostname });
    }
    beforeRedirect?.(options, responseDetails, requestDetails);
  };
};

export const getHttpClient = ({
  baseURL, headers, rejectUnauthorized, timeout, responseType, certificates, auth, beforeRedirect, maxContentLength, trusted, feature,
}: GetHttpClient) => {
  // The checked feature, or undefined for a trusted client
  const guard = trusted ? undefined : (feature ?? DEFAULT_FEATURE);
  const lookup = guard !== undefined ? buildDestinationLookup(guard) : undefined;
  // Build a default https agent to force query options if no proxy is setup
  const cert = isNotEmptyField(certificates?.cert) ? fromBase64(certificates?.cert) : undefined;
  const key = isNotEmptyField(certificates?.key) ? fromBase64(certificates?.key) : undefined;
  const ca = isNotEmptyField(certificates?.ca) ? fromBase64(certificates?.ca) : undefined;
  // The socket lookup checks every resolved address of a host name before connecting to it
  const defaultHttpAgent = new http.Agent({ lookup } as http.AgentOptions);
  const defaultHttpsAgent = new https.Agent({ rejectUnauthorized: rejectUnauthorized ?? TLS_REJECT_UNAUTHORIZED, cert, key, ca, lookup } as https.AgentOptions);
  // call() keeps the Node.js default TLS options it always had: only the destination check is added
  const callHttpAgent = guard !== undefined ? new http.Agent({ lookup } as http.AgentOptions) : undefined;
  const callHttpsAgent = guard !== undefined ? new https.Agent({ lookup } as https.AgentOptions) : undefined;
  // Create the default caller
  const caller = axios.create({
    baseURL,
    timeout,
    responseType,
    headers,
    auth,
    withCredentials: true,
    beforeRedirect: guard !== undefined ? buildGuardedBeforeRedirect(guard, beforeRedirect) : beforeRedirect,
    maxContentLength,
    maxRedirects: getHttpMaxRedirects(),
  });
  // The socket lookup does not run for a host given as an IP address, nor behind a proxy, which resolves the host name itself
  const checkRequest = async (uri: string, viaProxy: boolean) => {
    if (guard !== undefined) {
      await checkUrlDestination(new URL(toAbsoluteUri(uri, baseURL)), guard, viaProxy);
    }
  };
  const isProxied = (uri: string) => getPlatformHttpProxyAgent(toAbsoluteUri(uri, baseURL)) !== undefined;
  // Override methods to setup correct http agents
  return {
    call: async (config: AxiosRequestConfig) => {
      // No proxy here, as before
      await checkRequest(config.url ?? '', false);
      return caller(guard !== undefined ? { ...config, httpAgent: callHttpAgent, httpsAgent: callHttpsAgent, proxy: false } : config);
    },
    get: async (url: string, opts: any = {}) => {
      await checkRequest(url, isProxied(url));
      return caller.get(url, { ...opts, ...buildHttpAgentOpts(url, baseURL, defaultHttpAgent, defaultHttpsAgent) });
    },
    post: async (url: string, data: object, opts: any = {}) => {
      await checkRequest(url, isProxied(url));
      return caller.post(url, data, { ...opts, ...buildHttpAgentOpts(url, baseURL, defaultHttpAgent, defaultHttpsAgent) });
    },
    delete: async (url: string, opts: any = {}) => {
      await checkRequest(url, isProxied(url));
      return caller.delete(url, { ...opts, ...buildHttpAgentOpts(url, baseURL, defaultHttpAgent, defaultHttpsAgent) });
    },
    head: async (url: string, opts: any = {}) => {
      await checkRequest(url, isProxied(url));
      return caller.head(url, { ...opts, ...buildHttpAgentOpts(url, baseURL, defaultHttpAgent, defaultHttpsAgent) });
    },
  };
};
