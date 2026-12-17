import http from 'node:http';
import https from 'node:https';
import axios, { AxiosHeaders, type AxiosRequestConfig, type HeadersDefaults, type RawAxiosRequestHeaders } from 'axios';
import { Agent as HttpAgent } from 'http';
import { Agent as HttpsAgent } from 'https';
import { getPlatformHttpProxyAgent } from '../config/conf';
import { fromBase64, isNotEmptyField } from '../database/utils';
import { getHttpMaxRedirects } from '../http/httpConfig';

export class OpenCTIHeaders extends AxiosHeaders {}

export interface Certificates {
  cert: string;
  key: string;
  ca: string;
}
export interface GetHttpClient {
  baseURL?: string;
  rejectUnauthorized?: boolean;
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

const buildHttpAgentOpts = (uri: string, baseURL: string | undefined, defaultHttpAgent: HttpAgent, defaultHttpsAgent: HttpsAgent) => {
  // If uri is already absolute (e.g. after a redirect), don't prepend baseURL
  // Using this regex avoids mis-detecting a `http://` fragment in the query string as a URI scheme
  const agentUri = (baseURL && !/^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//.test(uri)) ? `${baseURL}${uri}` : uri;
  return {
    httpAgent: getPlatformHttpProxyAgent(agentUri) ?? defaultHttpAgent,
    httpsAgent: getPlatformHttpProxyAgent(agentUri) ?? defaultHttpsAgent,
    proxy: false, // Disable direct proxy protocol in http adapter
  };
};
export const getHttpClient = ({
  baseURL, headers, rejectUnauthorized, timeout, responseType, certificates, auth, beforeRedirect, maxContentLength,
}: GetHttpClient) => {
  // Build a default https agent to force query options if no proxy is setup
  const cert = isNotEmptyField(certificates?.cert) ? fromBase64(certificates?.cert) : undefined;
  const key = isNotEmptyField(certificates?.key) ? fromBase64(certificates?.key) : undefined;
  const ca = isNotEmptyField(certificates?.ca) ? fromBase64(certificates?.ca) : undefined;
  const defaultHttpAgent = new http.Agent();
  const defaultHttpsAgent = new https.Agent({ rejectUnauthorized: rejectUnauthorized === true, cert, key, ca });
  // Create the default caller
  const caller = axios.create({
    baseURL,
    timeout,
    responseType,
    headers,
    auth,
    withCredentials: true,
    beforeRedirect,
    maxContentLength,
    maxRedirects: getHttpMaxRedirects(),
  });
  // Override methods to setup correct http agents
  return {
    call: (config: AxiosRequestConfig) => caller(config),
    get: async (url: string, opts: any = {}) => caller.get(url, { ...opts, ...buildHttpAgentOpts(url, baseURL, defaultHttpAgent, defaultHttpsAgent) }),
    post: async (url: string, data: object, opts: any = {}) => caller.post(url, data, { ...opts, ...buildHttpAgentOpts(url, baseURL, defaultHttpAgent, defaultHttpsAgent) }),
    delete: async (url: string, opts: any = {}) => caller.delete(url, { ...opts, ...buildHttpAgentOpts(url, baseURL, defaultHttpAgent, defaultHttpsAgent) }),
    head: async (url: string, opts: any = {}) => caller.head(url, { ...opts, ...buildHttpAgentOpts(url, baseURL, defaultHttpAgent, defaultHttpsAgent) }),
  };
};
