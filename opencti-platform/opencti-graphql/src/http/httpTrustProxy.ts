import type { Express, NextFunction, Request, Response } from 'express';
import proxyAddr from 'proxy-addr';
import { logApp } from '../config/conf';
import { ConfigurationError } from '../config/errors';
import { getMalformedTrustProxyAddresses, getTrustProxyAddresses, isTrustOnlyListedProxies } from './httpConfig';

const LOOPBACK = 'loopback';
const PRIVATE_NETWORKS = ['linklocal', 'uniquelocal'];

const isValidProxyAddress = (address: string) => {
  try {
    proxyAddr.compile(address);
    return true;
  } catch {
    return false;
  }
};

const invalidTrustProxyAddresses = (invalidEntries: unknown[]) => {
  return ConfigurationError(
    'Invalid trust_proxy_addresses: each entry must be an IP address, a CIDR range, loopback, linklocal or uniquelocal',
    { invalid_entries: invalidEntries },
  );
};

/**
 * Express "trust proxy" setting: the proxies whose X-Forwarded-For, X-Forwarded-Proto and X-Forwarded-Host headers
 * give the client IP address (req.ip), protocol (req.protocol) and host (req.hostname).
 * Loopback and the listed proxies are always trusted, link-local and private addresses unless trustOnlyListedProxies.
 */
export const compileTrustedProxies = (listedProxies: string[], trustOnlyListedProxies: boolean) => {
  const invalidEntries = listedProxies.filter((address) => !isValidProxyAddress(address));
  if (invalidEntries.length > 0) {
    throw invalidTrustProxyAddresses(invalidEntries);
  }
  const trustedProxies = trustOnlyListedProxies ? [LOOPBACK, ...listedProxies] : [LOOPBACK, ...PRIVATE_NETWORKS, ...listedProxies];
  return proxyAddr.compile(trustedProxies);
};

/**
 * Validates trust_proxy_addresses at startup, before the platform initialization.
 */
export const checkTrustedProxies = () => {
  const malformedEntries = getMalformedTrustProxyAddresses();
  if (malformedEntries.length > 0) {
    throw invalidTrustProxyAddresses(malformedEntries);
  }
  compileTrustedProxies(getTrustProxyAddresses(), isTrustOnlyListedProxies());
};

const UNLISTED_PROXY_LOG_INTERVAL_MS = 3_600_000; // 1 hour
export const UNLISTED_PROXY_LOG_MAX_ENTRIES = 1000;

/**
 * While link-local and private addresses are trusted, log the unlisted addresses whose X-Forwarded-* headers are used,
 * so that administrators can list their proxies before only the listed proxies are trusted.
 * Each address is logged at most once per hour, and at most UNLISTED_PROXY_LOG_MAX_ENTRIES addresses are logged per hour.
 */
export const createUnlistedProxyWarning = (listedProxies: string[]) => {
  const isTrustedProxy = compileTrustedProxies(listedProxies, false);
  const isListedProxy = proxyAddr.compile([LOOPBACK, ...listedProxies]);
  const isPrivateNetwork = proxyAddr.compile(PRIVATE_NETWORKS);
  const findUnlistedProxies = (req: Request): Set<string> => {
    const unlistedProxies = new Set<string>();
    if (req.headers['x-forwarded-for'] !== undefined) {
      // Every proxy trusted today, from the platform to the client, without the client: all of them must be listed
      const trustedProxies = proxyAddr.all(req, isTrustedProxy).slice(0, -1);
      trustedProxies.forEach((address, index) => {
        if (!isListedProxy(address, index)) unlistedProxies.add(address);
      });
    }
    // X-Forwarded-Proto and X-Forwarded-Host are only read from the address connected to the platform
    if (req.headers['x-forwarded-proto'] !== undefined || req.headers['x-forwarded-host'] !== undefined) {
      const address = req.socket.remoteAddress;
      if (address && isPrivateNetwork(address, 0) && !isListedProxy(address, 0)) unlistedProxies.add(address);
    }
    return unlistedProxies;
  };
  // Ordered by last log: the first entry is the oldest one
  const lastLogs = new Map<string, number>();
  const shouldLog = (address: string, now: number) => {
    const lastLog = lastLogs.get(address);
    if (lastLog !== undefined && now - lastLog < UNLISTED_PROXY_LOG_INTERVAL_MS) return false;
    lastLogs.delete(address);
    // Forget the addresses logged more than an hour ago, the oldest first
    for (const [loggedAddress, loggedAt] of lastLogs) {
      if (now - loggedAt < UNLISTED_PROXY_LOG_INTERVAL_MS) break;
      lastLogs.delete(loggedAddress);
    }
    // Too many addresses logged within the hour: the new ones wait until an older one expires
    if (lastLogs.size >= UNLISTED_PROXY_LOG_MAX_ENTRIES) return false;
    lastLogs.set(address, now);
    return true;
  };
  return (req: Request, _res: Response, next: NextFunction) => {
    const now = Date.now();
    findUnlistedProxies(req).forEach((unlistedProxy) => {
      if (shouldLog(unlistedProxy, now)) {
        logApp.warn('[HTTP] An address that is not listed in trust_proxy_addresses sets the client IP address, protocol or host '
          + '(X-Forwarded-For, X-Forwarded-Proto, X-Forwarded-Host). Only loopback and trust_proxy_addresses will be trusted by default '
          + 'in an upcoming version, and these headers will then be ignored from this address. '
          + 'If it is one of your reverse proxies, add it to TRUST_PROXY_ADDRESSES. '
          + 'Otherwise, do not list it: an address that every client comes through (a Docker bridge gateway, a Kubernetes node) '
          + 'would let every client choose its IP address again.', { proxy_address: unlistedProxy });
      }
    });
    next();
  };
};

/**
 * Sets the trusted proxies of the application, and the warning about the unlisted ones.
 * Must run before the routes, the rate limit and the IP allow list, which read the client IP address.
 */
export const configureTrustedProxies = (app: Express) => {
  const listedProxies = getTrustProxyAddresses();
  const trustOnlyListedProxies = isTrustOnlyListedProxies();
  app.set('trust proxy', compileTrustedProxies(listedProxies, trustOnlyListedProxies));
  if (!trustOnlyListedProxies) {
    app.use(createUnlistedProxyWarning(listedProxies));
  }
};
