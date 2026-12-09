import { constants as bufferConstants } from 'node:buffer';
import { IngestionAuthType, IngestionLogLevel } from '../../generated/graphql';
import { DatabaseError, FunctionalError } from '../../config/errors';
import { decryptValue, encryptValue, getPlatformCrypto } from '../../utils/platformCrypto';
import { memoize } from '../../utils/memoize';
import { verifyUriWithDenyList } from '../../utils/uriDenyList';
import { uriDenyList } from '../../config/uriDenyList';
import { type IngestionLogEntry, redisGetIngestionLogHistory } from '../../database/redis';
import { booleanTrueFilter } from '../../utils/filtering/filtering-utils';
import conf from '../../config/conf';

// Timeout in ms of the HTTP requests sent to a feed source (RSS, TAXII, CSV, JSON), 5 minutes by default
export const FEED_REQUEST_TIMEOUT = conf.get('ingestion_manager:feed:request_timeout') || 300000;

// Largest response of a feed source read in memory: a larger one cannot be decoded as text, so its download stops as soon as it goes over
export const FEED_MAX_RESPONSE_SIZE = bufferConstants.MAX_STRING_LENGTH;

// Feed tests running at the same time on this node: each one reads a feed response in memory
export const MAX_CONCURRENT_FEED_TESTS = 2;
// Users with a feed test running on this node: one test at a time per user, so that no user takes every place
const feedTestUsers = new Set<string>();

export const runFeedTest = async <T>(user: { id: string }, test: () => Promise<T>): Promise<T> => {
  if (feedTestUsers.has(user.id)) {
    throw FunctionalError('A feed test of yours is already running, wait for it to end', { user_id: user.id });
  }
  if (feedTestUsers.size >= MAX_CONCURRENT_FEED_TESTS) {
    throw FunctionalError('Too many feed tests are running, try again in a moment', { max: MAX_CONCURRENT_FEED_TESTS });
  }
  feedTestUsers.add(user.id);
  try {
    return await test();
  } finally {
    feedTestUsers.delete(user.id);
  }
};

// Only a feed explicitly started is processed: polled by the ingestion manager, accepting pushes on the TAXII endpoint
export const isIngestionRunning = (ingestion: { ingestion_running?: boolean | null }) => ingestion.ingestion_running === true;

// Same rule as isIngestionRunning, as filters for the queries of the ingestion manager
export const runningIngestionsFilters = () => booleanTrueFilter('ingestion_running');

export const verifyIngestionUri = (uri: string): void => {
  verifyUriWithDenyList(uri, uriDenyList(), 'This URI is not allowed for ingestion.');
};

export const getIngestionKeyPair = memoize(async () => {
  const factory = await getPlatformCrypto();
  return factory.deriveAesKey(['ingestion', 'credentials'], 1);
});

export const encryptIngestionCredential = async (value: string | undefined | null) => {
  return encryptValue(await getIngestionKeyPair(), value);
};

export const decryptIngestionCredential = async (value: string | undefined | null) => {
  return decryptValue(await getIngestionKeyPair(), value);
};

export const isIngestionCredentialEncrypted = async (value: string): Promise<boolean> => {
  try {
    const keyPair = await getIngestionKeyPair();
    await keyPair.decrypt(Buffer.from(value, 'base64'));
    return true;
  } catch {
    return false;
  }
};

export const verifyIngestionAuthenticationContent = (authenticationType: string, authenticationValue: string) => {
  if (authenticationType && authenticationValue) {
    if (authenticationType === IngestionAuthType.Basic && authenticationValue.split(':').length !== 2) {
      throw FunctionalError('Username and password cannot have : character.', { authenticationType });
    }

    if (authenticationType === IngestionAuthType.Certificate && authenticationValue.split(':').length !== 3) {
      throw FunctionalError('Certificate, CA and Key cannot have : character.', { authenticationType });
    }
  }
};

export const removeAuthenticationCredentials = (authentication_type: IngestionAuthType | undefined | null, authentication_value: string | undefined | null) => {
  if (!authentication_value || !authentication_type) {
    return authentication_value;
  }
  if (authentication_type === IngestionAuthType.Bearer) {
    return 'undefined';
  }
  const authenticationValueSplit = authentication_value.split(':');
  if (authentication_type === IngestionAuthType.Basic) {
    return [authenticationValueSplit[0], 'undefined'].join(':');
  }
  if (authentication_type === IngestionAuthType.Certificate) {
    return [authenticationValueSplit[0], 'undefined', authenticationValueSplit[2]].join(':');
  }
  return authentication_value;
};

export const addAuthenticationCredentials = (currentValue: string | undefined | null, newValue: string | undefined | null, authType: IngestionAuthType) => {
  if (!newValue) {
    return currentValue;
  }
  if (!currentValue) {
    return newValue;
  }
  if (authType === IngestionAuthType.Bearer) {
    // For bearer, the entire value is just the token
    return newValue !== 'undefined' ? newValue : currentValue;
  }

  const currentParts = currentValue.split(':');
  const newParts = newValue.split(':');

  if (authType === IngestionAuthType.Basic) {
    // Basic auth format: username:password
    return [
      newParts[0],
      newParts[1] && newParts[1] !== 'undefined' ? newParts[1] : currentParts[1],
    ].join(':');
  }

  if (authType === IngestionAuthType.Certificate) {
    // Certificate format: cert:key:ca
    return [
      newParts[0],
      newParts[1] && newParts[1] !== 'undefined' ? newParts[1] : currentParts[1],
      newParts[2],
    ].join(':');
  }

  return currentValue;
};

// region ingestion feed logs (shared across TAXII, CSV, RSS, JSON... feed types)
const ingestionLogLevelFromString = (level: string): IngestionLogLevel => {
  switch (level) {
    case 'success':
      return IngestionLogLevel.Success;
    case 'info':
      return IngestionLogLevel.Info;
    case 'warn':
      return IngestionLogLevel.Warn;
    case 'error':
      return IngestionLogLevel.Error;
    default:
      throw DatabaseError('Unknown ingestion log level', { level });
  }
};

export const findIngestionLogsForFeed = async (feedId: string) => {
  const entries: IngestionLogEntry[] = await redisGetIngestionLogHistory(feedId);
  return entries.map(({ timestamp, level, ...others }) => ({
    timestamp: new Date(timestamp),
    level: ingestionLogLevelFromString(level),
    ...others,
  }));
};
// endregion
