import { constants as bufferConstants } from 'node:buffer';
import { IngestionAuthType } from '../../generated/graphql';
import { FunctionalError } from '../../config/errors';
import { decryptValue, encryptValue, getPlatformCrypto } from '../../utils/platformCrypto';
import { memoize } from '../../utils/memoize';
import { verifyUriWithDenyList } from '../../utils/uriDenyList';
import { uriDenyList } from '../../config/uriDenyList';

// Largest response accepted from a feed source: a larger one cannot be decoded as a string anyway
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

export const verifyIngestionUri = (uri: string): void => {
  verifyUriWithDenyList(uri, uriDenyList(), 'This URI is not allowed for ingestion.');
};

// beforeRedirect option of the feed HTTP clients: checks the redirect target against the deny list.
// axios delegates redirect handling to the `follow-redirects` package, which enriches
// the options object with a `href` field (in addition to protocol/hostname/port/path)
// before invoking beforeRedirect. See follow-redirects `preservedUrlFields` / `spreadUrlObject`.
export const verifyIngestionRedirect = (options: Record<string, any>): void => {
  if (typeof options.href === 'string') {
    verifyIngestionUri(options.href);
  }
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
