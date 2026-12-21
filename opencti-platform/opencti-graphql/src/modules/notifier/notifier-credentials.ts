import type { ConfigPresetImportCredential } from '../configPreset/import/configPreset-import-types';
import { isSameUriDestination, isSensitiveHeaderName, isSensitiveParameterName } from '../ingestion/ingestion-uri-credentials';
import { NOTIFIER_CONNECTOR_WEBHOOK } from './notifier-statics';

type WebhookPair = { attribute: string; value: string };
type NotifierConfiguration = Record<string, unknown>;

export const NOTIFIER_URL_CREDENTIAL_KEY = 'url';
export const notifierHeaderCredentialKey = (name: string) => `header:${name}`;
export const notifierParamCredentialKey = (name: string) => `param:${name}`;

export const NOTIFIER_DESTINATION_CHANGED_REASON = 'The URL points to another server: the stored credentials are not kept';

const pairsOf = (value: unknown): WebhookPair[] => (Array.isArray(value)
  ? value.filter((pair): pair is WebhookPair => !!pair && typeof pair.attribute === 'string' && typeof pair.value === 'string')
  : []);

const isSensitivePair = (pair: unknown, isSensitive: (name: string) => boolean) => {
  const attribute = (pair as { attribute?: unknown } | null)?.attribute;
  return typeof attribute === 'string' && isSensitive(attribute);
};

const blankSensitive = (pairs: unknown, isSensitive: (name: string) => boolean) => {
  return Array.isArray(pairs) ? pairs.map((pair) => (isSensitivePair(pair, isSensitive) ? { ...pair, value: '' } : pair)) : pairs;
};

export const isWebhookNotifier = (connectorId: string) => connectorId === NOTIFIER_CONNECTOR_WEBHOOK;

export const parseNotifierConfiguration = (configuration: string | undefined): NotifierConfiguration | undefined => {
  try {
    const parsed = JSON.parse(configuration ?? '');
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : undefined;
  } catch {
    return undefined;
  }
};

// The configuration a bundle carries: a webhook without its url (a Slack or Teams url holds its token), its sensitive headers and parameters blank
export const sanitizeExportedNotifierConfiguration = (connectorId: string, configuration: NotifierConfiguration): NotifierConfiguration => {
  if (!isWebhookNotifier(connectorId)) {
    return configuration;
  }
  const { url: _url, ...rest } = configuration;
  return {
    ...rest,
    ...('headers' in rest ? { headers: blankSensitive(rest.headers, isSensitiveHeaderName) } : {}),
    ...('params' in rest ? { params: blankSensitive(rest.params, isSensitiveParameterName) } : {}),
  };
};

interface NotifierTarget {
  notifier_connector_id: string;
  notifier_configuration: string;
}

const storedWebhookOf = (target?: NotifierTarget) => {
  return target && isWebhookNotifier(target.notifier_connector_id) ? parseNotifierConfiguration(target.notifier_configuration) : undefined;
};

const blankNames = (pairs: unknown, isSensitive: (name: string) => boolean) => {
  return [...new Set(pairsOf(pairs).filter(({ attribute, value }) => value === '' && isSensitive(attribute)).map(({ attribute }) => attribute))];
};

const storedValue = (stored: NotifierConfiguration | undefined, key: 'headers' | 'params', name: string) => {
  // The sender keeps the last of the pairs of a name: it is the value the notifier sends
  const matching = pairsOf(stored?.[key]).filter((pair) => pair.attribute === name);
  return matching.length > 0 ? matching[matching.length - 1].value : '';
};

// What the import asks for a webhook: its url when the bundle has none, and the sensitive headers and parameters the bundle has blank.
// A credential is stored when the notifier an overwrite targets holds it: it is kept unless a new value is given. A blank parameter can be empty
// on purpose, so it is offered, never required
export const notifierCredentials = (
  connectorId: string,
  configuration: NotifierConfiguration,
  target?: NotifierTarget,
): ConfigPresetImportCredential[] => {
  if (!isWebhookNotifier(connectorId)) {
    return [];
  }
  const stored = storedWebhookOf(target);
  const url = typeof configuration.url === 'string' && configuration.url !== '' ? [] : [{
    key: NOTIFIER_URL_CREDENTIAL_KEY,
    description: 'URL of the webhook',
    required: true,
    stored: typeof stored?.url === 'string' && stored.url !== '',
    secret: true,
    type: 'string',
  }];
  const headers = blankNames(configuration.headers, isSensitiveHeaderName).map((name) => ({
    key: notifierHeaderCredentialKey(name),
    description: `Value of the header ${name}`,
    required: true,
    stored: storedValue(stored, 'headers', name) !== '',
    secret: true,
    type: 'string',
  }));
  const params = blankNames(configuration.params, isSensitiveParameterName).map((name) => ({
    key: notifierParamCredentialKey(name),
    description: `Value of the parameter ${name}`,
    required: false,
    stored: storedValue(stored, 'params', name) !== '',
    secret: true,
    type: 'string',
  }));
  return [...url, ...headers, ...params];
};

// The configuration to write: the bundle one with the values given, else the ones the targeted notifier holds. A webhook moved to another server
// keeps none of its stored headers and parameters, so that a token never goes to a server it was not meant for
export const notifierConfigurationWithCredentials = (
  connectorId: string,
  configuration: NotifierConfiguration,
  credentials: ConfigPresetImportCredential[],
  givenValues: Record<string, string>,
  target?: NotifierTarget,
) => {
  if (!isWebhookNotifier(connectorId)) {
    return { configuration, missing: [], destinationChanged: false };
  }
  const given = Object.fromEntries(Object.entries(givenValues)
    .filter(([key, value]) => value !== '' && credentials.some((credential) => credential.key === key)));
  const stored = storedWebhookOf(target);
  const storedUrl = typeof stored?.url === 'string' ? stored.url : '';
  const url = (typeof configuration.url === 'string' && configuration.url !== '' ? configuration.url : given[NOTIFIER_URL_CREDENTIAL_KEY]) || storedUrl;
  const destinationChanged = !!stored && storedUrl !== '' && url !== '' && !isSameUriDestination(storedUrl, url);
  const kept = destinationChanged ? undefined : stored;
  const fill = (pairs: unknown, key: 'headers' | 'params', isSensitive: (name: string) => boolean, credentialKey: (name: string) => string) => {
    return Array.isArray(pairs)
      ? pairs.map((pair) => (pair?.value === '' && isSensitivePair(pair, isSensitive)
          ? { ...pair, value: given[credentialKey(pair.attribute)] || storedValue(kept, key, pair.attribute) }
          : pair))
      : pairs;
  };
  const filled: NotifierConfiguration = {
    ...configuration,
    ...(url ? { url } : {}),
    ...('headers' in configuration ? { headers: fill(configuration.headers, 'headers', isSensitiveHeaderName, notifierHeaderCredentialKey) } : {}),
    ...('params' in configuration ? { params: fill(configuration.params, 'params', isSensitiveParameterName, notifierParamCredentialKey) } : {}),
  };
  const valueOf = (key: string) => {
    if (key === NOTIFIER_URL_CREDENTIAL_KEY) return url;
    const pairs = pairsOf(key.startsWith('header:') ? filled.headers : filled.params);
    const name = key.slice(key.indexOf(':') + 1);
    return pairs.find((pair) => pair.attribute === name)?.value ?? '';
  };
  const missing = credentials.filter(({ key, required }) => required && !valueOf(key)).map(({ key }) => key);
  return { configuration: filled, missing, destinationChanged };
};
