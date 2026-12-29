import { describe, expect, it } from 'vitest';
import {
  NOTIFIER_DESTINATION_CHANGED_REASON,
  notifierConfigurationWithCredentials,
  notifierCredentials,
  sanitizeExportedNotifierConfiguration,
} from '../../../../src/modules/notifier/notifier-credentials';
import { NOTIFIER_CONNECTOR_EMAIL, NOTIFIER_CONNECTOR_WEBHOOK } from '../../../../src/modules/notifier/notifier-statics';

const webhook = {
  verb: 'POST',
  url: 'https://hooks.example.com/services/secret',
  template: 'hello',
  headers: [{ attribute: 'Authorization', value: 'Bearer secret' }, { attribute: 'Content-Type', value: 'application/json' }],
  params: [{ attribute: 'token', value: 'param-secret' }, { attribute: 'page', value: '2' }],
};
const bundleWebhook = {
  verb: 'POST',
  template: 'hello',
  headers: [{ attribute: 'Authorization', value: '' }, { attribute: 'Content-Type', value: 'application/json' }],
  params: [{ attribute: 'token', value: '' }, { attribute: 'page', value: '2' }],
};
const target = (configuration: Record<string, unknown>, connectorId = NOTIFIER_CONNECTOR_WEBHOOK) => ({
  notifier_connector_id: connectorId,
  notifier_configuration: JSON.stringify(configuration),
});
const urlCredential = { key: 'url', description: 'URL of the webhook', required: true, stored: false, secret: true, type: 'string' };

describe('sanitizeExportedNotifierConfiguration', () => {
  it('leaves an email notifier untouched', () => {
    const configuration = { title: 'Alert', template: 'Hello', url: 'kept' };
    expect(sanitizeExportedNotifierConfiguration(NOTIFIER_CONNECTOR_EMAIL, configuration)).toEqual(configuration);
  });

  it('removes the url of a webhook and blanks its sensitive headers and parameters only', () => {
    expect(sanitizeExportedNotifierConfiguration(NOTIFIER_CONNECTOR_WEBHOOK, webhook)).toEqual({
      verb: 'POST',
      template: 'hello',
      headers: [{ attribute: 'Authorization', value: '' }, { attribute: 'Content-Type', value: 'application/json' }],
      params: [{ attribute: 'token', value: '' }, { attribute: 'page', value: '2' }],
    });
  });

  it('blanks a sensitive header written as in a curl command and trims a legacy verb, as the sender does', () => {
    const legacy = { ...webhook, verb: ' DELETE', headers: [{ attribute: 'X-Auth: ', value: 'secret' }] };
    expect(sanitizeExportedNotifierConfiguration(NOTIFIER_CONNECTOR_WEBHOOK, legacy)).toMatchObject({
      verb: 'DELETE',
      headers: [{ attribute: 'X-Auth: ', value: '' }],
    });
  });

  it('does not add headers or parameters a webhook does not have', () => {
    expect(sanitizeExportedNotifierConfiguration(NOTIFIER_CONNECTOR_WEBHOOK, { verb: 'GET', url: 'https://a.example.com', template: '' }))
      .toEqual({ verb: 'GET', template: '' });
  });
});

describe('notifierCredentials', () => {
  it('asks nothing for a notifier that is not a webhook', () => {
    expect(notifierCredentials(NOTIFIER_CONNECTOR_EMAIL, { title: 'Alert' })).toEqual([]);
  });

  it('asks the url, the blank sensitive headers (required) and the blank sensitive parameters (optional)', () => {
    expect(notifierCredentials(NOTIFIER_CONNECTOR_WEBHOOK, bundleWebhook)).toEqual([
      urlCredential,
      { key: 'header:Authorization', description: 'Value of the header Authorization', required: true, stored: false, secret: true, type: 'string' },
      { key: 'param:token', description: 'Value of the parameter token', required: false, stored: false, secret: true, type: 'string' },
    ]);
  });

  it('does not ask the url when the bundle has one', () => {
    expect(notifierCredentials(NOTIFIER_CONNECTOR_WEBHOOK, { ...bundleWebhook, url: 'https://a.example.com' }).map(({ key }) => key))
      .toEqual(['header:Authorization', 'param:token']);
  });

  it('flags as stored what the targeted webhook holds', () => {
    const credentials = notifierCredentials(NOTIFIER_CONNECTOR_WEBHOOK, bundleWebhook, target(webhook));
    expect(credentials.map(({ key, stored }) => [key, stored])).toEqual([['url', true], ['header:Authorization', true], ['param:token', true]]);
  });

  it('compares header names as the sender sends them, case-insensitive, and parameter names exactly', () => {
    const bundle = { ...bundleWebhook, headers: [{ attribute: 'X-Auth:', value: '' }, { attribute: 'Authorization', value: '' }] };
    const stored = target({ ...webhook, headers: [{ attribute: 'x-auth', value: 'a' }, { attribute: 'authorization', value: 'b' }], params: [{ attribute: 'Token', value: 'c' }] });
    expect(notifierCredentials(NOTIFIER_CONNECTOR_WEBHOOK, bundle, stored).map(({ key, stored: isStored }) => [key, isStored]))
      .toEqual([['url', true], ['header:X-Auth', true], ['header:Authorization', true], ['param:token', false]]);
  });

  it('flags nothing as stored for a target that is not a webhook or holds blank values', () => {
    const emailTarget = target({ title: 'Alert' }, NOTIFIER_CONNECTOR_EMAIL);
    expect(notifierCredentials(NOTIFIER_CONNECTOR_WEBHOOK, bundleWebhook, emailTarget).every(({ stored }) => !stored)).toBe(true);
    const blankTarget = target({ ...webhook, url: '', headers: [{ attribute: 'Authorization', value: '' }], params: [] });
    expect(notifierCredentials(NOTIFIER_CONNECTOR_WEBHOOK, bundleWebhook, blankTarget).every(({ stored }) => !stored)).toBe(true);
  });
});

describe('notifierConfigurationWithCredentials', () => {
  it('returns a notifier that is not a webhook as is', () => {
    const configuration = { title: 'Alert' };
    expect(notifierConfigurationWithCredentials(NOTIFIER_CONNECTOR_EMAIL, configuration, [], {})).toEqual({ configuration, missing: [], destinationChanged: false });
  });

  it('fills the url and the values given', () => {
    const credentials = notifierCredentials(NOTIFIER_CONNECTOR_WEBHOOK, bundleWebhook);
    const result = notifierConfigurationWithCredentials(NOTIFIER_CONNECTOR_WEBHOOK, bundleWebhook, credentials, {
      url: 'https://hooks.example.com/new',
      'header:Authorization': 'Bearer given',
      'param:token': 'given-token',
      unknown: 'ignored',
    });
    expect(result).toEqual({
      configuration: {
        ...bundleWebhook,
        url: 'https://hooks.example.com/new',
        headers: [{ attribute: 'Authorization', value: 'Bearer given' }, { attribute: 'Content-Type', value: 'application/json' }],
        params: [{ attribute: 'token', value: 'given-token' }, { attribute: 'page', value: '2' }],
      },
      missing: [],
      destinationChanged: false,
    });
  });

  it('lists the required credentials that are still missing, never an optional parameter', () => {
    const credentials = notifierCredentials(NOTIFIER_CONNECTOR_WEBHOOK, bundleWebhook);
    const result = notifierConfigurationWithCredentials(NOTIFIER_CONNECTOR_WEBHOOK, bundleWebhook, credentials, {});
    expect(result.missing).toEqual(['url', 'header:Authorization']);
    expect(result.configuration).not.toHaveProperty('url');
    expect(notifierConfigurationWithCredentials(NOTIFIER_CONNECTOR_WEBHOOK, bundleWebhook, credentials, { url: 'https://a.example.com', 'header:Authorization': 'x' }).missing).toEqual([]);
  });

  it('keeps the stored url, headers and parameters of the target when nothing is given', () => {
    const stored = target(webhook);
    const credentials = notifierCredentials(NOTIFIER_CONNECTOR_WEBHOOK, bundleWebhook, stored);
    const result = notifierConfigurationWithCredentials(NOTIFIER_CONNECTOR_WEBHOOK, bundleWebhook, credentials, {}, stored);
    expect(result.missing).toEqual([]);
    expect(result.destinationChanged).toBe(false);
    expect(result.configuration).toEqual({ ...bundleWebhook, url: webhook.url, headers: webhook.headers, params: webhook.params });
  });

  it('keeps the last stored value of a repeated header, the one the notifier sends', () => {
    const stored = target({ ...webhook, headers: [{ attribute: 'Authorization', value: 'Bearer old' }, { attribute: 'Authorization', value: 'Bearer current' }] });
    const credentials = notifierCredentials(NOTIFIER_CONNECTOR_WEBHOOK, bundleWebhook, stored);
    const result = notifierConfigurationWithCredentials(NOTIFIER_CONNECTOR_WEBHOOK, bundleWebhook, credentials, {}, stored);
    expect(result.configuration.headers).toEqual([{ attribute: 'Authorization', value: 'Bearer current' }, { attribute: 'Content-Type', value: 'application/json' }]);
  });

  it('keeps a stored header written in another case, and fills a curl-style header from its normalized name', () => {
    const bundle = { ...bundleWebhook, headers: [{ attribute: 'Authorization', value: '' }, { attribute: 'X-Auth:', value: '' }] };
    const stored = target({ ...webhook, headers: [{ attribute: 'authorization', value: 'Bearer stored' }] });
    const credentials = notifierCredentials(NOTIFIER_CONNECTOR_WEBHOOK, bundle, stored);
    const result = notifierConfigurationWithCredentials(NOTIFIER_CONNECTOR_WEBHOOK, bundle, credentials, { 'header:X-Auth': 'given' }, stored);
    expect(result.missing).toEqual([]);
    expect(result.configuration.headers).toEqual([{ attribute: 'Authorization', value: 'Bearer stored' }, { attribute: 'X-Auth:', value: 'given' }]);
  });

  it('leaves a pair whose attribute is not a string to the validation of the connector', () => {
    const malformed = { ...bundleWebhook, params: [{ attribute: 123, value: '' }] };
    expect(sanitizeExportedNotifierConfiguration(NOTIFIER_CONNECTOR_WEBHOOK, malformed).params).toEqual([{ attribute: 123, value: '' }]);
    const credentials = notifierCredentials(NOTIFIER_CONNECTOR_WEBHOOK, malformed);
    expect(() => notifierConfigurationWithCredentials(NOTIFIER_CONNECTOR_WEBHOOK, malformed, credentials, {})).not.toThrow();
  });

  it('prefers a value given over the stored one', () => {
    const stored = target(webhook);
    const credentials = notifierCredentials(NOTIFIER_CONNECTOR_WEBHOOK, bundleWebhook, stored);
    const result = notifierConfigurationWithCredentials(NOTIFIER_CONNECTOR_WEBHOOK, bundleWebhook, credentials, { 'header:Authorization': 'Bearer new' }, stored);
    expect((result.configuration.headers as { value: string }[])[0].value).toBe('Bearer new');
  });

  it('keeps the stored values when the given url points to the same server', () => {
    const stored = target(webhook);
    const credentials = notifierCredentials(NOTIFIER_CONNECTOR_WEBHOOK, bundleWebhook, stored);
    const result = notifierConfigurationWithCredentials(NOTIFIER_CONNECTOR_WEBHOOK, bundleWebhook, credentials, { url: 'https://hooks.example.com/other/path' }, stored);
    expect(result.destinationChanged).toBe(false);
    expect(result.configuration.url).toBe('https://hooks.example.com/other/path');
    expect((result.configuration.headers as { value: string }[])[0].value).toBe('Bearer secret');
  });

  it('drops the stored headers and parameters when the url points to another server, and reports what is missing', () => {
    const stored = target(webhook);
    const credentials = notifierCredentials(NOTIFIER_CONNECTOR_WEBHOOK, bundleWebhook, stored);
    const result = notifierConfigurationWithCredentials(NOTIFIER_CONNECTOR_WEBHOOK, bundleWebhook, credentials, { url: 'https://other.example.org/hook' }, stored);
    expect(result.destinationChanged).toBe(true);
    expect(result.missing).toEqual(['header:Authorization']);
    expect(result.configuration).toMatchObject({
      url: 'https://other.example.org/hook',
      headers: [{ attribute: 'Authorization', value: '' }, { attribute: 'Content-Type', value: 'application/json' }],
      params: [{ attribute: 'token', value: '' }, { attribute: 'page', value: '2' }],
    });
    expect(JSON.stringify(result.configuration)).not.toMatch(/secret/);
    expect(NOTIFIER_DESTINATION_CHANGED_REASON).toContain('another server');
  });

  it('keeps the given values when the url points to another server', () => {
    const stored = target(webhook);
    const credentials = notifierCredentials(NOTIFIER_CONNECTOR_WEBHOOK, bundleWebhook, stored);
    const result = notifierConfigurationWithCredentials(NOTIFIER_CONNECTOR_WEBHOOK, bundleWebhook, credentials, { url: 'https://other.example.org/hook', 'header:Authorization': 'Bearer new' }, stored);
    expect(result.missing).toEqual([]);
    expect((result.configuration.headers as { value: string }[])[0].value).toBe('Bearer new');
  });

  it('keeps the url of the bundle when it has one', () => {
    const withUrl = { ...bundleWebhook, url: 'https://bundle.example.com/hook' };
    const credentials = notifierCredentials(NOTIFIER_CONNECTOR_WEBHOOK, withUrl);
    const result = notifierConfigurationWithCredentials(NOTIFIER_CONNECTOR_WEBHOOK, withUrl, credentials, { url: 'https://given.example.com' });
    expect(result.configuration.url).toBe('https://bundle.example.com/hook');
  });
});
