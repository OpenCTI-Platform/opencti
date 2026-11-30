import { describe, expect, it } from 'vitest';
import { APP_MODULE, classifyFrontendError, resolveRouteModule, toAppModule, toErrorDependency, toErrorFault } from './errorOrigin';

const relayError = (res: Record<string, unknown>) => Object.assign(new Error('Relay request failed'), { res });

describe('frontend error fault (RFC 0006)', () => {
  it('should classify a crash of the UI code as code', () => {
    expect(classifyFrontendError(new TypeError('value.split is not a function'))).toEqual({ fault: 'code' });
    expect(classifyFrontendError('a thrown string')).toEqual({ fault: 'code' });
    expect(classifyFrontendError(undefined)).toEqual({ fault: 'code' });
  });

  it('should classify a chunk that failed to load as an assets failure', () => {
    expect(classifyFrontendError(new TypeError('Failed to fetch dynamically imported module: https://opencti/static/Integrations-x1.js')))
      .toEqual({ fault: 'infra', dependency: 'assets' });
    expect(classifyFrontendError(new TypeError('Importing a module script failed.'))).toEqual({ fault: 'infra', dependency: 'assets' });
  });

  it('should classify a request that never got a response as an API failure', () => {
    expect(classifyFrontendError(new TypeError('Failed to fetch'))).toEqual({ fault: 'infra', dependency: 'api' });
    expect(classifyFrontendError(new TypeError('NetworkError when attempting to fetch resource.'))).toEqual({ fault: 'infra', dependency: 'api' });
    expect(classifyFrontendError(relayError({ status: 503 }))).toEqual({ fault: 'infra', dependency: 'api' });
  });

  it('should follow the backend classification of the errors the API returned', () => {
    expect(classifyFrontendError(relayError({ status: 200, errors: [{ extensions: { fault: 'input' } }] }))).toEqual({ fault: 'input' });
    expect(classifyFrontendError(relayError({ status: 200, errors: [{ extensions: { fault: 'code' } }] }))).toEqual({ fault: 'infra', dependency: 'api' });
    expect(classifyFrontendError({ data: { res: { errors: [{ extensions: { fault: 'input' } }] } } })).toEqual({ fault: 'input' });
  });

  it('should treat a mix of rejected input and failures as an API failure', () => {
    const mixed = relayError({ errors: [{ extensions: { fault: 'input' } }, { extensions: { fault: 'infra' } }] });
    expect(classifyFrontendError(mixed)).toEqual({ fault: 'infra', dependency: 'api' });
  });
});

describe('frontend entry module', () => {
  it('should resolve the module of the page', () => {
    expect(resolveRouteModule('/dashboard/integrations/available')).toBe(APP_MODULE.CATALOG);
    expect(resolveRouteModule('/dashboard/integrations/catalog/opencti-mitre')).toBe(APP_MODULE.CATALOG);
    expect(resolveRouteModule('/dashboard/integrations/deployed')).toBe(APP_MODULE.CONNECTOR);
  });

  it('should match under a base path', () => {
    expect(resolveRouteModule('/opencti/dashboard/integrations/available')).toBe(APP_MODULE.CATALOG);
  });

  it('should not match a page outside any module, or a prefix of a longer segment', () => {
    expect(resolveRouteModule('/dashboard/analyses/reports')).toBeUndefined();
    expect(resolveRouteModule('/dashboard/integrations/available-soon')).toBeUndefined();
    expect(resolveRouteModule('/public/dashboard')).toBeUndefined();
  });
});

describe('enum guards', () => {
  it('should only let through the values of the GraphQL enums', () => {
    expect(toAppModule('catalog')).toBe('catalog');
    expect(toAppModule('playbook')).toBeNull();
    expect(toErrorFault('infra')).toBe('infra');
    expect(toErrorFault('unknown')).toBeNull();
    expect(toErrorDependency('assets')).toBe('assets');
    expect(toErrorDependency(undefined)).toBeNull();
  });
});
