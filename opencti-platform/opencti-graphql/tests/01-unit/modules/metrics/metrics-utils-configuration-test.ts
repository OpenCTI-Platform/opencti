import { afterEach, describe, expect, it } from 'vitest';
import conf from '../../../../src/config/conf';
import { loadEntityMetricsConfiguration } from '../../../../src/modules/metrics/metrics-utils';

const metric = (attribute: string) => ({ attribute, name: attribute });

// app:schema_metrics is written by the operator: a value the platform cannot handle is a configuration problem.
describe('Entity metrics configuration', () => {
  const initial = conf.get('app:schema_metrics');

  afterEach(() => {
    conf.set('app:schema_metrics', initial);
    loadEntityMetricsConfiguration();
  });

  it('should answer a configuration error for several metrics on one entity', () => {
    conf.set('app:schema_metrics', { Organization: [metric('number_of_employees'), metric('revenue')] });
    expect(() => loadEntityMetricsConfiguration()).toThrow(expect.objectContaining({
      message: 'Several metric per entity is not supported yet',
      extensions: expect.objectContaining({
        code: 'CONFIGURATION_ERROR',
        data: expect.objectContaining({ http_status: 500, metricsEntity: 'Organization' }),
      }),
    }));
  });

  it('should accept one metric per entity', () => {
    conf.set('app:schema_metrics', { Organization: [metric('number_of_employees')] });
    expect(() => loadEntityMetricsConfiguration()).not.toThrow();
  });
});
