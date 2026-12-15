import { afterEach, describe, expect, it, vi } from 'vitest';
import { logApp } from '../../../../../src/config/conf';
import { meterManager } from '../../../../../src/config/tracing';
import { countElastic, newPirEngineMetrics, reportPirBatchMetrics } from '../../../../../src/modules/pir/engine/pir-engine-metrics';

/**
 * Build the metrics of a batch of a PIR, with the given overrides.
 *
 * @param overrides The counters to set.
 * @returns The metrics of the batch.
 */
const batchMetrics = (overrides: Partial<ReturnType<typeof newPirEngineMetrics>> = {}) => ({
  ...newPirEngineMetrics('pir-id'),
  events: 12,
  elasticQueries: 3,
  flags: 2,
  unflags: 1,
  totalMs: 150,
  ...overrides,
});

describe('PIR engine metrics reporting', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  /**
   * Spy on the loggers and the meter, silencing them.
   *
   * @returns The spies.
   */
  const spyAll = () => ({
    debug: vi.spyOn(logApp, 'debug').mockImplementation(() => logApp),
    warn: vi.spyOn(logApp, 'warn').mockImplementation(() => logApp),
    meter: vi.spyOn(meterManager, 'pirManagerBatch').mockImplementation(() => {}),
  });

  it('logs a fast successful batch at debug level and records it in the meter', () => {
    const spies = spyAll();
    const metrics = batchMetrics();

    reportPirBatchMetrics(metrics, 10000);

    expect(spies.debug).toHaveBeenCalledTimes(1);
    expect(spies.debug).toHaveBeenCalledWith('[OPENCTI-MODULE] PIR manager batch', { pir_batch: metrics });
    expect(spies.warn).not.toHaveBeenCalled();
    expect(spies.meter).toHaveBeenCalledWith({
      pirId: 'pir-id',
      failed: false,
      events: 12,
      elasticQueries: 3,
      flags: 2,
      unflags: 1,
      durationMs: 150,
    });
  });

  it('warns that a failed batch failed', () => {
    const spies = spyAll();

    reportPirBatchMetrics(batchMetrics({ failed: true }), 10000);

    expect(spies.debug).toHaveBeenCalledTimes(1);
    expect(spies.warn).toHaveBeenCalledTimes(1);
    expect(spies.warn.mock.calls[0][0]).toBe('[OPENCTI-MODULE] PIR manager batch failed');
    expect(spies.meter).toHaveBeenCalledWith(expect.objectContaining({ failed: true }));
  });

  it('warns when a batch is slower than the manager interval', () => {
    const spies = spyAll();

    reportPirBatchMetrics(batchMetrics({ totalMs: 11000 }), 10000);

    expect(spies.warn).toHaveBeenCalledTimes(1);
    expect(spies.warn.mock.calls[0][0]).toBe('[OPENCTI-MODULE] PIR manager batch slower than the manager interval');
    expect(spies.meter).toHaveBeenCalledWith(expect.objectContaining({
      failed: false,
      durationMs: 11000,
    }));
  });

  it('counts each Elasticsearch call and its duration in countElastic', () => {
    const metrics = newPirEngineMetrics('pir-id');
    const onDone = countElastic(metrics);

    onDone(40);
    onDone(2);

    expect(metrics.elasticQueries).toBe(2);
    expect(metrics.elasticMs).toBe(42);
  });
});
