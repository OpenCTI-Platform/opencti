import { afterEach, describe, expect, it } from 'vitest';
import { type ExportResult, ExportResultCode } from '@opentelemetry/core';
import { MeterProvider, type PushMetricExporter, type ResourceMetrics } from '@opentelemetry/sdk-metrics';
import { BatchExportingMetricReader } from '../../../src/telemetry/BatchExportingMetricReader';

type ExportedMetric = { name: string; values: number[] };

/**
 * Keeps what each export carried. The reader reuses its batch after an export,
 * so the datapoints are read here and not kept by reference.
 */
class CapturingExporter implements PushMetricExporter {
  exports: ExportedMetric[][] = [];

  export(metrics: ResourceMetrics, resultCallback: (result: ExportResult) => void): void {
    this.exports.push(metrics.scopeMetrics
      .flatMap((scopeMetric) => scopeMetric.metrics)
      .map((metric) => ({ name: metric.descriptor.name, values: metric.dataPoints.map((dataPoint) => dataPoint.value as number) })));
    resultCallback({ code: ExportResultCode.SUCCESS });
  }

  async forceFlush(): Promise<void> {}

  async shutdown(): Promise<void> {}
}

// The collect interval is driven by hand here, so the timers never fire on their own.
const runCollect = (reader: BatchExportingMetricReader) => (reader as unknown as { _doRunCollect: () => Promise<void> })._doRunCollect();

describe('BatchExportingMetricReader', () => {
  let provider: MeterProvider | undefined;

  afterEach(async () => {
    await provider?.shutdown();
    provider = undefined;
  });

  it('should export a metric that only appears after the first collection of the window', async () => {
    // GIVEN a gauge that reports nothing until something happens, next to one that always reports.
    // A gauge with no datapoint is absent from the collection, so the quiet one is missing
    // from the first collection of the window: this is how usage event counters behave.
    const exporter = new CapturingExporter();
    const reader = new BatchExportingMetricReader({ exporter });
    provider = new MeterProvider({ readers: [reader] });
    const meter = provider.getMeter('test');
    const alwaysThere = meter.createObservableGauge('always_there_count');
    alwaysThere.addCallback((observed) => observed.observe(1));
    let eventHappened = false;
    const onlyWhenUsed = meter.createObservableGauge('ui_usage_event_count');
    onlyWhenUsed.addCallback((observed) => {
      if (eventHappened) {
        observed.observe(3, { event: 'INVESTIGATION_OPENED' });
      }
    });

    // WHEN the window opens on a quiet collection and the event is reported afterwards
    await runCollect(reader);
    eventHappened = true;
    await runCollect(reader);
    await reader.forceFlush();

    // THEN the export carries the event, instead of dropping it with its cleared counter
    expect(exporter.exports).toHaveLength(1);
    const exported = exporter.exports[0];
    expect(exported.find((metric) => metric.name === 'ui_usage_event_count')?.values).toEqual([3]);
    // AND the metric collected since the first collection is still appended, not replaced
    expect(exported.find((metric) => metric.name === 'always_there_count')?.values).toEqual([1, 1]);
  });
});
