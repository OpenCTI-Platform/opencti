import * as api from '@opentelemetry/api';
import { internal, ExportResultCode, globalErrorHandler } from '@opentelemetry/core';
import { type MetricProducer, type PushMetricExporter } from '@opentelemetry/sdk-metrics';
import { type DataPoint, type ResourceMetrics, MetricReader } from '@opentelemetry/sdk-metrics';
import { emptyResource } from '@opentelemetry/resources';
import { UnknownError } from '../config/errors';
import { logApp } from '../config/conf';
import { pushAll } from '../utils/arrayUtil';
import { callWithTimeout, TimeoutError } from '../utils/promiseUtils';

const EMPTY_RESOURCE = emptyResource();

export type BatchExportingMetricReaderOptions = {
  exporter: PushMetricExporter;
  collectIntervalMillis?: number;
  exportIntervalMillis?: number;
  exportTimeoutMillis?: number;
  metricProducers?: MetricProducer[];
  collectCallback?: () => void;
};

export class BatchExportingMetricReader extends MetricReader {
  private _resourceMetrics: ResourceMetrics = { resource: EMPTY_RESOURCE, scopeMetrics: [] };

  private _intervalCollect?: ReturnType<typeof setInterval>;

  private _intervalExport?: ReturnType<typeof setInterval>;

  private readonly _exporter: PushMetricExporter;

  private readonly _collectInterval: number;

  private readonly _exportInterval: number;

  private readonly _exportTimeout: number;

  private _collectCallback: (() => void) | undefined;

  constructor(options: BatchExportingMetricReaderOptions) {
    super({
      aggregationSelector: options.exporter.selectAggregation?.bind(options.exporter),
      aggregationTemporalitySelector: options.exporter.selectAggregationTemporality?.bind(options.exporter),
      metricProducers: options.metricProducers,
    });
    if (options.exportIntervalMillis !== undefined && options.exportIntervalMillis <= 0) {
      throw Error('exportIntervalMillis must be greater than 0');
    }
    if (options.exportTimeoutMillis !== undefined && options.exportTimeoutMillis <= 0) {
      throw Error('exportTimeoutMillis must be greater than 0');
    }
    if (options.exportTimeoutMillis !== undefined && options.exportIntervalMillis !== undefined && options.exportIntervalMillis < options.exportTimeoutMillis) {
      throw Error('exportIntervalMillis must be greater than or equal to exportTimeoutMillis');
    }

    this._collectInterval = options.collectIntervalMillis ?? 60000;
    this._exportInterval = options.exportIntervalMillis ?? 60000;
    this._exportTimeout = options.exportTimeoutMillis ?? 30000;
    this._exporter = options.exporter;
    this._collectCallback = options.collectCallback;
  }

  private async _doRunCollect(): Promise<void> {
    const { resourceMetrics, errors } = await this.collect({ timeoutMillis: this._exportTimeout });
    if (errors.length > 0) {
      api.diag.error(
        'PeriodicExportingMetricReader: metrics collection errors',
        ...errors,
      );
    }
    const doCollect = async () => {
      if (this._resourceMetrics.resource !== EMPTY_RESOURCE) {
        // Append result
        this._appendToBatch(resourceMetrics);
        logApp.debug('[TELEMETRY] metrics collected.', { metrics: resourceMetrics.scopeMetrics.map((scopeMetric) => scopeMetric.metrics).flat() });
        if (this._collectCallback) {
          this._collectCallback();
        }
      } else {
        logApp.debug('[TELEMETRY] resource empty, metrics not collected.');
        this._resourceMetrics = resourceMetrics;
      }
    };

    // Avoid scheduling a promise to make the behavior more predictable and easier to test
    if (resourceMetrics.resource.asyncAttributesPending) {
      resourceMetrics.resource.waitForAsyncAttributes?.()
        .then(doCollect, (err: any) => api.diag.debug('Error while resolving async portion of resource: ', err));
    } else {
      await doCollect();
    }
  }

  /**
   * Append one collection to the batch exported at the end of the window.
   *
   * A metric with no datapoint is absent from a collection, so a gauge that
   * only reports what happened is missing from the batch when the first
   * collection of a window is quiet. Such a metric joins the batch on the
   * first collection that carries it, instead of having its datapoints
   * dropped until the next export.
   */
  private _appendToBatch(resourceMetrics: ResourceMetrics): void {
    resourceMetrics.scopeMetrics.forEach((collectedScope) => {
      const batchScope = this._resourceMetrics.scopeMetrics.find((scope) => scope.scope.name === collectedScope.scope.name
        && scope.scope.version === collectedScope.scope.version);
      if (!batchScope) {
        this._resourceMetrics.scopeMetrics.push(collectedScope);
        return;
      }
      collectedScope.metrics.forEach((collectedMetric) => {
        const batchMetric = batchScope.metrics.find((metric) => metric.descriptor.name === collectedMetric.descriptor.name);
        if (!batchMetric) {
          batchScope.metrics.push(collectedMetric);
          return;
        }
        pushAll(batchMetric.dataPoints, collectedMetric.dataPoints as DataPoint<any>[]);
      });
    });
  }

  private async _runExportOnce(): Promise<void> {
    try {
      await callWithTimeout(this._doRunExport(), this._exportTimeout);
    } catch (err: any) {
      if (err instanceof TimeoutError) {
        api.diag.error(
          'Export took longer than %s milliseconds and timed out.',
          this._exportTimeout,
        );
        return;
      }

      globalErrorHandler(err);
    }
  }

  private async _doRunExport(): Promise<void> {
    const doExport = async () => {
      const result = await internal._export(this._exporter, this._resourceMetrics);
      if (result.code !== ExportResultCode.SUCCESS) {
        throw UnknownError('PeriodicExportingMetricReader: metrics export failed', { cause: result.error });
      }
      this._resourceMetrics.resource = EMPTY_RESOURCE;
    };
    await doExport();
  }

  protected override onInitialized(): void {
    this._intervalCollect = setInterval(() => this._doRunCollect(), this._collectInterval).unref();
    // start running the interval as soon as this reader is initialized and keep handle for shutdown.
    this._intervalExport = setInterval(() => this._runExportOnce(), this._exportInterval).unref();
  }

  protected async onForceFlush(): Promise<void> {
    await this._runExportOnce();
    await this._exporter.forceFlush();
  }

  protected async onShutdown(): Promise<void> {
    if (this._intervalExport) {
      clearInterval(this._intervalExport);
    }
    if (this._intervalCollect) {
      clearInterval(this._intervalCollect);
    }
    await this._exporter.shutdown();
  }
}
