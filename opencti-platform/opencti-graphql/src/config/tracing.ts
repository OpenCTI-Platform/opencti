import { MeterProvider, type IMetricReader, PeriodicExportingMetricReader } from '@opentelemetry/sdk-metrics';
import { type Counter, type Histogram, type UpDownCounter, ValueType, SpanKind } from '@opentelemetry/api';
// eslint-disable-next-line @typescript-eslint/ban-ts-comment
// @ts-ignore
import nodeMetrics from 'opentelemetry-node-metrics';
import { OTLPMetricExporter } from '@opentelemetry/exporter-metrics-otlp-http';
import nconf from 'nconf';
import { PrometheusExporter } from '@opentelemetry/exporter-prometheus';
import type { Gauge } from '@opentelemetry/api';
import { ATTR_ENDUSER_ID } from '../telemetry/semantic-conventions';
import { registerOtelDiagLogger, sanitizeExporterUrl } from '../telemetry/otel-diag-logger';
import type { AuthContext, AuthUser } from '../types/user';
import { ENABLED_METRICS, ENABLED_TRACING, logApp } from './conf';

// Export failures of the OTLP exporters are only reported through the OpenTelemetry diag API:
// route them to the platform logs whenever tracing or metrics are enabled.
if (ENABLED_TRACING || ENABLED_METRICS) {
  registerOtelDiagLogger(logApp);
}

class MeterManager {
  meterProvider: MeterProvider;

  private requests: Counter | null = null;

  private sentEmails: Counter | null = null;

  private errors: Counter | null = null;

  private latencyHistogram: Histogram | null = null;

  private lockWaitHistogram: Histogram | null = null;

  private lockContentions: Counter | null = null;

  private ingestionDeduplications: Counter | null = null;

  private migrationDurationHistogram: Histogram | null = null;

  private pirManagerBatches: Counter | null = null;

  private pirManagerEvents: Counter | null = null;

  private pirManagerElasticQueries: Counter | null = null;

  private pirManagerFlags: Counter | null = null;

  private pirManagerUnflags: Counter | null = null;

  private pirManagerBatchDurationHistogram: Histogram | null = null;

  private directBulkGauge: Gauge | null = null;

  private sideBulkGauge: Gauge | null = null;

  private wsSockets: UpDownCounter | null = null;

  private wsSubscriptions: UpDownCounter | null = null;

  private wsSocketMaxSubscriptionsHistogram: Histogram | null = null;

  private wsSocketMaxPendingSubscribeHistogram: Histogram | null = null;

  private sessionPresenceConnectionsGauge: Gauge | null = null;

  private sessionPresenceLastDisconnections: Counter | null = null;

  private sessionPresenceChecks: Counter | null = null;

  constructor(meterProvider: MeterProvider) {
    this.meterProvider = meterProvider;
  }

  request(attributes: any) {
    this.requests?.add(1, attributes);
  }

  emailSent(attributes: any) {
    this.sentEmails?.add(1, attributes);
  }

  error(attributes: any) {
    this.errors?.add(1, attributes);
  }

  latency(val: number, attributes: any) {
    this.latencyHistogram?.record(val, attributes);
  }

  lockWait(val: number, attributes?: any) {
    this.lockWaitHistogram?.record(val, attributes);
  }

  lockContention(attributes?: any) {
    this.lockContentions?.add(1, attributes);
  }

  ingestionDeduplication(attributes: { entityType: string; userId: string; result: 'skipped' | 'imported' }) {
    this.ingestionDeduplications?.add(1, {
      'opencti.entity.type': attributes.entityType,
      [ATTR_ENDUSER_ID]: attributes.userId,
      'opencti.deduplication.result': attributes.result,
    });
  }

  migrationDuration(val: number, attributes: {
    migrationTitle: string;
    status: 'success' | 'failed';
  }) {
    this.migrationDurationHistogram?.record(val, {
      'opencti.migration.title': attributes.migrationTitle,
      'opencti.migration.status': attributes.status,
    });
  }

  /**
   * Record the metrics of one batch of the PIR manager for one PIR.
   *
   * @param attributes The PIR id, whether the batch failed, and its counts and duration.
   */
  pirManagerBatch(attributes: {
    pirId: string;
    failed: boolean;
    events: number;
    elasticQueries: number;
    flags: number;
    unflags: number;
    durationMs: number;
  }) {
    const pirAttributes = { 'opencti.pir.id': attributes.pirId };
    const batchAttributes = {
      ...pirAttributes,
      'opencti.pir.batch.status': attributes.failed ? 'failed' : 'success',
    };
    this.pirManagerBatches?.add(1, batchAttributes);
    this.pirManagerEvents?.add(attributes.events, pirAttributes);
    this.pirManagerElasticQueries?.add(attributes.elasticQueries, pirAttributes);
    this.pirManagerFlags?.add(attributes.flags, pirAttributes);
    this.pirManagerUnflags?.add(attributes.unflags, pirAttributes);
    this.pirManagerBatchDurationHistogram?.record(attributes.durationMs, batchAttributes);
  }

  directBulk(val: number, attributes: any) {
    this.directBulkGauge?.record(val, attributes);
  }

  sideBulk(val: number, attributes: any) {
    this.sideBulkGauge?.record(val, attributes);
  }

  // WebSocket subscriptions: no per-socket or per-user attribute, so the cardinality does not depend on the traffic
  wsSocketOpened() {
    this.wsSockets?.add(1);
  }

  wsSocketClosed(maxSubscriptions: number, maxPendingSubscribe: number) {
    this.wsSockets?.add(-1);
    this.wsSocketMaxSubscriptionsHistogram?.record(maxSubscriptions);
    this.wsSocketMaxPendingSubscribeHistogram?.record(maxPendingSubscribe);
  }

  wsSubscriptionsChanged(delta: number) {
    this.wsSubscriptions?.add(delta);
  }

  sessionPresenceConnections(val: number) {
    this.sessionPresenceConnectionsGauge?.record(val);
  }

  sessionPresenceLastDisconnection() {
    this.sessionPresenceLastDisconnections?.add(1);
  }

  sessionPresenceCheck(result: 'alive' | 'logout' | 'released') {
    this.sessionPresenceChecks?.add(1, { 'opencti.session_presence.result': result });
  }

  registerMetrics() {
    const meter = this.meterProvider.getMeter('opencti-api');
    // - Basic counters
    this.sentEmails = meter.createCounter('opencti_sent_email', {
      valueType: ValueType.INT,
      description: 'Counts total number of email sent',
    });
    this.requests = meter.createCounter('opencti_api_requests', {
      valueType: ValueType.INT,
      description: 'Counts total number of requests',
    });
    this.errors = meter.createCounter('opencti_api_errors', {
      valueType: ValueType.INT,
      description: 'Counts total number of errors',
    });
    this.lockContentions = meter.createCounter('opencti_lock_contentions', {
      valueType: ValueType.INT,
      description: 'Counts lock acquisitions that needed more than one attempt',
    });
    this.ingestionDeduplications = meter.createCounter('opencti_ingestion_deduplication', {
      valueType: ValueType.INT,
      description: 'Counts imports checked against a deduplication rule, skipped or imported',
    });
    this.wsSockets = meter.createUpDownCounter('opencti_ws_sockets', {
      valueType: ValueType.INT,
      description: 'Number of open GraphQL WebSocket connections',
    });
    this.wsSubscriptions = meter.createUpDownCounter('opencti_ws_subscriptions', {
      valueType: ValueType.INT,
      description: 'Number of active GraphQL WebSocket subscriptions',
    });
    this.sessionPresenceLastDisconnections = meter.createCounter('opencti_session_presence_last_disconnections', {
      valueType: ValueType.INT,
      description: 'Counts the sessions left without any tab connection, starting their grace period',
    });
    this.sessionPresenceChecks = meter.createCounter('opencti_session_presence_checks', {
      valueType: ValueType.INT,
      description: 'Counts the checks of the abandoned sessions, by result: alive (a tab came back, or its grace period is not over), logout, released (already expired, or logout off)',
    });
    this.pirManagerBatches = meter.createCounter('opencti_pir_manager_batches', {
      valueType: ValueType.INT,
      description: 'Counts the batches of stream events studied by the PIR manager, by PIR and status',
    });
    this.pirManagerEvents = meter.createCounter('opencti_pir_manager_events', {
      valueType: ValueType.INT,
      description: 'Counts the stream events read by the PIR manager, by PIR',
    });
    this.pirManagerElasticQueries = meter.createCounter('opencti_pir_manager_elastic_queries', {
      valueType: ValueType.INT,
      description: 'Counts the Elasticsearch list calls made by the PIR manager, by PIR',
    });
    this.pirManagerFlags = meter.createCounter('opencti_pir_manager_flags', {
      valueType: ValueType.INT,
      description: 'Counts the flag decisions sent by the PIR manager, unchanged ones included (see unchanged in the batch metrics log), by PIR',
    });
    this.pirManagerUnflags = meter.createCounter('opencti_pir_manager_unflags', {
      valueType: ValueType.INT,
      description: 'Counts the unflag decisions of the PIR manager, by PIR',
    });
    // - Histograms
    this.latencyHistogram = meter.createHistogram('opencti_api_latency', {
      valueType: ValueType.INT,
      description: 'Latency computing per query',
      advice: { explicitBucketBoundaries: [0, 100, 500, 2000, 5000, 10000, 20000, 30000] },
    });
    this.lockWaitHistogram = meter.createHistogram('opencti_lock_acquire_wait', {
      valueType: ValueType.INT,
      description: 'Lock acquisition wait time in milliseconds',
      advice: { explicitBucketBoundaries: [0, 10, 50, 250, 500, 1000, 2500, 5000, 10000, 25000] },
    });
    this.migrationDurationHistogram = meter.createHistogram('opencti_api_migration_duration', {
      valueType: ValueType.INT,
      description: 'Duration of each migration',
      unit: 's',
      advice: { explicitBucketBoundaries: [1, 5, 15, 30, 60, 120, 300, 600, 1800, 3600, 18000] },
    });
    this.wsSocketMaxSubscriptionsHistogram = meter.createHistogram('opencti_ws_socket_max_subscriptions', {
      valueType: ValueType.INT,
      description: 'Highest number of active subscriptions of a GraphQL WebSocket, recorded when it closes',
      advice: { explicitBucketBoundaries: [0, 1, 5, 10, 25, 50, 100, 250, 500, 1000, 2500] },
    });
    this.wsSocketMaxPendingSubscribeHistogram = meter.createHistogram('opencti_ws_socket_max_pending_subscribe', {
      valueType: ValueType.INT,
      description: 'Highest number of subscribe messages of a GraphQL WebSocket building their context at the same time, recorded when it closes',
      advice: { explicitBucketBoundaries: [0, 1, 5, 10, 25, 50, 100, 250, 500, 1000] },
    });
    this.pirManagerBatchDurationHistogram = meter.createHistogram('opencti_pir_manager_batch_duration', {
      valueType: ValueType.INT,
      description: 'Duration of each batch studied by the PIR manager, by PIR and status',
      unit: 'ms',
      advice: { explicitBucketBoundaries: [10, 50, 100, 500, 1000, 2500, 5000, 10000, 20000, 60000] },
    });
    // - Gauges
    this.directBulkGauge = meter.createGauge('opencti_api_direct_bulk', {
      valueType: ValueType.INT,
      description: 'Size of bulks for direct absorption',
    });
    this.sideBulkGauge = meter.createGauge('opencti_api_side_bulk', {
      valueType: ValueType.INT,
      description: 'Size of bulk for absorption impacts',
    });
    this.sessionPresenceConnectionsGauge = meter.createGauge('opencti_session_presence_connections', {
      valueType: ValueType.INT,
      description: 'Number of tab connections tracked by this node for the logout when the last tab is closed',
    });
    // - Library metrics
    nodeMetrics(this.meterProvider, { prefix: '' });
  }
}

// ------- Metrics
const metricReaders: IMetricReader[] = [];
if (ENABLED_METRICS) {
  // OTLP - JAEGER ...
  const exporterOtlp = nconf.get('app:telemetry:metrics:exporter_otlp');
  if (exporterOtlp && exporterOtlp.length > 0) {
    const metricExporter = new OTLPMetricExporter({ url: exporterOtlp, headers: {}, concurrencyLimit: 1 });
    const metricReader = new PeriodicExportingMetricReader({ exporter: metricExporter, exportIntervalMillis: 1000 });
    metricReaders.push(metricReader);
    logApp.info('[OPENCTI] [TELEMETRY] OTLP metrics exporter initialized', { url: sanitizeExporterUrl(exporterOtlp) });
  }
  // PROMETHEUS
  const exporterPrometheus = nconf.get('app:telemetry:metrics:exporter_prometheus');
  if (exporterPrometheus) {
    // Always pass a host: since @opentelemetry/exporter-prometheus 0.300.0, an unset host listens on localhost only.
    // Not '::': the exporter builds its base URL from an unbracketed host, so an IPv6 literal answers 400 to every request.
    const exporterPrometheusHost = nconf.get('app:telemetry:metrics:exporter_prometheus_host') || '0.0.0.0';
    const prometheusExporter = new PrometheusExporter({ host: exporterPrometheusHost, port: exporterPrometheus });
    metricReaders.push(prometheusExporter);
  }
}
const meterProvider = new MeterProvider({
  readers: metricReaders,
});
export const meterManager = new MeterManager(meterProvider);
// Register metrics
meterManager.registerMetrics();

export const telemetry = async (context: AuthContext, user: AuthUser, spanName: string, attrs: object, fn: any) => {
  // if tracing disabled or context is not correctly configured.
  if (!ENABLED_TRACING || !context) {
    return fn();
  }
  // if tracing enabled
  const tracer = context.tracing.getTracer();
  const ctx = context.tracing.getCtx();
  const tracingSpan = tracer.startSpan(spanName, {
    attributes: {
      'enduser.type': context.source,
      [ATTR_ENDUSER_ID]: user.id,
      ...attrs,
    },
    kind: SpanKind.CLIENT }, ctx);

  try {
    const data = await fn();
    tracingSpan.setStatus({ code: 1 });
    tracingSpan.end();
    return data;
  } catch (err) {
    tracingSpan.setStatus({ code: 2 });
    tracingSpan.end();
    throw err;
  }
};
