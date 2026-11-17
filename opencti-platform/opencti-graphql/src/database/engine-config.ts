import conf, { booleanConf, ES_TRANSLOG_ASYNC_FEATURE_FLAG, isFeatureEnabled } from '../config/conf';

const ES_SCRIPT_FILTER_ENABLED: boolean = booleanConf('elasticsearch:unsecure_script_filter_enabled', false);
export const isEsScriptFilterEnabled = () => {
  return ES_SCRIPT_FILTER_ENABLED;
};

// Pagination limits live here (not in engine.ts) so engine-query-builder can read them at module load without importing engine.
export const ES_DEFAULT_PAGINATION: number = conf.get('elasticsearch:default_pagination_result') || 500;
export const ES_MAX_PAGINATION: number = conf.get('elasticsearch:max_pagination_result') || 5000;
export const MAX_RUNTIME_RESOLUTION_SIZE: number = conf.get('elasticsearch:max_runtime_resolutions') || 5000;

export type TranslogDurability = 'async' | 'request';
// Translog durability of the platform indices, decided by the feature flag alone and applied at every
// start to the platform templates and to every existing platform index (Elasticsearch only). The
// platform keeps 'request', the Elasticsearch default, which fsyncs the translog before acknowledging
// a write; the ES_TRANSLOG_ASYNC flag asks for 'async', which acknowledges first.
export const isTranslogAsyncEnabled = (): boolean => isFeatureEnabled(ES_TRANSLOG_ASYNC_FEATURE_FLAG);
export const getTranslogDurability = (): TranslogDurability => (isTranslogAsyncEnabled() ? 'async' : 'request');
