import conf, { booleanConf, ES_TRANSLOG_REQUEST_FEATURE_FLAG, isFeatureEnabled } from '../config/conf';

const ES_SCRIPT_FILTER_ENABLED: boolean = booleanConf('elasticsearch:unsecure_script_filter_enabled', false);
export const isEsScriptFilterEnabled = () => {
  return ES_SCRIPT_FILTER_ENABLED;
};

// Pagination limits live here (not in engine.ts) so engine-query-builder can read them at module load without importing engine.
export const ES_DEFAULT_PAGINATION: number = conf.get('elasticsearch:default_pagination_result') || 500;
export const ES_MAX_PAGINATION: number = conf.get('elasticsearch:max_pagination_result') || 5000;
export const MAX_RUNTIME_RESOLUTION_SIZE: number = conf.get('elasticsearch:max_runtime_resolutions') || 5000;

export type TranslogDurability = 'async' | 'request';
// Translog durability of the platform indices, applied at every start to the platform templates and to
// every existing platform index (Elasticsearch only). 'async' acknowledges a write before its translog
// fsync, and is the platform default; the ES_TRANSLOG_REQUEST flag restores the Elasticsearch default
// 'request', which waits for the fsync.
export const isTranslogRequestForced = (): boolean => isFeatureEnabled(ES_TRANSLOG_REQUEST_FEATURE_FLAG);
export const getTranslogDurability = (): TranslogDurability => (isTranslogRequestForced() ? 'request' : 'async');
