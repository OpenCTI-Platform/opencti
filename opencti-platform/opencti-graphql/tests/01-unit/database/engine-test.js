import { describe, expect, it, vi } from 'vitest';
import {
  buildDenormalizedRefsScriptParams,
  buildReplaceScriptParams,
  isTransitoryError,
  isTransitoryNonCircuitBreakingError,
  prepareElementForIndexing,
} from '../../../src/database/engine';
import { buildLocalMustFilter } from '../../../src/database/engine-query-builder';
import { RELATION_CREATED_BY, RELATION_OBJECT, RELATION_OBJECT_MARKING } from '../../../src/schema/stixRefRelationship';
import { RELATION_IN_PIR } from '../../../src/schema/internalRelationship';
import * as engineConfig from '../../../src/database/engine-config';
import { EngineShardsError } from '../../../src/config/errors';

describe('prepareElementForIndexing testing', () => {
  it('should base trim applied', async () => {
    const element = await prepareElementForIndexing({ name: '  test' });
    expect(element.name).toBe('test');
  });
  it('should inner trim applied', async () => {
    const element = await prepareElementForIndexing({ num: 10, data: { test: '  spacing   ' } });
    expect(element.num).toBe(10);
    expect(element.data.test).toBe('spacing');
  });
  it('should array trim applied', async () => {
    const element = await prepareElementForIndexing({ test: [20, '  trim01  ', '  trim 02    '] });
    expect(element.test).toEqual([20, 'trim01', 'trim 02']);
  });
  it('should inner array trim applied', async () => {
    const element = await prepareElementForIndexing({ test: { values: [20, '  trim01  ', '  trim 02    '] } });
    expect(element.test.values).toEqual([20, 'trim01', 'trim 02']);
  });
  it('should do nothing with date value', async () => {
    const now = new Date();
    const element = await prepareElementForIndexing({ date: now });
    expect(element.date).toEqual(now);
  });
});

describe('buildLocalMustFilter testing', () => {
  it('should build a nested match on at least one entry, or on none when negated', () => {
    const notNil = buildLocalMustFilter({ key: ['coverage_information'], values: [], nested: [] });
    expect(notNil).toEqual({ nested: { path: 'coverage_information', query: { bool: { must: [], must_not: [] } } } });
    const nil = buildLocalMustFilter({ key: ['coverage_information'], values: [], nested: [], negateNested: true });
    expect(nil).toEqual({ bool: { must_not: [notNil] } });
  });
  it('should buildLocalMustFilter with script be refused by default', () => {
    const scriptFilter = {
      key: ['name'],
      values: [
        'doc.containsKey(\'name.keyword\')',
      ],
      operator: 'script',
    };

    expect(() => buildLocalMustFilter(scriptFilter)).toThrow(/Filter script is not allowed/);
  });

  it('unknown filter operators must be rejected by buildLocalMustFilter', () => {
    const scriptFilter = {
      key: ['name'],
      values: [
        'doc.containsKey(\'name.keyword\')',
      ],
      operator: 'internal_script',
    };

    expect(() => buildLocalMustFilter(scriptFilter)).toThrow(/Not supported filter operator/);
  });

  it('buildLocalMustFilter with script should work when enabled', () => {
    vi.spyOn(engineConfig, 'isEsScriptFilterEnabled').mockResolvedValue(true);
    const scriptFilter = {
      key: ['name'],
      values: [
        'doc.containsKey(\'name.keyword\')',
      ],
      operator: 'script',
    };

    const result = buildLocalMustFilter(scriptFilter);

    expect(result).toStrictEqual({
      bool: {
        minimum_should_match: 1,
        should: [
          {
            script: {
              script: "doc.containsKey('name.keyword')",
            },
          },
        ],
      },
    });
  });

  it('should buildLocalMustFilter wrap a negated nested filter in must_not', () => {
    const nested = [
      { key: 'field_name', values: ['x_opencti_cf_field'], operator: 'eq' },
      { key: 'string_value', values: [], operator: 'not_nil' },
    ];
    const positive = buildLocalMustFilter({ key: ['custom_field_values'], values: [], nested });
    const negated = buildLocalMustFilter({ key: ['custom_field_values'], values: [], nested, negateNested: true });
    expect(positive.nested.path).toBe('custom_field_values');
    expect(negated).toStrictEqual({ bool: { must_not: [positive] } });
  });

  const sampleKeys = [
    "name']; ctx._source.value = true; //",
    "name.foo']; ctx._source.value = true; //",
    "name'].isEmpty(); return true; //",
    'name" + ctx._source.value + "',
  ];

  it('should buildLocalMustFilter with only_eq_to build the same script source for any key value', () => {
    const sources = sampleKeys.map((key) => {
      const result = buildLocalMustFilter({ key: [key], values: ['a'], operator: 'only_eq_to' });
      return result.bool.should[0].script.script;
    });

    sources.forEach((scriptClause) => {
      expect(scriptClause.source).toBe(sources[0].source);
      sampleKeys.forEach((key) => expect(scriptClause.source).not.toContain(key));
    });
    sources.forEach((scriptClause, i) => {
      expect(scriptClause.params.field).toBe(`${sampleKeys[i]}.keyword`);
    });
  });

  it('should buildLocalMustFilter with not_only_eq_to build the same script source for any key value', () => {
    const sources = sampleKeys.map((key) => {
      const result = buildLocalMustFilter({ key: [key], values: ['a'], operator: 'not_only_eq_to' });
      return result.bool.should[0].bool.must_not[0].script.script;
    });

    sources.forEach((scriptClause) => {
      expect(scriptClause.source).toBe(sources[0].source);
      sampleKeys.forEach((key) => expect(scriptClause.source).not.toContain(key));
    });
    sources.forEach((scriptClause, i) => {
      expect(scriptClause.params.field).toBe(`${sampleKeys[i]}.keyword`);
    });
  });

  it('only_eq_to script params must be correctly built when the search-engine script filter is disabled', () => {
    vi.spyOn(engineConfig, 'isEsScriptFilterEnabled').mockResolvedValue(false);
    const filter = {
      key: ['name'],
      values: ['a', 'b'],
      operator: 'only_eq_to',
      mode: 'or',
    };

    expect(() => buildLocalMustFilter(filter)).not.toThrow();
    const result = buildLocalMustFilter(filter);
    const scriptClause = result.bool.should[0].script.script;
    expect(scriptClause.params.field).toBe('name.keyword');
    expect(scriptClause.params.values).toStrictEqual(['a', 'b']);
    expect(scriptClause.params.mode).toBe('or');
  });

  it('should buildLocalMustFilter with wildcard build a well formed query_string clause', () => {
    const value = '*" OR internal_id:* OR field:"';
    const filter = {
      key: ['name'],
      values: [value],
      operator: 'wildcard',
    };

    const result = buildLocalMustFilter(filter);
    const query = result.bool.should[0].query_string.query;

    expect(query).not.toBe(`"${value}"`);
  });

  it('should buildLocalMustFilter with not_wildcard build a well formed query_string clause', () => {
    const value = '*" OR secret_field:*';
    const filter = {
      key: ['name'],
      values: [value],
      operator: 'not_wildcard',
    };

    const result = buildLocalMustFilter(filter);
    const query = result.bool.should[0].bool.must_not[0].query_string.query;

    expect(query).not.toBe(`"${value}"`);
  });

  it('should buildLocalMustFilter with nested wildcard escape the query_string syntax but keep wildcards', () => {
    const buildNestedWildcardQuery = (value) => {
      const nested = [{ key: 'name', values: [value], operator: 'wildcard' }];
      const result = buildLocalMustFilter({ key: ['connections'], values: [], nested });
      return result.nested.query.bool.must[0].bool.should[0].query_string.query;
    };
    expect(buildNestedWildcardQuery('*_from')).toBe('*_from');
    expect(buildNestedWildcardQuery('rep?rt*')).toBe('rep?rt*');
    expect(buildNestedWildcardQuery('*acme corp*')).toBe('*acme corp*');
    expect(buildNestedWildcardQuery('* OR _exists_:internal_id')).toBe('* \\OR _exists_\\:internal_id');
    expect(buildNestedWildcardQuery('a" || (b) && !c')).toBe('a\\" \\|\\| \\(b\\) \\&\\& \\!c');
  });

  it('should buildLocalMustFilter with contact_information emit a single terms clause for multiple values', () => {
    const emails = ['user@example.com', 'user2@example.com', 'user3@example.com'];
    const filter = {
      key: ['contact_information'],
      values: emails,
      operator: 'eq',
    };

    const result = buildLocalMustFilter(filter);

    expect(result).toStrictEqual({
      bool: {
        minimum_should_match: 1,
        should: [
          {
            terms: { 'contact_information.keyword': emails },
          },
        ],
      },
    });
  });
});

describe('isTransitoryError testing', () => {
  // ── Status code branch ─────────────────────────────────────────────────────

  it('should return true for statusCode 429 on root error', () => {
    expect(isTransitoryError({ statusCode: 429 })).toBe(true);
  });

  it('should return true for statusCode 503 on root error', () => {
    expect(isTransitoryError({ statusCode: 503 })).toBe(true);
  });

  it('should return true for statusCode 429 via meta.statusCode', () => {
    expect(isTransitoryError({ meta: { statusCode: 429 } })).toBe(true);
  });

  it('should return true for statusCode 503 via meta.statusCode', () => {
    expect(isTransitoryError({ meta: { statusCode: 503 } })).toBe(true);
  });

  it('should return true for statusCode 429 via status field', () => {
    expect(isTransitoryError({ status: 429 })).toBe(true);
  });

  it('should return true for statusCode 503 via status field', () => {
    expect(isTransitoryError({ status: 503 })).toBe(true);
  });

  it('should return true for statusCode 429 via cause.statusCode', () => {
    expect(isTransitoryError({ cause: { statusCode: 429 } })).toBe(true);
  });

  it('should return true for statusCode 503 via cause.meta.statusCode', () => {
    expect(isTransitoryError({ cause: { meta: { statusCode: 503 } } })).toBe(true);
  });

  it('should return true for statusCode 429 via extensions.data.cause.statusCode', () => {
    expect(isTransitoryError({ extensions: { data: { cause: { statusCode: 429 } } } })).toBe(true);
  });

  it('should return true for statusCode 503 via extensions.data.cause.meta.statusCode', () => {
    expect(isTransitoryError({ extensions: { data: { cause: { meta: { statusCode: 503 } } } } })).toBe(true);
  });

  it('should return false for a non-transitory statusCode (e.g. 500)', () => {
    expect(isTransitoryError({ statusCode: 500 })).toBe(false);
  });

  it('should return false for statusCode 200', () => {
    expect(isTransitoryError({ statusCode: 200 })).toBe(false);
  });

  // ── Error code branch ───────────────────────────────────────────────────────

  it('should return true for ECONNRESET via root code', () => {
    expect(isTransitoryError({ code: 'ECONNRESET' })).toBe(true);
  });

  it('should return true for ECONNREFUSED via root code', () => {
    expect(isTransitoryError({ code: 'ECONNREFUSED' })).toBe(true);
  });

  it('should return true for ETIMEDOUT via root code', () => {
    expect(isTransitoryError({ code: 'ETIMEDOUT' })).toBe(true);
  });

  it('should return true for EPIPE via root code', () => {
    expect(isTransitoryError({ code: 'EPIPE' })).toBe(true);
  });

  it('should return true for EAI_AGAIN via root code', () => {
    expect(isTransitoryError({ code: 'EAI_AGAIN' })).toBe(true);
  });

  it('should return true for ECONNRESET via cause.code', () => {
    expect(isTransitoryError({ cause: { code: 'ECONNRESET' } })).toBe(true);
  });

  it('should return true for ETIMEDOUT via originalError.code', () => {
    expect(isTransitoryError({ originalError: { code: 'ETIMEDOUT' } })).toBe(true);
  });

  it('should return true for ECONNREFUSED via extensions.data.cause.code', () => {
    expect(isTransitoryError({ extensions: { data: { cause: { code: 'ECONNREFUSED' } } } })).toBe(true);
  });

  it('should return false for a non-transitory error code', () => {
    expect(isTransitoryError({ code: 'ENOENT' })).toBe(false);
  });

  // ── Text pattern branch – message field ────────────────────────────────────

  it('should retry a circuit breaker reported by a search shard only when it is transient', () => {
    const shardError = (durability) => EngineShardsError({
      shards: { total: 3, successful: 2, failed: 1, failures: [{ reason: { type: 'circuit_breaking_exception', durability } }] },
    });
    expect(isTransitoryError(shardError('TRANSIENT'))).toBe(true);
    expect(isTransitoryNonCircuitBreakingError(shardError('TRANSIENT'))).toBe(false);
    expect(isTransitoryError(shardError('PERMANENT'))).toBe(false);
  });

  it('should return true when root message contains circuit_breaking_exception', () => {
    expect(isTransitoryError({ message: 'circuit_breaking_exception: [parent] Data too large' })).toBe(true);
  });

  it('should return true when root message contains es_rejected_execution', () => {
    expect(isTransitoryError({ message: 'es_rejected_execution: queue capacity reached' })).toBe(true);
  });

  it('should return true when root message contains too_many_requests', () => {
    expect(isTransitoryError({ message: 'too_many_requests' })).toBe(true);
  });

  it('should return true when root message contains service_unavailable', () => {
    expect(isTransitoryError({ message: 'service_unavailable' })).toBe(true);
  });

  it('should return true when pattern is mixed-case (case-insensitive match)', () => {
    expect(isTransitoryError({ message: 'Circuit_Breaking_Exception occurred' })).toBe(true);
  });

  // ── Text pattern branch – nested paths via collectErrorFieldValues ──────────

  it('should return true when cause.message contains circuit_breaking_exception', () => {
    expect(isTransitoryError({ cause: { message: 'circuit_breaking_exception' } })).toBe(true);
  });

  it('should return true when cause.meta.body.error.message contains circuit_breaking_exception', () => {
    expect(isTransitoryError({ cause: { meta: { body: { error: { message: 'circuit_breaking_exception' } } } } })).toBe(true);
  });

  it('should return true when originalError.message contains es_rejected_execution', () => {
    expect(isTransitoryError({ originalError: { message: 'es_rejected_execution' } })).toBe(true);
  });

  it('should return true when meta.body.error.message contains circuit_breaking_exception', () => {
    expect(isTransitoryError({ meta: { body: { error: { message: 'circuit_breaking_exception' } } } })).toBe(true);
  });

  it('should return true when extensions.data.cause.message contains too_many_requests', () => {
    expect(isTransitoryError({ extensions: { data: { cause: { message: 'too_many_requests' } } } })).toBe(true);
  });

  it('should return true when extensions.data.cause.meta.body.error.message contains circuit_breaking_exception', () => {
    expect(isTransitoryError({
      extensions: { data: { cause: { meta: { body: { error: { message: 'circuit_breaking_exception' } } } } } },
    })).toBe(true);
  });

  it('should return true when extensions.exception.message contains service_unavailable', () => {
    expect(isTransitoryError({ extensions: { exception: { message: 'service_unavailable' } } })).toBe(true);
  });

  // ── Text pattern branch – other field names (reason / type / name / stack) ──

  it('should return true when reason field contains circuit_breaking_exception', () => {
    expect(isTransitoryError({ reason: 'circuit_breaking_exception' })).toBe(true);
  });

  it('should return true when type field contains es_rejected_execution', () => {
    expect(isTransitoryError({ type: 'es_rejected_execution' })).toBe(true);
  });

  it('should return true when name field contains too_many_requests', () => {
    expect(isTransitoryError({ name: 'too_many_requests' })).toBe(true);
  });

  it('should return true when stack field contains circuit_breaking_exception', () => {
    expect(isTransitoryError({ stack: 'ResponseError: circuit_breaking_exception\n at something' })).toBe(true);
  });

  // ── Real-world production error shape (from the reported bug) ──────────────

  it('should return true for the real-world circuit_breaking_exception ResponseError shape', () => {
    const error = {
      code: 'UNKNOWN_ERROR',
      message: 'circuit_breaking_exception\n\tRoot causes:\n\t\tcircuit_breaking_exception: [parent] Data too large, data for [<http_request>] would be [6254606938/5.8gb], which is larger than the limit of [6120328396/5.6gb]',
      name: 'ResponseError',
      stack: 'ResponseError: circuit_breaking_exception\n\tRoot causes:\n\t\tcircuit_breaking_exception: [parent] Data too large',
    };
    expect(isTransitoryError(error)).toBe(true);
  });

  // ── Circuit breaker durability ──────────────────────────────────────────────

  it('should return true for a TRANSIENT circuit_breaking_exception', () => {
    const error = {
      meta: { statusCode: 429, body: { error: { type: 'circuit_breaking_exception', reason: '[parent] Data too large', durability: 'TRANSIENT' } } },
    };
    expect(isTransitoryError(error)).toBe(true);
  });

  it('should return false for a PERMANENT circuit_breaking_exception despite its 429 status', () => {
    const error = {
      meta: { statusCode: 429, body: { error: { type: 'circuit_breaking_exception', reason: '[fielddata] Data too large', durability: 'PERMANENT' } } },
    };
    expect(isTransitoryError(error)).toBe(false);
  });

  it('should return false for a PERMANENT circuit_breaking_exception wrapped in a DatabaseError', () => {
    const error = {
      extensions: { data: { cause: { meta: { statusCode: 429, body: { error: { type: 'circuit_breaking_exception', durability: 'PERMANENT' } } } } } },
    };
    expect(isTransitoryError(error)).toBe(false);
  });

  it('should return false for a PERMANENT circuit_breaking_exception on the root error', () => {
    expect(isTransitoryError({ type: 'circuit_breaking_exception', reason: '[parent] Data too large', durability: 'PERMANENT' })).toBe(false);
  });

  // ── False cases ─────────────────────────────────────────────────────────────

  it('should return false for a plain non-transitory error', () => {
    expect(isTransitoryError({ message: 'index_not_found_exception', code: 'ENOENT', statusCode: 404 })).toBe(false);
  });

  it('should return false for null', () => {
    expect(isTransitoryError(null)).toBe(false);
  });

  it('should return false for undefined', () => {
    expect(isTransitoryError(undefined)).toBe(false);
  });

  it('should return false for an empty object', () => {
    expect(isTransitoryError({})).toBe(false);
  });

  it('should return false when text fields are empty strings (not matched)', () => {
    expect(isTransitoryError({ message: '', reason: '', type: '', name: '', stack: '' })).toBe(false);
  });
});

describe('isTransitoryNonCircuitBreakingError testing', () => {
  it('should return false for a TRANSIENT circuit_breaking_exception', () => {
    const error = {
      meta: { statusCode: 429, body: { error: { type: 'circuit_breaking_exception', reason: '[parent] Data too large', durability: 'TRANSIENT' } } },
    };
    expect(isTransitoryNonCircuitBreakingError(error)).toBe(false);
  });

  it('should return false for a circuit_breaking_exception wrapped in a DatabaseError', () => {
    const error = {
      extensions: { data: { cause: { meta: { statusCode: 429, body: { error: { type: 'circuit_breaking_exception', durability: 'TRANSIENT' } } } } } },
    };
    expect(isTransitoryNonCircuitBreakingError(error)).toBe(false);
  });

  it('should return false for a circuit_breaking_exception message', () => {
    expect(isTransitoryNonCircuitBreakingError({ message: 'circuit_breaking_exception: [parent] Data too large' })).toBe(false);
  });

  it('should return true for other transitory errors', () => {
    expect(isTransitoryNonCircuitBreakingError({ code: 'ECONNRESET' })).toBe(true);
    expect(isTransitoryNonCircuitBreakingError({ statusCode: 503 })).toBe(true);
    expect(isTransitoryNonCircuitBreakingError({ message: 'es_rejected_execution: queue capacity reached' })).toBe(true);
  });

  it('should return false for non transitory errors', () => {
    expect(isTransitoryNonCircuitBreakingError({ statusCode: 500 })).toBe(false);
    expect(isTransitoryNonCircuitBreakingError(null)).toBe(false);
  });
});

describe('buildReplaceScriptParams testing', () => {
  it('should split set and unset attributes', () => {
    const params = buildReplaceScriptParams({ name: 'test', description: null, score: 0, revoked: false });
    expect(params.replacements).toEqual({ name: 'test', score: 0, revoked: false });
    expect(params.removals).toEqual(['description']);
  });

  it('should remove undefined attributes', () => {
    const params = buildReplaceScriptParams({ name: 'test', current_state_cursor: undefined });
    expect(params.replacements).toEqual({ name: 'test' });
    expect(params.removals).toEqual(['current_state_cursor']);
  });

  it('should keep empty strings and empty arrays as replacements', () => {
    const params = buildReplaceScriptParams({ name: '', objectLabel: [] });
    expect(params.replacements).toEqual({ name: '', objectLabel: [] });
    expect(params.removals).toEqual([]);
  });

  it('should support an empty document', () => {
    const params = buildReplaceScriptParams({});
    expect(params.replacements).toEqual({});
    expect(params.removals).toEqual([]);
  });
});

describe('buildDenormalizedRefsScriptParams testing', () => {
  const UPDATED_AT = '2026-08-30T00:00:00.000Z';

  it('should route unidirectional refs to distinct_refs and the others to appended_refs', () => {
    const params = buildDenormalizedRefsScriptParams([
      { relation: RELATION_OBJECT_MARKING, field: 'internal_id', elements: [{ id: 'marking-1', side: 'from', type: 'Report' }] },
      { relation: RELATION_OBJECT, field: 'internal_id', elements: [{ id: 'object-1', side: 'from', type: 'Report' }] },
    ], UPDATED_AT);
    expect(params.distinct_refs).toEqual([{ field: 'rel_object-marking.internal_id', ids: ['marking-1'] }]);
    expect(params.appended_refs).toEqual([{ field: 'rel_object.internal_id', ids: ['object-1'] }]);
    expect(params.updated_at).toEqual(UPDATED_AT);
  });

  it('should deduplicate the timestamp fields across targets', () => {
    const params = buildDenormalizedRefsScriptParams([
      { relation: RELATION_OBJECT_MARKING, field: 'internal_id', elements: [{ id: 'marking-1', side: 'from', type: 'Report' }] },
      { relation: RELATION_CREATED_BY, field: 'internal_id', elements: [{ id: 'author-1', side: 'from', type: 'Report' }] },
    ], UPDATED_AT);
    expect(params.timestamp_fields).toEqual(['updated_at', 'modified', 'refreshed_at']);
  });

  it('should not touch timestamps for a non ref relationship', () => {
    const params = buildDenormalizedRefsScriptParams([
      { relation: 'uses', field: 'internal_id', elements: [{ id: 'target-1', side: 'from', type: 'Malware' }] },
    ], UPDATED_AT);
    expect(params.timestamp_fields).toEqual(['refreshed_at']);
  });

  it('should leave pir params null when no in-pir relationship is involved', () => {
    const params = buildDenormalizedRefsScriptParams([
      { relation: RELATION_OBJECT_MARKING, field: 'internal_id', elements: [{ id: 'marking-1', side: 'from', type: 'Report' }] },
    ], UPDATED_AT);
    expect(params.pir_ids).toBeNull();
    expect(params.new_pir_information).toBeNull();
  });

  it('should build pir params for in-pir relationships', () => {
    const params = buildDenormalizedRefsScriptParams([
      { relation: RELATION_IN_PIR, field: 'internal_id', elements: [{ id: 'pir-1', side: 'from', type: 'Report', pir_score: 42 }] },
    ], UPDATED_AT);
    expect(params.pir_ids).toEqual(['pir-1']);
    expect(params.new_pir_information).toEqual([{ pir_id: 'pir-1', pir_score: 42, last_pir_score_date: UPDATED_AT }]);
  });

  it('should support an empty target list', () => {
    const params = buildDenormalizedRefsScriptParams([], UPDATED_AT);
    expect(params.appended_refs).toEqual([]);
    expect(params.distinct_refs).toEqual([]);
    expect(params.timestamp_fields).toEqual([]);
  });
});
