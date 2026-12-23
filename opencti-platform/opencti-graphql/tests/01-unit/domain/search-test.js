import { expect, it } from 'vitest';
import '../../../src/modules/index';
import { buildLocalMustFilter, elGenerateFullTextSearchShould, isSearchingRelationships, specialElasticCharsEscape } from '../../../src/database/engine-query-builder';
import { isNotEmptyField } from '../../../src/database/utils';
import { adaptFilterToIdsFilterKey } from '../../../src/utils/filtering/filtering-completeSpecialFilterKeys';
import { ABSTRACT_STIX_CORE_OBJECT, ABSTRACT_STIX_CYBER_OBSERVABLE_RELATIONSHIP, ABSTRACT_STIX_META_RELATIONSHIP } from '../../../src/schema/general';
import { ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../../../src/modules/organization/organization-types';
import { RELATION_RELATED_TO } from '../../../src/schema/stixCoreRelationship';

const parse = (search) => {
  const shouldSearch = elGenerateFullTextSearchShould(search);
  expect(shouldSearch.length).toBeGreaterThan(1);
  const queriesString = shouldSearch
    .map((e) => e?.query_string?.query)
    .filter((f) => isNotEmptyField(f))
    .join(' ');
  const matchesString = shouldSearch
    .map((e) => e?.multi_match?.query)
    .filter((f) => isNotEmptyField(f))
    .join(' ');
  return { queriesString, matchesString };
};

it('should string correctly escaped', async () => {
  // +|\-*()~={}:?\\
  let escape = specialElasticCharsEscape('Looking {for} [malware] : ~APT');
  expect(escape).toEqual('Looking \\{for\\} \\[malware\\] \\: \\~APT');
  escape = specialElasticCharsEscape('Looking (threat) = ?maybe');
  expect(escape).toEqual('Looking \\(threat\\) \\= \\?maybe');
  escape = specialElasticCharsEscape('Looking All* + Everything| - \\with');
  expect(escape).toEqual('Looking All\\* \\+ Everything\\| \\- \\\\with');
});

it('should search parsing correctly generated', () => {
  // URL TESTING
  let parsed = parse('first http://localhost:4000/graphql');
  expect(parsed.queriesString).toBe('first* http\\:\\/\\/localhost\\:4000\\/graphql*');
  expect(parsed.matchesString).toBe('first* http\\:\\/\\/localhost\\:4000\\/graphql*');

  parsed = parse('https://localhost:4000/graphql second');
  expect(parsed.queriesString).toBe('https\\:\\/\\/localhost\\:4000\\/graphql* second*');
  expect(parsed.matchesString).toBe('https\\:\\/\\/localhost\\:4000\\/graphql* second*');

  parsed = parse('https://example.com/~user/page');
  expect(parsed.queriesString).toBe('https\\:\\/\\/example.com\\/\\~user\\/page*');

  // FUZZY TESTING
  parsed = parse('lazarous~ apt~1 group');
  expect(parsed.queriesString).toBe('lazarous~ apt~1 group*');

  parsed = parse('~ ~1 apt~5 a~b');
  expect(parsed.queriesString).toBe('\\~* \\~1* apt\\~5* a\\~b*');

  parsed = parse('lazarous~\tgroup');
  expect(parsed.queriesString).toBe('lazarous~ group*');

  parsed = parse('apt\n~1');
  expect(parsed.queriesString).toBe('apt* \\~1*');

  // Fuzzy is only kept on a single word, as fuzzy terms are not split by the analyzer
  parsed = parse('apt-28~ https://x.com/a~ mal*~1');
  expect(parsed.queriesString).toBe('apt\\-28\\~* https\\:\\/\\/x.com\\/a\\~* mal*~1');

  // GENERIC TESTING
  parsed = parse('(Citation:');
  expect(parsed.queriesString).toBe('\\(Citation\\:*');
  expect(parsed.matchesString).toBe('\\(Citation\\:*');

  parsed = parse('        """""coucou"  ');
  expect(parsed.queriesString).toBe('');
  expect(parsed.matchesString).toBe('coucou');

  parsed = parse('        "test search        fs       ');
  expect(parsed.queriesString).toBe('test* search* fs*');
  expect(parsed.matchesString).toBe('test* search* fs*');

  parsed = parse('test test search "please my" "bad');
  expect(parsed.queriesString).toBe('test* search* bad*');
  expect(parsed.matchesString).toBe('please my test* search* bad*');

  parsed = parse('cool test-with');
  expect(parsed.queriesString).toBe('cool* test\\-with*');
  expect(parsed.matchesString).toBe('cool* test\\-with*');

  parsed = parse('test of search with $"()_"!spe")£")cif2933920ic chars');
  expect(parsed.queriesString).toBe('test* of* search* with* $\\!spe\\)cif2933920ic* chars*');
  expect(parsed.matchesString).toBe('()_ )£ test* of* search* with* $\\!spe\\)cif2933920ic* chars*');

  // IDS TESTING
  parsed = parse('     test       d1d7344e-f38e-497b-930c-07779d81ffff');
  expect(parsed.queriesString).toBe('test* d1d7344e\\-f38e\\-497b\\-930c\\-07779d81ffff*');
  expect(parsed.matchesString).toBe('test* d1d7344e\\-f38e\\-497b\\-930c\\-07779d81ffff*');

  parsed = parse('identity--21985175-7f18-589d-a078-ad14116a0efc');
  expect(parsed.queriesString).toBe('identity\\-\\-21985175\\-7f18\\-589d\\-a078\\-ad14116a0efc*');
  expect(parsed.matchesString).toBe('identity\\-\\-21985175\\-7f18\\-589d\\-a078\\-ad14116a0efc*');

  parsed = parse('"identity--21985175-7f18-589d-a078-ad14116a0efc"');
  expect(parsed.queriesString).toBe('');
  expect(parsed.matchesString).toBe('identity--21985175-7f18-589d-a078-ad14116a0efc');
});

it('should buildLocalMustFilter build query from ids filter with terms', () => {
  const { newFilter } = adaptFilterToIdsFilterKey({ key: 'ids', values: ['ID1', 'ID2', 'ID3'] });
  const query = buildLocalMustFilter(newFilter);
  const expectedQuery = {
    bool: {
      should: [
        { terms: { 'internal_id.keyword': ['ID1', 'ID2', 'ID3'] } },
        { terms: { 'standard_id.keyword': ['ID1', 'ID2', 'ID3'] } },
        { terms: { 'x_opencti_stix_ids.keyword': ['ID1', 'ID2', 'ID3'] } },
        { terms: { 'i_aliases_ids.keyword': ['ID1', 'ID2', 'ID3'] } }],
      minimum_should_match: 1 },
  };
  expect(query).toEqual(expectedQuery);
});

it('should include source_name in search fields for external reference lookup', () => {
  const shouldSearch = elGenerateFullTextSearchShould('IETF');
  const allFields = shouldSearch.flatMap((clause) => [
    ...(clause?.query_string?.fields ?? []),
    ...(clause?.multi_match?.fields ?? []),
  ]);
  expect(allFields.some((f) => f === 'source_name' || f.startsWith('source_name'))).toBe(true);
});

it('should generate search clauses for both activity and history fields in historyFiltering mode', () => {
  const shouldSearch = elGenerateFullTextSearchShould('login', { historyFiltering: true });
  const topLevelActivityAndHistoryQueryString = shouldSearch.find(
    (e) => e?.bool?.must?.some((m) => {
      const values = m?.terms?.['entity_type.keyword'];
      return Array.isArray(values) && values.includes('Activity') && values.includes('History');
    })
    && e?.bool?.must?.some((m) => m?.query_string?.fields?.includes('event_scope'))
    && e?.bool?.must?.some((m) => m?.query_string?.fields?.includes('context_data.message'))
    && e?.bool?.must?.some((m) => m?.query_string?.fields?.includes('context_data.search')),
  );
  const nestedHistoryQueryString = shouldSearch.find(
    (e) => e?.nested?.path === 'context_data.history_changes'
      && e?.nested?.query?.bool?.must?.[0]?.query_string,
  );

  expect(topLevelActivityAndHistoryQueryString).toBeDefined();
  expect(nestedHistoryQueryString).toBeDefined();
});

it('should only search the allowed connections', () => {
  const connectionsSearches = (shouldSearch) => shouldSearch.filter((e) => e?.nested?.path === 'connections');
  const unrestricted = connectionsSearches(elGenerateFullTextSearchShould('"exact" partial'));
  expect(unrestricted.length).toBe(1);
  expect(unrestricted[0].nested.query.bool.should.length).toBe(2);
  expect(unrestricted[0].nested.query.bool.filter).toBeUndefined();

  const restricted = connectionsSearches(elGenerateFullTextSearchShould('"exact" partial', { allowedConnectionIds: ['ID1', 'ID2'] }));
  expect(restricted.length).toBe(1);
  expect(restricted[0].nested.query.bool.should.length).toBe(2);
  expect(restricted[0].nested.query.bool.filter).toEqual([{ terms: { 'connections.internal_id.keyword': ['ID1', 'ID2'] } }]);

  const withoutConnections = elGenerateFullTextSearchShould('"exact" partial', { allowedConnectionIds: [] });
  expect(connectionsSearches(withoutConnections).length).toBe(0);
  // Attributes of the entity, for the exact and the partial terms, then its custom field values
  expect(withoutConnections.map((clause) => Object.keys(clause)[0])).toEqual(['multi_match', 'query_string', 'multi_match', 'nested']);
  expect(withoutConnections[3].nested.path).toBe('custom_field_values');
});

it('should resolve connections restrictions unless only objects are searched', () => {
  expect(isSearchingRelationships(null)).toBe(true);
  expect(isSearchingRelationships([])).toBe(true);
  expect(isSearchingRelationships([RELATION_RELATED_TO])).toBe(true);
  expect(isSearchingRelationships([ABSTRACT_STIX_META_RELATIONSHIP])).toBe(true);
  expect(isSearchingRelationships([ABSTRACT_STIX_CYBER_OBSERVABLE_RELATIONSHIP])).toBe(true);
  expect(isSearchingRelationships([ENTITY_TYPE_IDENTITY_ORGANIZATION, RELATION_RELATED_TO])).toBe(true);
  expect(isSearchingRelationships([ENTITY_TYPE_IDENTITY_ORGANIZATION])).toBe(false);
  expect(isSearchingRelationships([ABSTRACT_STIX_CORE_OBJECT])).toBe(false);
});

it('should bound overlong search input instead of processing it in full', () => {
  const MAX_SEARCH_LENGTH = 512;
  const marker = 'shouldBeTruncatedAway';
  // Marker sits well beyond the bound, so it must not survive into the query.
  const overlongSearch = `${'a'.repeat(MAX_SEARCH_LENGTH + 50)}${marker}`;
  const shouldSearch = elGenerateFullTextSearchShould(overlongSearch);
  const queriesString = shouldSearch
    .map((e) => e?.query_string?.query)
    .filter((f) => isNotEmptyField(f))
    .join(' ');
  const matchesString = shouldSearch
    .map((e) => e?.multi_match?.query)
    .filter((f) => isNotEmptyField(f))
    .join(' ');
  expect(queriesString).not.toContain(marker);
  expect(matchesString).not.toContain(marker);
});

it('should not throw when a percent-encoded sequence straddles the search length boundary', () => {
  const MAX_SEARCH_LENGTH = 512;
  // Place a percent-encoded byte so it gets cut mid-sequence by the length bound.
  const searchWithSplitEncoding = `${'a'.repeat(MAX_SEARCH_LENGTH - 1)}%E0%A4%A`;
  expect(() => elGenerateFullTextSearchShould(searchWithSplitEncoding)).not.toThrow();
});

it('should search the text and select values of the custom fields in a single nested query', () => {
  const customFieldSearches = (search, args) => elGenerateFullTextSearchShould(search, args)
    .filter((clause) => clause?.nested?.path === 'custom_field_values')
    .map((clause) => clause.nested);
  const fields = ['custom_field_values.string_value', 'custom_field_values.select_value', 'custom_field_values.select_values'];

  const wordSearches = customFieldSearches('closing note');
  expect(wordSearches.length).toBe(1);
  expect(wordSearches[0].ignore_unmapped).toBeUndefined();
  expect(wordSearches[0].query.bool.minimum_should_match).toBe(1);
  expect(wordSearches[0].query.bool.should).toEqual([
    { query_string: { query: 'closing* note*', analyze_wildcard: true, fields } },
    { multi_match: { type: 'phrase', query: 'closing* note*', lenient: true, fields } },
  ]);

  const exactSearches = customFieldSearches('"closing note"');
  expect(exactSearches.length).toBe(1);
  expect(exactSearches[0].query.bool.should).toEqual([
    { multi_match: { type: 'phrase', query: 'closing note', lenient: true, fields } },
  ]);

  const mixedSearches = customFieldSearches('"closing note" bravo');
  expect(mixedSearches.length).toBe(1);
  expect(mixedSearches[0].query.bool.should.length).toBe(3);
});

it('should not search the custom field values in historyFiltering mode', () => {
  const shouldSearch = elGenerateFullTextSearchShould('"closing note" bravo', { historyFiltering: true });
  expect(shouldSearch.some((clause) => clause?.nested?.path === 'custom_field_values')).toBe(false);
});

const shortIdField = 'x_opencti_short_id.keyword';
const shortIdSearches = (search, args) => elGenerateFullTextSearchShould(search, args)
  .filter((clause) => clause?.constant_score?.filter?.term?.[shortIdField] || clause?.constant_score?.filter?.prefix?.[shortIdField])
  .map((clause) => clause.constant_score);
const shortIdTerms = (search) => shortIdSearches(search).map(({ filter }) => filter.term?.[shortIdField]).filter(Boolean);
const shortIdPrefixes = (search) => shortIdSearches(search).map(({ filter }) => filter.prefix?.[shortIdField]).filter(Boolean);

it('RFC-OCTI-0025/TST-016 should search a short ID on its keyword only, the exact short ID first', () => {
  expect(shortIdSearches('IR-12')).toEqual([
    { filter: { term: { [shortIdField]: 'ir-12' } }, boost: 1000 },
    { filter: { prefix: { [shortIdField]: 'ir-12' } }, boost: 100 },
  ]);
  // A quoted short ID only matches itself, an unquoted one also the short IDs it starts, once per short ID
  expect(shortIdTerms('"rpt-7" phishing RPT-7 IR-3 ir-3')).toEqual(['rpt-7', 'ir-3']);
  expect(shortIdPrefixes('"rpt-7" phishing RPT-7 IR-3 ir-3')).toEqual(['rpt-7', 'ir-3']);
  expect(shortIdTerms('"IR-12"')).toEqual(['ir-12']);
  expect(shortIdPrefixes('"IR-12"')).toEqual([]);
  // A word without a number matches no short ID
  expect(shortIdSearches('IR-')).toEqual([]);
  expect(shortIdSearches('IR-12a')).toEqual([]);
  expect(shortIdSearches('IR-12', { historyFiltering: true })).toEqual([]);
});

it('RFC-OCTI-0025/TST-057 should search a short ID pasted with punctuation or a typographic dash as if typed plainly', () => {
  ['(IR-12),', '#IR-12.', '[IR-12]', '«IR-12»', 'IR%2D12'].forEach((search) => {
    expect(shortIdSearches(search)).toEqual(shortIdSearches('IR-12'));
  });
  // Every typographic dash of the RFC: U+2010 to U+2015 and U+2212
  ['\u2010', '\u2011', '\u2012', '\u2013', '\u2014', '\u2015', '\u2212'].forEach((dash) => {
    expect(shortIdSearches(`IR${dash}12`)).toEqual(shortIdSearches('IR-12'));
  });
  expect(shortIdTerms('(IR-12), #RPT-7. TASK\u20133')).toEqual(['ir-12', 'rpt-7', 'task-3']);
});

it('RFC-OCTI-0025/TST-067 should search the first 10 words shaped as a short ID only', () => {
  const words = Array.from({ length: 11 }, (_, index) => `IR-${index + 1}`);
  const firstTen = words.slice(0, 10).map((word) => word.toLowerCase());
  expect(shortIdTerms(words.join(' '))).toEqual(firstTen);
  expect(shortIdPrefixes(words.join(' '))).toEqual(firstTen);
  // The other words do not count
  expect(shortIdTerms(`phishing ${words.join(' campaign ')}`)).toEqual(firstTen);
  // The quoted short IDs count, in the order of the search
  const lastQuoted = `${words.slice(0, 10).join(' ')} "${words[10]}"`;
  expect(shortIdTerms(lastQuoted)).toEqual(firstTen);
  const firstQuoted = `"${words[0]}" ${words.slice(1).join(' ')}`;
  expect(shortIdTerms(firstQuoted)).toEqual(firstTen);
  expect(shortIdPrefixes(firstQuoted)).toEqual(firstTen.slice(1));
});

it('RFC-OCTI-0025/TST-016 should search a number alone on the exact sequence of the short IDs', () => {
  const field = 'x_opencti_short_id_sequence';
  const sequences = (search, args) => elGenerateFullTextSearchShould(search, args)
    .map((clause) => clause?.constant_score)
    .filter((clause) => clause?.filter?.term?.[field] !== undefined);

  const expected = [{ filter: { term: { [field]: 42 } }, boost: 1000 }];
  expect(sequences('42')).toEqual(expected);
  expect(sequences(' #42 ')).toEqual(expected);
  expect(sequences('"42"')).toEqual(expected);
  expect(sequences('2147483647')).toHaveLength(1);
  // One word of a longer search, a short ID, an IP, or a number that is not a sequence
  ['Windows 42', '42 43', 'IR-42', '10.0.0.42', '4.2', '0', '042', '2147483648'].forEach((search) => {
    expect(sequences(search)).toEqual([]);
  });
  expect(sequences('42', { historyFiltering: true })).toEqual([]);
});
