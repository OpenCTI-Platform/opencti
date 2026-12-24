import { describe, expect, it } from 'vitest';
import { buildHuntItems, huntableValuesOf, huntCandidatesOf } from '../../../../src/modules/hunt/hunt-extract';

describe('Hunt: huntable values', () => {
  it('should take one value from an address, a domain or an URL', () => {
    expect(huntableValuesOf({ entity_type: 'IPv4-Addr', value: ' 185.220.101.34 ' })).toEqual([{ kind: 'ipv4', value: '185.220.101.34' }]);
    expect(huntableValuesOf({ entity_type: 'Domain-Name', value: 'Update-CDN.Example.' })).toEqual([{ kind: 'domain', value: 'update-cdn.example' }]);
    expect(huntableValuesOf({ entity_type: 'Hostname', value: 'c2.example' })).toEqual([{ kind: 'domain', value: 'c2.example' }]);
    expect(huntableValuesOf({ entity_type: 'Url', value: 'https://c2.example/a' })).toEqual([{ kind: 'url', value: 'https://c2.example/a' }]);
  });

  it('should take every known hash of a file, lowercased', () => {
    const md5 = 'D41D8CD98F00B204E9800998ECF8427E';
    const sha256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
    const values = huntableValuesOf({ entity_type: 'StixFile', hashes: { MD5: md5, 'SHA-256': sha256, SSDEEP: '3:abc' } });
    expect(values).toEqual([{ kind: 'md5', value: md5.toLowerCase() }, { kind: 'sha256', value: sha256 }]);
  });

  it('should read the STIX type of an observable taken from a pattern', () => {
    expect(huntableValuesOf({ type: 'IPv4-Addr', value: '10.0.0.1' })).toEqual([{ kind: 'ipv4', value: '10.0.0.1' }]);
  });

  it('should leave out what is not an atomic value', () => {
    expect(huntableValuesOf({ entity_type: 'IPv4-Addr', value: '10.0.0.0/8' })).toEqual([]);
    expect(huntableValuesOf({ entity_type: 'StixFile', hashes: { MD5: 'not-a-hash' } })).toEqual([]);
    expect(huntableValuesOf({ entity_type: 'Email-Addr', value: 'a@b.c' })).toEqual([]);
    expect(huntableValuesOf({ entity_type: 'Domain-Name', value: '   ' })).toEqual([]);
  });
});

describe('Hunt: what each object gives to look for', () => {
  const now = new Date('2026-12-24T00:00:00.000Z');
  const candidatesOf = (entity: Record<string, unknown>, nativeAllowed = true) => huntCandidatesOf({ entity_type: 'Indicator', ...entity }, 'My rule', { nativeAllowed, now });

  it('should search the values of a STIX pattern', () => {
    expect(candidatesOf({ pattern_type: 'stix', pattern: "[ipv4-addr:value = '1.2.3.4']" }).candidates).toEqual([{ type: 'value', kind: 'ipv4', value: '1.2.3.4' }]);
  });

  it('should run Sigma rules and native queries as rules', () => {
    expect(candidatesOf({ pattern_type: 'sigma', pattern: 'title: x' }).candidates).toEqual([{ type: 'rule', kind: 'sigma', value: 'My rule', content: 'title: x' }]);
    expect(candidatesOf({ pattern_type: 'YARA-L', pattern: 'rule x {}' }).candidates[0].kind).toEqual('yara-l');
  });

  it('should keep native queries for who may run them', () => {
    expect(candidatesOf({ pattern_type: 'spl', pattern: 'index=*' }, false)).toEqual({ candidates: [], reason: 'not_allowed' });
    expect(candidatesOf({ pattern_type: 'sigma', pattern: 'title: x' }, false).reason).toBeUndefined();
  });

  it('should skip revoked and expired indicators, and tell why', () => {
    const pattern = { pattern_type: 'stix', pattern: "[ipv4-addr:value = '1.2.3.4']" };
    expect(candidatesOf({ ...pattern, revoked: true })).toEqual({ candidates: [], reason: 'revoked' });
    expect(candidatesOf({ ...pattern, valid_until: '2026-12-23T00:00:00.000Z' })).toEqual({ candidates: [], reason: 'expired' });
    expect(candidatesOf({ ...pattern, valid_until: '2026-12-25T00:00:00.000Z' }).reason).toBeUndefined();
  });

  it('should skip what cannot be hunted, and tell so', () => {
    expect(candidatesOf({ pattern_type: 'yara', pattern: 'rule x {}' }).reason).toEqual('unsupported');
    expect(candidatesOf({ entity_type: 'Email-Addr', value: 'a@b.c' }).reason).toEqual('unsupported');
  });

  it('should search the same value once, linked to every object it comes from', () => {
    const source = (id: string) => ({ entity_id: id, entity_type: 'Indicator', entity_name: id });
    const items = buildHuntItems([
      { candidate: { type: 'value', kind: 'ipv4', value: '1.2.3.4' }, source: source('a') },
      { candidate: { type: 'value', kind: 'ipv4', value: '1.2.3.4' }, source: source('b') },
      { candidate: { type: 'value', kind: 'ipv4', value: '1.2.3.4' }, source: source('b') },
      { candidate: { type: 'value', kind: 'domain', value: '1.2.3.4' }, source: source('c') },
      { candidate: { type: 'rule', kind: 'sigma', value: 'One name', content: 'title: x' }, source: source('d') },
      { candidate: { type: 'rule', kind: 'sigma', value: 'Another name', content: 'title: x\n' }, source: source('e') },
    ] as Parameters<typeof buildHuntItems>[0]);
    expect(items.map(({ id, sources }) => [id, sources.map(({ entity_id }) => entity_id)])).toEqual([['value-1', ['a', 'b']], ['value-2', ['c']], ['rule-1', ['d', 'e']]]);
  });
});
