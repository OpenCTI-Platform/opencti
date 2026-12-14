import { describe, expect, it } from 'vitest';
import { dedupeHuntObservables, huntableValuesOf } from '../../../../src/modules/hunt/hunt-extract';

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

  it('should keep the first entity a duplicated value comes from', () => {
    const deduped = dedupeHuntObservables([
      { kind: 'ipv4', value: '1.2.3.4', entity_id: 'a' },
      { kind: 'ipv4', value: '1.2.3.4', entity_id: 'b' },
      { kind: 'domain', value: '1.2.3.4', entity_id: 'c' },
    ]);
    expect(deduped).toEqual([{ kind: 'ipv4', value: '1.2.3.4', entity_id: 'a' }, { kind: 'domain', value: '1.2.3.4', entity_id: 'c' }]);
  });
});
