import { describe, expect, it, vi } from 'vitest';
import { Worker } from 'worker_threads';
import { enableJsonMapperFormulas } from '../../utils/jsonMapper';
import prepareJsonMapper from '../../../src/parser/json-mapper';
import { JsonMapperRepresentationType } from '../../../src/modules/internal/jsonMapper/jsonMapper-types';
import { STIX_EXT_OCTI_SCO } from '../../../src/types/stix-2-1-extensions';
import { ENTITY_TYPE_INDICATOR } from '../../../src/modules/indicator/indicator-types';
import { ENTITY_TYPE_MALWARE } from '../../../src/schema/stixDomainObject';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { cisa_data, cisa_mapper } from './json-mapper-cisa';
import { trino_data, trino_mapper } from './json-mapper-trino';
import { misp_data, misp_mapper } from './json-mapper-misp';
import { ecrime_data, ecrime_mapper } from './json-mapper-ecrime';
import { domains_data, domains_mapper } from './json-mapper-domains';
import { indicators_data, indicators_mapper } from './json-mapper-indicators';
import { complex_data, complex_identifier_mapper } from './json-mapper-complex-identifier';
import { groupings_data, groupings_mapper } from './json-mapper-groupings';

const buildMaps = (objects) => {
  const mapById = new Map();
  const mapByType = new Map();
  const mapByFromAndTo = new Map();
  for (let index = 0; index < objects.length; index += 1) {
    const element = objects[index];
    mapById.set(element.id, element);
    if (element.type === 'relationship') {
      mapByFromAndTo.set(`${element.source_ref}-${element.target_ref}`, element);
    }
    if (mapByType.has(element.type)) {
      const vals = mapByType.get(element.type);
      vals.push(element);
      mapByType.set(element.type, vals);
    } else {
      mapByType.set(element.type, [element]);
    }
  }
  return { mapById, mapByType, mapByFromAndTo };
};

describe('JSON mapper testing', () => {
  it('should cisa correctly parsed', async () => {
    const objects = await prepareJsonMapper(cisa_mapper)(testContext, ADMIN_USER, cisa_data);
    const { mapById, mapByType, mapByFromAndTo } = buildMaps(objects);
    // Note: Software standard_id generation is now case-insensitive on name,
    // so case-variant duplicates in the CISA fixture collapse into a single
    // Software entity (hence -2 softwares and -2 relationships vs previous counts).
    expect(objects.length).toBe(3552);
    expect(mapByType.get('marking-definition').length).toBe(1);
    expect(mapByType.get('identity').length).toBe(1);
    expect(mapByType.get('software').length).toBe(526);
    expect(mapByType.get('vulnerability').length).toBe(1249);
    expect(mapByType.get('relationship').length).toBe(1775);
    // Test software binding (id depends on the lower-cased name).
    const software = mapById.get('software--a71e777c-aa42-5279-ae89-785d9e414693');
    expect(software.name).toBe('Windows');
    expect(software.vendor).toBe('Microsoft');
    // Test vulnerability binding
    const vulnerability = mapById.get('vulnerability--4c64fad0-de31-5fdb-ad73-34beff2c3943');
    expect(vulnerability.name).toBe('CVE-2025-21335');
    expect(vulnerability.description).toBe('Microsoft Windows Hyper-V NT Kernel Integration VSP contains a use-after-free vulnerability that allows a local attacker to gain SYSTEM privileges.');
    expect(vulnerability.created_by_ref).toBe('identity--80f07246-1c8c-5225-9ac5-fba6d6345f99');
    expect(vulnerability.object_marking_refs[0]).toBe('marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9');
    // Test relationship binding
    const relationship = mapByFromAndTo.get(`${software.id}-${vulnerability.id}`);
    expect(relationship).not.toBeNull();
  });
  it('should trino correctly parsed', async () => {
    const objects = await prepareJsonMapper(trino_mapper)(testContext, ADMIN_USER, trino_data);
    const { mapById, mapByType } = buildMaps(objects);
    expect(mapByType.get('identity').length).toBe(40);
    // Test organization binding
    const organization = mapById.get('identity--c8b81eb7-706a-5ec5-a0a0-804064556134');
    expect(organization.name).toBe('c6f0e1718c2140b348432e9b00000019');
    expect(organization.identity_class).toBe('organization');
  });
  it('rejects legacy mapper variables before mapping records', () => {
    expect(() => prepareJsonMapper(misp_mapper)).toThrow('JSON mapper variables');
  });

  it('rejects legacy complex attributes even when no records match', () => {
    expect(() => prepareJsonMapper({ ...misp_mapper, variables: [] })).toThrow('Complex JSON mapper attributes');
  });

  it('maps the converted MISP configuration without calculated indicators or scores', async () => {
    const representations = misp_mapper.representations
      .filter((rep) => ![ENTITY_TYPE_INDICATOR, 'based-on', 'indicates'].includes(rep.target.entity_type))
      .map((rep) => {
        const attributes = rep.attributes.filter((attribute) => attribute.mode !== 'complex');
        if (rep.id === 'markingRepresentation') attributes.push({ key: 'definition_type', mode: 'simple', default_values: ['tlp'] });
        if (rep.id === 'galaxy-malpedia-malware') attributes.push({ key: 'name', mode: 'simple', attr_path: { path: '$.value' } });
        if (rep.id === 'event-reports-reports') attributes.push({ key: 'name', mode: 'simple', attr_path: { path: '$.info' } });
        return { ...rep, attributes };
      });
    const map = prepareJsonMapper({ ...misp_mapper, representations, variables: [] });
    const objects = await map(testContext, ADMIN_USER, misp_data);
    const { mapById, mapByType } = buildMaps(objects);
    expect(mapByType.has('indicator')).toBe(false);
    expect(mapByType.get('relationship')).toHaveLength(233);
    const file = mapById.get('file--1b6bb8bc-bc12-5fe7-9d5c-43fce2a4ac84');
    const report = mapById.get('report--589c20b9-e5c9-5239-99e8-01a1bc0529e0');
    expect(file.object_marking_refs).toEqual(['marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9']);
    expect(report.object_refs).toContain(file.id);
    expect(report.object_refs).toHaveLength(63);
    expect(report.external_references).toHaveLength(83);
  });

  it('maps MISP formulas when explicitly enabled', async () => {
    enableJsonMapperFormulas();
    const objects = await prepareJsonMapper(misp_mapper, { externalUri: 'http://localhost' })(testContext, ADMIN_USER, misp_data);
    const { mapById, mapByType } = buildMaps(objects);
    expect(mapByType.get('marking-definition').length).toBe(1);
    expect(mapByType.get('location').length).toBe(1);
    expect(mapByType.get('identity').length).toBe(1);
    expect(mapByType.get('external-reference').length).toBe(83);
    expect(mapByType.get('domain-name').length).toBe(2);
    expect(mapByType.get('intrusion-set').length).toBe(2);
    expect(mapByType.get('malware').length).toBe(2);
    expect(mapByType.get('file').length).toBe(12);
    expect(mapByType.get('indicator').length).toBe(58);
    expect(mapByType.get('ipv4-addr').length).toBe(44);
    expect(mapByType.get('note').length).toBe(2);
    expect(mapByType.get('report').length).toBe(1);
    expect(mapByType.get('relationship').length).toBe(523);
    // Test external reference binding
    const externalReference = mapById.get('external-reference--42ed5840-451b-55e0-8b34-fcb2eb773bf3');
    expect(externalReference.source_name).toBe('External analysis');
    expect(externalReference.external_id).toBe('335bd77b-81c4-4720-94f6-bf672b62d092');
    expect(externalReference.url).toBe('https://www.microsoft.com/en-us/security/blog/2024/12/04/frequent-freeloader-part-i-secret-blizzard-compromising-storm-0156-infrastructure-for-espionage/');
    // Test domain binding
    const domain = mapById.get('domain-name--07f3ac51-335f-524c-918f-86f80da2bce3');
    expect(domain.value).toBe('hostelhotels.net');
    // Test intrusion-set binding
    const intrusionSet = mapById.get('intrusion-set--62b3f3f6-d0c0-546b-a153-ac278a822794');
    expect(intrusionSet.name).toBe('Secret Blizzard');
    expect(intrusionSet.aliases).toStrictEqual(['KRYPTON', 'Venomous Bear', 'Turla', 'Snake']);
    // Test malware binding
    const malware = mapById.get('malware--497fe074-67e0-5640-b7a5-af2e36a5e1db');
    expect(malware.name).toBe('TinyTurla');
    expect(malware.description).toBe('Talos describes this as a malware family with very scoped functionality and thus a small code footprint, likely used as a second chance backdoor.');
    expect(malware.is_family).toBeTruthy();
    // Test file binding
    const file = mapById.get('file--1b6bb8bc-bc12-5fe7-9d5c-43fce2a4ac84');
    expect(file.object_marking_refs[0]).toBe('marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9');
    expect(file.hashes['SHA-256']).toBe('aba8b59281faa8c1c43a4ca7af075edd3e3516d3cef058a1f43b093177b8f83c');
    expect(file.extensions[STIX_EXT_OCTI_SCO].description).toBe('CrimsonRAT SHA-256 (lustsorelfar.exe) - Storm-0156');
    expect(file.extensions[STIX_EXT_OCTI_SCO].score).toBe(290);
    // Test report binding
    const report = mapById.get('report--589c20b9-e5c9-5239-99e8-01a1bc0529e0');
    expect(report.object_marking_refs[0]).toBe('marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9');
    expect(report.external_references.length).toBe(83);
    expect(report.external_references[0].source_name).toBe('External analysis');
    expect(report.external_references[0].url).toBe('https://www.microsoft.com/en-us/security/blog/2024/12/04/frequent-freeloader-part-i-secret-blizzard-compromising-storm-0156-infrastructure-for-espionage/');
    expect(report.external_references[0].external_id).toBe('335bd77b-81c4-4720-94f6-bf672b62d092');
    expect(report.name).toBe('Secret Blizzard compromising Storm-0156 infrastructure for espionage / Snowblind: The Invisible Hand of Secret Blizzard');
    expect(report.report_types).toStrictEqual(['misp-event']);
    expect(report.object_refs.length).toBe(121);
  });
  it('should ecrime correctly parsed', async () => {
    const objects = await prepareJsonMapper(ecrime_mapper)(testContext, ADMIN_USER, ecrime_data);
    const { mapByType, mapByFromAndTo } = buildMaps(objects);
    expect(objects.length).toBe(26);
    expect(mapByType.get('identity').length).toBe(9);
    expect(mapByType.get('location').length).toBe(2);
    expect(mapByType.get('intrusion-set').length).toBe(1);
    expect(mapByType.get('report').length).toBe(5);
    expect(mapByType.get('relationship').length).toBe(9);

    // Test organization binding
    const organizations = mapByType.get('identity').filter((i) => i.identity_class === 'organization');
    const organization = organizations.find((o) => o.name === 'MOBI Technologies, Inc.');
    expect(organization).toBeDefined();
    expect(organization.description).toBe('11-50 employees');

    // Test intrusion-set binding
    const intrusionSets = mapByType.get('intrusion-set');
    const intrusionSet = intrusionSets.find((i) => i.name === 'Akira');
    expect(intrusionSet).toBeDefined();

    // Test relationship binding
    const relationship = mapByFromAndTo.get(`${intrusionSet.id}-${organization.id}`);
    expect(relationship).not.toBeNull();
    expect(relationship.relationship_type).toBe('targets');

    // Test report binding
    const reports = mapByType.get('report');
    const report = reports.find((r) => r.name === 'MOBI Technologies');
    expect(report).toBeDefined();

    // Verify object_refs contains United States (Country) and Consumer Electronics (Sector)
    const locations = mapByType.get('location');
    const country = locations.find((l) => l.name === 'United States');
    expect(country).toBeDefined();

    const identities = mapByType.get('identity');
    const sector = identities.find((i) => i.name === 'Consumer Electronics');
    expect(sector).toBeDefined();
    expect(report.object_refs.length).toBe(2);
    expect(report.object_refs).toContain(country.id);
    expect(report.object_refs).toContain(sector.id);
  });
  it('should domains correctly parsed', async () => {
    const objects = await prepareJsonMapper(domains_mapper)(testContext, ADMIN_USER, domains_data);
    const { mapByType } = buildMaps(objects);
    expect(objects.length).toBe(1);
    expect(mapByType.get('domain-name').length).toBe(1);

    // Test domain binding
    const domain = mapByType.get('domain-name')[0];
    expect(domain.value).toBe('evil.com');
  });
  it('should indicators correctly parsed', async () => {
    const objects = await prepareJsonMapper(indicators_mapper)(testContext, ADMIN_USER, indicators_data);
    const { mapByType } = buildMaps(objects);
    expect(objects.length).toBe(4);
    expect(mapByType.get('indicator').length).toBe(2);
    expect(mapByType.get('external-reference').length).toBe(2);

    // Test indicator binding
    const indicators = mapByType.get('indicator');
    const indicator1 = indicators.find((i) => i.name === "[domain-name:value = 'malicious.com']");
    const indicator2 = indicators.find((i) => i.name === "[domain-name:value = 'malicious2.com']");
    expect(indicator1.external_references.length).toBe(1);
    expect(indicator1.external_references[0].url).toBe('https://abuse.ch/domain/malicious.com');
    expect(indicator2.external_references.length).toBe(1);
    expect(indicator2.external_references[0].url).toBe('https://abuse.ch/domain/malicious2.com');
  });
  it('should groupings correctly parsed', async () => {
    const objects = await prepareJsonMapper(groupings_mapper)(testContext, ADMIN_USER, groupings_data);
    const { mapByType } = buildMaps(objects);
    expect(objects.length).toBe(10);
    expect(mapByType.get('indicator').length).toBe(3);
    expect(mapByType.get('grouping').length).toBe(2);
    expect(mapByType.get('location').length).toBe(5); // 5 countries

    const groupings = mapByType.get('grouping');
    const ohio = groupings.find((i) => i.name === 'Ohio');
    expect(ohio.object_refs.length).toBe(3);
    expect(ohio.object_refs.filter((r) => r.startsWith('location--')).length).toBe(2);
    expect(ohio.object_refs.filter((r) => r.startsWith('indicator--')).length).toBe(1);

    const florida = groupings.find((i) => i.name === 'Florida');
    expect(florida.object_refs.length).toBe(5);
    expect(florida.object_refs.filter((r) => r.startsWith('location--')).length).toBe(3);
    expect(florida.object_refs.filter((r) => r.startsWith('indicator--')).length).toBe(2);
  });
  it('should complex identifiers correctly parsed', async () => {
    const objects = await prepareJsonMapper(complex_identifier_mapper)(testContext, ADMIN_USER, complex_data);
    const { mapByType } = buildMaps(objects);
    expect(objects.length).toBe(3);

    // Check domains exist
    const domains = mapByType.get('domain-name');
    expect(domains.length).toBe(2);
    const source = domains.find((d) => d.value === 'source.com');
    const target = domains.find((d) => d.value === 'target.com');
    expect(source).toBeDefined();
    expect(target).toBeDefined();

    // Check relationship is created and linked
    const rel = mapByType.get('relationship')[0];
    expect(rel).toBeDefined();
    expect(rel.source_ref).toBe(source.id);
    expect(rel.target_ref).toBe(target.id);
  });
});

describe('JSON mapper extractWithRegexp', () => {
  const makeMapper = (formula) => ({
    type: 'jsonMapper',
    name: 'regexp-test',
    variables: [],
    representations: [{
      id: 'rep1',
      type: JsonMapperRepresentationType.Entity,
      target: { entity_type: ENTITY_TYPE_MALWARE, path: '$[*]' },
      identifier: undefined,
      attributes: [
        { key: 'name', mode: 'complex', complex_path: { variables: [{ variable: 'name', path: '$.name' }], formula } },
        { key: 'is_family', mode: 'simple', default_values: ['true'] },
      ],
    }],
  });

  it('should extract a capture group from a matching value', async () => {
    enableJsonMapperFormulas();
    const data = JSON.stringify([{ name: 'CobaltStrike - T1059' }]);
    const objects = await prepareJsonMapper(makeMapper('extractWithRegexp("(.*)( - )([A-Z][0-9]{1,})", 1, name)'))(testContext, ADMIN_USER, data);
    expect(objects[0].name).toBe('CobaltStrike');
  });

  it('should return the original value when the pattern does not match', async () => {
    enableJsonMapperFormulas();
    const data = JSON.stringify([{ name: 'Sliver' }]);
    const objects = await prepareJsonMapper(makeMapper('extractWithRegexp("(.*)( - )([A-Z][0-9]{1,})", 1, name)'))(testContext, ADMIN_USER, data);
    expect(objects[0].name).toBe('Sliver');
  });

  it('should return the original value when groupIndex is out of range', async () => {
    enableJsonMapperFormulas();
    const data = JSON.stringify([{ name: 'CobaltStrike - T1059' }]);
    // Pattern has 3 groups; groupIndex 99 is out of range
    const objects = await prepareJsonMapper(makeMapper('extractWithRegexp("(.*)( - )([A-Z][0-9]{1,})", 99, name)'))(testContext, ADMIN_USER, data);
    expect(objects[0].name).toBe('CobaltStrike - T1059');
  });
});

describe('JSON mapper patternFromValue', () => {
  const makeMapper = (formula) => ({
    type: 'jsonMapper',
    name: 'pattern-test',
    variables: [],
    representations: [{
      id: 'rep1',
      type: JsonMapperRepresentationType.Entity,
      target: { entity_type: ENTITY_TYPE_MALWARE, path: '$[*]' },
      identifier: undefined,
      attributes: [
        { key: 'name', mode: 'complex', complex_path: { variables: [{ variable: 'value', path: '$.value' }], formula } },
        { key: 'is_family', mode: 'simple', default_values: ['true'] },
      ],
    }],
  });

  it('should build the pattern from the value as it is', async () => {
    enableJsonMapperFormulas();
    const data = JSON.stringify([{ value: '1.1.1.1' }, { value: ['1.1.1.1', '2.2.2.2'] }]);
    const objects = await prepareJsonMapper(makeMapper('patternFromValue("IPv4-Addr", value)'))(testContext, ADMIN_USER, data);
    expect(objects.map((o) => o.name)).toEqual(["[ipv4-addr:value = '1.1.1.1']", "[ipv4-addr:value IN ('1.1.1.1','2.2.2.2')]"]);
  });

  it('should return invalid when the pattern cannot be built', async () => {
    enableJsonMapperFormulas();
    const data = JSON.stringify([{ other: '1.1.1.1' }]);
    const objects = await prepareJsonMapper(makeMapper('patternFromValue("IPv4-Addr", value)'))(testContext, ADMIN_USER, data);
    expect(objects[0].name).toBe('invalid');
  });
});

describe('JSON mapper independent paths', () => {
  it('should evaluate an independent filter once per mapping execution', async () => {
    enableJsonMapperFormulas();
    const source = "$.meta[?(@.k == 'source')].v";
    const mapper = {
      type: 'jsonMapper',
      name: 'independent-test',
      variables: [],
      representations: [{
        id: 'rep1',
        type: JsonMapperRepresentationType.Entity,
        target: { entity_type: ENTITY_TYPE_MALWARE, path: '$.items[*]' },
        identifier: undefined,
        attributes: [
          {
            key: 'name',
            mode: 'complex',
            complex_path: {
              variables: [{ variable: 'name', path: '$.name' }, { variable: 'source', path: source, independent: true }],
              formula: 'name + " (" + source + ")"',
            },
          },
          { key: 'description', mode: 'simple', attr_path: { path: source, independent: true } },
          { key: 'is_family', mode: 'simple', default_values: ['true'] },
        ],
      }],
    };
    const data = JSON.stringify({ meta: [{ k: 'source', v: 'feed' }], items: [{ name: 'Sliver' }, { name: 'Emotet' }, { name: 'Qakbot' }] });
    const postMessageSpy = vi.spyOn(Worker.prototype, 'postMessage');
    try {
      const objects = await prepareJsonMapper(mapper)(testContext, ADMIN_USER, data);
      expect(objects.map((o) => o.name)).toEqual(['Sliver (feed)', 'Emotet (feed)', 'Qakbot (feed)']);
      expect(objects.map((o) => o.description)).toEqual(['feed', 'feed', 'feed']);
      // The filter does not depend on the record: the document goes to the worker once, not once per record and attribute
      const jsonPathQueries = postMessageSpy.mock.calls.filter(([message]) => message && 'path' in message);
      expect(jsonPathQueries).toHaveLength(1);
    } finally {
      postMessageSpy.mockRestore();
    }
  });
});
