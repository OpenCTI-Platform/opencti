import '../../../src/modules/index';
import { describe, expect, it } from 'vitest';
import {
  getDroppedRefs,
  getTypeConversionGroup,
  getTypeConversionTargets,
  isTypeConversionAllowed,
  RelationConversionAction,
  resolveRelationConversion,
  TYPE_CONVERSION_GROUP_ARSENAL,
  TYPE_CONVERSION_GROUP_THREATS,
} from '../../../src/database/type-conversion';
import { checkStixCoreRelationshipMapping } from '../../../src/database/stix';

// Readable shorthand for one relation of the entity whose type changes.
// [from type, relationship type, to type, converted side, new type of the converted entity]
type Row = [string, string, string, 'from' | 'to', string];
const resolve = ([fromType, relationshipType, toType, convertedSide, targetType]: Row) => {
  return resolveRelationConversion({ fromType, relationshipType, toType, convertedSide, targetType });
};

describe('RFC-OCTI-0013/TST-001 Type conversion groups', () => {
  it('should group the MVP 1 types', () => {
    expect(getTypeConversionGroup('Intrusion-Set')?.name).toBe(TYPE_CONVERSION_GROUP_THREATS);
    expect(getTypeConversionGroup('Threat-Actor-Group')?.name).toBe(TYPE_CONVERSION_GROUP_THREATS);
    expect(getTypeConversionGroup('Threat-Actor-Individual')?.name).toBe(TYPE_CONVERSION_GROUP_THREATS);
    expect(getTypeConversionGroup('Malware')?.name).toBe(TYPE_CONVERSION_GROUP_ARSENAL);
    expect(getTypeConversionGroup('Tool')?.name).toBe(TYPE_CONVERSION_GROUP_ARSENAL);
  });

  it('should list the other types of the group as targets', () => {
    expect(getTypeConversionTargets('Intrusion-Set')).toEqual(['Threat-Actor-Group', 'Threat-Actor-Individual']);
    expect(getTypeConversionTargets('Threat-Actor-Individual')).toEqual(['Intrusion-Set', 'Threat-Actor-Group']);
    expect(getTypeConversionTargets('Malware')).toEqual(['Tool']);
    expect(getTypeConversionTargets('Tool')).toEqual(['Malware']);
  });

  it.each([
    // Campaign is not part of the Threats group
    'Campaign',
    // Identities are out of scope
    'Individual', 'Organization', 'System', 'Sector',
    // Locations are out of scope
    'Country', 'Region',
    // MVP 2
    'Software', 'Domain-Name', 'Hostname', 'Url', 'StixFile', 'Artifact',
  ])('should not allow any conversion for %s', (type) => {
    expect(getTypeConversionGroup(type)).toBeUndefined();
    expect(getTypeConversionTargets(type)).toEqual([]);
  });

  it('should allow conversions inside a group only, in every direction', () => {
    expect(isTypeConversionAllowed('Intrusion-Set', 'Threat-Actor-Group')).toBe(true);
    expect(isTypeConversionAllowed('Threat-Actor-Group', 'Intrusion-Set')).toBe(true);
    expect(isTypeConversionAllowed('Threat-Actor-Individual', 'Threat-Actor-Group')).toBe(true);
    expect(isTypeConversionAllowed('Malware', 'Tool')).toBe(true);
    expect(isTypeConversionAllowed('Tool', 'Malware')).toBe(true);
    expect(isTypeConversionAllowed('Malware', 'Intrusion-Set')).toBe(false);
    expect(isTypeConversionAllowed('Intrusion-Set', 'Campaign')).toBe(false);
    expect(isTypeConversionAllowed('Malware', 'Malware')).toBe(false);
    expect(isTypeConversionAllowed('Tool', 'Software')).toBe(false);
  });
});

describe('RFC-OCTI-0013/TST-001 Relation conversion: Threats', () => {
  // Equivalent relations table: one row per cell.
  it.each<[...Row, string]>([
    // Intrusion Set originates from a location
    ['Intrusion-Set', 'originates-from', 'Country', 'from', 'Threat-Actor-Group', 'located-at'],
    ['Intrusion-Set', 'originates-from', 'Region', 'from', 'Threat-Actor-Group', 'located-at'],
    ['Intrusion-Set', 'originates-from', 'City', 'from', 'Threat-Actor-Individual', 'located-at'],
    // Group or Individual located at a location
    ['Threat-Actor-Group', 'located-at', 'Country', 'from', 'Intrusion-Set', 'originates-from'],
    ['Threat-Actor-Individual', 'located-at', 'City', 'from', 'Intrusion-Set', 'originates-from'],
    // Individual resides in, citizen of or national of a country
    ['Threat-Actor-Individual', 'resides-in', 'Country', 'from', 'Intrusion-Set', 'originates-from'],
    ['Threat-Actor-Individual', 'citizen-of', 'Country', 'from', 'Intrusion-Set', 'originates-from'],
    ['Threat-Actor-Individual', 'national-of', 'Country', 'from', 'Intrusion-Set', 'originates-from'],
    ['Threat-Actor-Individual', 'resides-in', 'Country', 'from', 'Threat-Actor-Group', 'located-at'],
    ['Threat-Actor-Individual', 'citizen-of', 'Country', 'from', 'Threat-Actor-Group', 'located-at'],
    ['Threat-Actor-Individual', 'national-of', 'Country', 'from', 'Threat-Actor-Group', 'located-at'],
    // Intrusion Set attributed to a campaign
    ['Intrusion-Set', 'attributed-to', 'Campaign', 'from', 'Threat-Actor-Group', 'participates-in'],
    ['Intrusion-Set', 'attributed-to', 'Campaign', 'from', 'Threat-Actor-Individual', 'participates-in'],
    // Group or Individual participates in a campaign
    ['Threat-Actor-Group', 'participates-in', 'Campaign', 'from', 'Intrusion-Set', 'attributed-to'],
    ['Threat-Actor-Individual', 'participates-in', 'Campaign', 'from', 'Intrusion-Set', 'attributed-to'],
    // Group or Individual part of a group
    ['Threat-Actor-Group', 'part-of', 'Threat-Actor-Group', 'from', 'Intrusion-Set', 'attributed-to'],
    ['Threat-Actor-Individual', 'part-of', 'Threat-Actor-Group', 'from', 'Intrusion-Set', 'attributed-to'],
    // Individual employed by a group
    ['Threat-Actor-Individual', 'employed-by', 'Threat-Actor-Group', 'from', 'Intrusion-Set', 'attributed-to'],
    ['Threat-Actor-Individual', 'employed-by', 'Threat-Actor-Group', 'from', 'Threat-Actor-Group', 'part-of'],
    // Individual employed by an organization
    ['Threat-Actor-Individual', 'employed-by', 'Organization', 'from', 'Threat-Actor-Group', 'attributed-to'],
  ])('%s %s %s (%s side) to %s: becomes %s', (...args) => {
    const row = args.slice(0, 5) as Row;
    expect(resolve(row)).toEqual({ action: RelationConversionAction.Equivalent, relationshipType: args[5] });
  });

  // Rows of the equivalent relations table where the relation is already allowed.
  it.each<Row>([
    ['Threat-Actor-Group', 'located-at', 'Country', 'from', 'Threat-Actor-Individual'],
    ['Threat-Actor-Individual', 'located-at', 'Country', 'from', 'Threat-Actor-Group'],
    ['Threat-Actor-Group', 'participates-in', 'Campaign', 'from', 'Threat-Actor-Individual'],
    ['Threat-Actor-Individual', 'participates-in', 'Campaign', 'from', 'Threat-Actor-Group'],
    ['Threat-Actor-Individual', 'part-of', 'Threat-Actor-Group', 'from', 'Threat-Actor-Group'],
  ])('%s %s %s (%s side) to %s: kept', (...row) => {
    expect(resolve(row)).toEqual({ action: RelationConversionAction.Kept, relationshipType: row[1] });
  });

  it.each<Row>([
    // To Intrusion Set: attributed to or impersonates an individual or organization
    ['Threat-Actor-Group', 'attributed-to', 'Individual', 'from', 'Intrusion-Set'],
    ['Threat-Actor-Group', 'impersonates', 'Organization', 'from', 'Intrusion-Set'],
    ['Threat-Actor-Individual', 'attributed-to', 'Organization', 'from', 'Intrusion-Set'],
    ['Threat-Actor-Individual', 'impersonates', 'Individual', 'from', 'Intrusion-Set'],
    // To Intrusion Set: cooperates with, reports to, supports or derived from a threat actor
    ['Threat-Actor-Group', 'cooperates-with', 'Threat-Actor-Group', 'from', 'Intrusion-Set'],
    ['Threat-Actor-Group', 'derived-from', 'Threat-Actor-Individual', 'from', 'Intrusion-Set'],
    ['Threat-Actor-Individual', 'reports-to', 'Threat-Actor-Group', 'from', 'Intrusion-Set'],
    ['Threat-Actor-Individual', 'supports', 'Threat-Actor-Individual', 'from', 'Intrusion-Set'],
    // To Intrusion Set: known as a persona
    ['Threat-Actor-Individual', 'known-as', 'Persona', 'from', 'Intrusion-Set'],
    // To Intrusion Set: any relation from a threat actor to the entity being changed
    ['Threat-Actor-Individual', 'part-of', 'Threat-Actor-Group', 'to', 'Intrusion-Set'],
    ['Threat-Actor-Individual', 'cooperates-with', 'Threat-Actor-Group', 'to', 'Intrusion-Set'],
    ['Threat-Actor-Individual', 'employed-by', 'Threat-Actor-Group', 'to', 'Intrusion-Set'],
    ['Threat-Actor-Individual', 'reports-to', 'Threat-Actor-Individual', 'to', 'Intrusion-Set'],
    ['Threat-Actor-Individual', 'supports', 'Threat-Actor-Individual', 'to', 'Intrusion-Set'],
    ['Threat-Actor-Group', 'derived-from', 'Threat-Actor-Individual', 'to', 'Intrusion-Set'],
    // To Intrusion Set: individual employed by an organization (no equivalent)
    ['Threat-Actor-Individual', 'employed-by', 'Organization', 'from', 'Intrusion-Set'],
    // To Threat Actor Group: Intrusion Set attributed to another threat actor
    ['Intrusion-Set', 'attributed-to', 'Threat-Actor-Group', 'from', 'Threat-Actor-Group'],
    ['Intrusion-Set', 'attributed-to', 'Threat-Actor-Individual', 'from', 'Threat-Actor-Group'],
    // To Threat Actor Group: derived from or part of an Intrusion Set
    ['Intrusion-Set', 'derived-from', 'Intrusion-Set', 'from', 'Threat-Actor-Group'],
    ['Intrusion-Set', 'part-of', 'Intrusion-Set', 'from', 'Threat-Actor-Group'],
    // To Threat Actor Group: Individual known as, reports to or supports another threat actor
    ['Threat-Actor-Individual', 'known-as', 'Threat-Actor-Individual', 'from', 'Threat-Actor-Group'],
    ['Threat-Actor-Individual', 'reports-to', 'Threat-Actor-Group', 'from', 'Threat-Actor-Group'],
    ['Threat-Actor-Individual', 'supports', 'Threat-Actor-Individual', 'from', 'Threat-Actor-Group'],
    // To Threat Actor Group: known as a persona
    ['Threat-Actor-Individual', 'known-as', 'Persona', 'from', 'Threat-Actor-Group'],
    // To Threat Actor Individual: Intrusion Set attributed to a threat actor
    ['Intrusion-Set', 'attributed-to', 'Threat-Actor-Group', 'from', 'Threat-Actor-Individual'],
    // To Threat Actor Individual: derived from an individual
    ['Threat-Actor-Group', 'derived-from', 'Threat-Actor-Individual', 'from', 'Threat-Actor-Individual'],
    // To Threat Actor Individual: Individual part of, employed by or derived from the group being changed
    ['Threat-Actor-Individual', 'part-of', 'Threat-Actor-Group', 'to', 'Threat-Actor-Individual'],
    ['Threat-Actor-Individual', 'employed-by', 'Threat-Actor-Group', 'to', 'Threat-Actor-Individual'],
    ['Threat-Actor-Individual', 'derived-from', 'Threat-Actor-Group', 'to', 'Threat-Actor-Individual'],
  ])('%s %s %s (%s side) to %s: becomes related-to', (...row) => {
    expect(resolve(row)).toEqual({ action: RelationConversionAction.RelatedTo, relationshipType: 'related-to' });
  });

  it.each<Row>([
    ['Intrusion-Set', 'uses', 'Attack-Pattern', 'from', 'Threat-Actor-Group'],
    ['Intrusion-Set', 'uses', 'Malware', 'from', 'Threat-Actor-Individual'],
    ['Threat-Actor-Group', 'targets', 'Sector', 'from', 'Intrusion-Set'],
    ['Threat-Actor-Individual', 'targets', 'Country', 'from', 'Intrusion-Set'],
    ['Intrusion-Set', 'compromises', 'Infrastructure', 'from', 'Threat-Actor-Group'],
    ['Indicator', 'indicates', 'Intrusion-Set', 'to', 'Threat-Actor-Group'],
    ['Campaign', 'attributed-to', 'Intrusion-Set', 'to', 'Threat-Actor-Group'],
    ['Campaign', 'attributed-to', 'Threat-Actor-Individual', 'to', 'Intrusion-Set'],
    ['Intrusion-Set', 'related-to', 'Report', 'from', 'Threat-Actor-Individual'],
  ])('%s %s %s (%s side) to %s: kept', (...row) => {
    expect(resolve(row)).toEqual({ action: RelationConversionAction.Kept, relationshipType: row[1] });
  });
});

describe('RFC-OCTI-0013/TST-001 Relation conversion: Malware and Tool', () => {
  it.each<[...Row, string]>([
    ['Attack-Pattern', 'delivers', 'Malware', 'to', 'Tool', 'uses'],
    ['Course-Of-Action', 'remediates', 'Malware', 'to', 'Tool', 'mitigates'],
    ['Malware', 'exploits', 'Vulnerability', 'from', 'Tool', 'targets'],
    ['Tool', 'delivers', 'Malware', 'from', 'Malware', 'drops'],
  ])('%s %s %s (%s side) to %s: becomes %s', (...args) => {
    const row = args.slice(0, 5) as Row;
    expect(resolve(row)).toEqual({ action: RelationConversionAction.Equivalent, relationshipType: args[5] });
  });

  it.each<Row>([
    // Malware to Tool: communicates with (domain, IP, Url)
    ['Malware', 'communicates-with', 'Domain-Name', 'from', 'Tool'],
    ['Malware', 'communicates-with', 'IPv4-Addr', 'from', 'Tool'],
    ['Malware', 'communicates-with', 'IPv6-Addr', 'from', 'Tool'],
    ['Malware', 'communicates-with', 'Url', 'from', 'Tool'],
    // Malware to Tool: downloads or drops (file, malware, tool)
    ['Malware', 'downloads', 'StixFile', 'from', 'Tool'],
    ['Malware', 'drops', 'StixFile', 'from', 'Tool'],
    ['Malware', 'downloads', 'Malware', 'from', 'Tool'],
    ['Malware', 'drops', 'Tool', 'from', 'Tool'],
    // Malware to Tool: beacons to or exfiltrates to infrastructure
    ['Malware', 'beacons-to', 'Infrastructure', 'from', 'Tool'],
    ['Malware', 'exfiltrates-to', 'Infrastructure', 'from', 'Tool'],
    // Malware to Tool: authored by
    ['Malware', 'authored-by', 'Intrusion-Set', 'from', 'Tool'],
    ['Malware', 'authored-by', 'Threat-Actor-Group', 'from', 'Tool'],
    // Malware to Tool: originates from a location
    ['Malware', 'originates-from', 'Country', 'from', 'Tool'],
    // Malware to Tool: controls, variant of, derived from or uses another malware or tool
    ['Malware', 'controls', 'Malware', 'from', 'Tool'],
    ['Malware', 'variant-of', 'Malware', 'from', 'Tool'],
    ['Malware', 'derived-from', 'Malware', 'from', 'Tool'],
    ['Malware', 'uses', 'Malware', 'from', 'Tool'],
    ['Malware', 'uses', 'Tool', 'from', 'Tool'],
    // Malware to Tool: infrastructure controls or delivers
    ['Infrastructure', 'controls', 'Malware', 'to', 'Tool'],
    ['Infrastructure', 'delivers', 'Malware', 'to', 'Tool'],
    // Malware to Tool: channel delivers or drops
    ['Channel', 'delivers', 'Malware', 'to', 'Tool'],
    ['Channel', 'drops', 'Malware', 'to', 'Tool'],
    // Malware to Tool: links from a malware analysis
    ['Malware-Analysis', 'characterizes', 'Malware', 'to', 'Tool'],
    ['Malware-Analysis', 'analysis-of', 'Malware', 'to', 'Tool'],
    ['Malware-Analysis', 'static-analysis-of', 'Malware', 'to', 'Tool'],
    ['Malware-Analysis', 'dynamic-analysis-of', 'Malware', 'to', 'Tool'],
    // Tool to Malware: has a vulnerability, organization uses the tool, derived from a tool
    ['Tool', 'has', 'Vulnerability', 'from', 'Malware'],
    ['Organization', 'uses', 'Tool', 'to', 'Malware'],
    ['Tool', 'derived-from', 'Tool', 'from', 'Malware'],
  ])('%s %s %s (%s side) to %s: becomes related-to', (...row) => {
    expect(resolve(row)).toEqual({ action: RelationConversionAction.RelatedTo, relationshipType: 'related-to' });
  });

  it.each<Row>([
    ['Intrusion-Set', 'uses', 'Malware', 'to', 'Tool'],
    ['Malware', 'targets', 'Sector', 'from', 'Tool'],
    ['Indicator', 'indicates', 'Tool', 'to', 'Malware'],
    ['Tool', 'uses', 'Attack-Pattern', 'from', 'Malware'],
    ['Course-Of-Action', 'mitigates', 'Tool', 'to', 'Malware'],
  ])('%s %s %s (%s side) to %s: kept', (...row) => {
    expect(resolve(row)).toEqual({ action: RelationConversionAction.Kept, relationshipType: row[1] });
  });
});

describe('RFC-OCTI-0013/TST-001 Relation conversion: guards', () => {
  it('should refuse a conversion outside a group', () => {
    expect(() => resolve(['Malware', 'uses', 'Attack-Pattern', 'from', 'Intrusion-Set'])).toThrow('Type conversion not allowed');
    expect(() => resolve(['Software', 'has', 'Vulnerability', 'from', 'Tool'])).toThrow('Type conversion not allowed');
  });

  // Sightings and refs point to the survivor as they are: converting them would turn them into "related-to"
  it.each<Row>([
    ['Indicator', 'stix-sighting-relationship', 'Intrusion-Set', 'to', 'Threat-Actor-Group'],
    ['Report', 'object', 'Intrusion-Set', 'to', 'Threat-Actor-Group'],
    ['Malware', 'object-marking', 'Marking-Definition', 'from', 'Tool'],
  ])('should refuse %s %s %s, which is not a core relationship', (...row) => {
    expect(() => resolve(row)).toThrow('Only STIX core relationships can be converted');
  });

  it('should always return a relation the schema allows', () => {
    const rows: Row[] = [
      ['Intrusion-Set', 'originates-from', 'Country', 'from', 'Threat-Actor-Group'],
      ['Threat-Actor-Individual', 'employed-by', 'Organization', 'from', 'Threat-Actor-Group'],
      ['Threat-Actor-Individual', 'employed-by', 'Organization', 'from', 'Intrusion-Set'],
      ['Attack-Pattern', 'delivers', 'Malware', 'to', 'Tool'],
      ['Tool', 'delivers', 'Malware', 'from', 'Malware'],
    ];
    rows.forEach(([fromType, relationshipType, toType, side, targetType]) => {
      const { relationshipType: result } = resolve([fromType, relationshipType, toType, side, targetType]);
      const newFrom = side === 'from' ? targetType : fromType;
      const newTo = side === 'to' ? targetType : toType;
      expect(checkStixCoreRelationshipMapping(newFrom, newTo, result)).toBe(true);
    });
  });
});

describe('RFC-OCTI-0013/TST-001 Dropped refs', () => {
  it('should list the refs the new type does not have', () => {
    expect(getDroppedRefs('Malware', 'Tool').map((ref) => ref.name).sort()).toEqual(['operatingSystems', 'samples']);
    expect(getDroppedRefs('Threat-Actor-Individual', 'Intrusion-Set').map((ref) => ref.name).sort()).toEqual(['bornIn', 'ethnicity']);
    expect(getDroppedRefs('Threat-Actor-Individual', 'Threat-Actor-Group').map((ref) => ref.name).sort()).toEqual(['bornIn', 'ethnicity']);
  });

  it('should drop nothing when the new type has every ref', () => {
    expect(getDroppedRefs('Tool', 'Malware')).toEqual([]);
    expect(getDroppedRefs('Intrusion-Set', 'Threat-Actor-Group')).toEqual([]);
    expect(getDroppedRefs('Threat-Actor-Group', 'Threat-Actor-Individual')).toEqual([]);
  });

  it('should refuse a conversion outside a group', () => {
    expect(() => getDroppedRefs('Malware', 'Intrusion-Set')).toThrow('Type conversion not allowed');
  });
});
