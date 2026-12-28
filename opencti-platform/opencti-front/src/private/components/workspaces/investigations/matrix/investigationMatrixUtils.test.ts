import { describe, expect, it } from 'vitest';
import {
  formatAttackPatternLabel,
  getInvestigationAttackPatterns,
  getHiddenByFilters,
  getKillChainTechniqueIds,
  getUnplacedAttackPatterns,
  MatrixPhase,
  pickDefaultKillChain,
} from './investigationMatrixUtils';
import { ObjectToParse } from '../../../../../components/graph/utils/useGraphParser';
import type { TechniqueUsage } from './matrixTypes';

const object = (id: string, entity_type: string, name?: string) => (
  { id, entity_type, name, parent_types: [] } as unknown as ObjectToParse
);

const phase = (kill_chain_name: string, attackPatterns: { id: string; subs?: string[] }[]) => ({
  kill_chain_id: `${kill_chain_name}-phase`,
  kill_chain_name,
  phase_name: 'execution',
  x_opencti_order: 1,
  attackPatterns: attackPatterns.map(({ id, subs = [] }) => ({
    attack_pattern_id: id,
    name: id,
    description: null,
    x_mitre_id: null,
    subAttackPatterns: subs.map((sub) => ({ attack_pattern_id: sub, name: sub, description: null, x_mitre_id: null, depth: sub.split('.').length - 1 })),
    subAttackPatternsSearchText: null,
    killChainPhasesIds: [],
  })),
}) as unknown as MatrixPhase;

describe('getInvestigationAttackPatterns', () => {
  it('keeps only attack patterns, with their main representative as name', () => {
    const result = getInvestigationAttackPatterns([
      object('ap-1', 'Attack-Pattern', 'Alpha'),
      object('is-1', 'Intrusion-Set', 'APT'),
      object('rel-1', 'uses'),
    ]);
    expect(result).toEqual([{ id: 'ap-1', name: 'Alpha' }]);
  });

  it('keeps the T-code of an attack pattern', () => {
    const result = getInvestigationAttackPatterns([
      { ...object('ap-2', 'Attack-Pattern', 'Phishing'), x_mitre_id: 'T1566' } as ObjectToParse,
    ]);
    expect(result).toEqual([{ id: 'ap-2', name: 'Phishing', x_mitre_id: 'T1566' }]);
  });
});

describe('formatAttackPatternLabel', () => {
  it('labels an attack pattern with its T-code and name', () => {
    expect(formatAttackPatternLabel({ id: 'a', name: 'Phishing', x_mitre_id: 'T1566' })).toBe('T1566 - Phishing');
  });

  it('labels an attack pattern without T-code by its name', () => {
    expect(formatAttackPatternLabel({ id: 'a', name: 'Custom' })).toBe('Custom');
  });
});

describe('pickDefaultKillChain', () => {
  it('prefers mitre-attack when present', () => {
    expect(pickDefaultKillChain(['b', 'mitre-attack'])).toBe('mitre-attack');
  });

  it('falls back to the first kill chain alphabetically', () => {
    expect(pickDefaultKillChain(['zeta', 'alpha'])).toBe('alpha');
  });

  it('gives undefined without kill chain', () => {
    expect(pickDefaultKillChain([])).toBeUndefined();
  });
});

describe('getKillChainTechniqueIds', () => {
  it('collects techniques and sub-techniques of the selected kill chain only', () => {
    const phases = [
      phase('mitre-attack', [{ id: 'ap-1', subs: ['ap-1.1'] }, { id: 'ap-2' }]),
      phase('other', [{ id: 'ap-3' }]),
    ];
    expect(getKillChainTechniqueIds(phases, 'mitre-attack')).toEqual(new Set(['ap-1', 'ap-1.1', 'ap-2']));
  });
});

describe('getKillChainTechniqueIds with grandchildren', () => {
  it('places a grandchild listed in the flat sub-technique list', () => {
    const phases = [phase('disarm', [{ id: 'T1', subs: ['T1.1', 'T1.1.1', 'T1.2'] }])];
    expect(getKillChainTechniqueIds(phases, 'disarm')).toEqual(new Set(['T1', 'T1.1', 'T1.1.1', 'T1.2']));
  });
});

describe('getUnplacedAttackPatterns', () => {
  it('returns the attack patterns absent from the kill chain (revoked or unknown) only', () => {
    const placed = { id: 'ap-1', name: 'Placed' };
    const revoked = { id: 'ap-revoked', name: 'Revoked' };
    expect(getUnplacedAttackPatterns([placed, revoked], new Set(['ap-1']))).toEqual([revoked]);
  });
});

describe('getHiddenByFilters', () => {
  const usage = (scores: Record<string, number>) => new Map<string, TechniqueUsage>(
    Object.entries(scores).map(([attackPatternId, score]) => [attackPatternId, { attackPatternId, score, linkedEntities: [] }]),
  );
  const linked = { id: 'ap-linked', name: 'Linked' };
  const kept = { id: 'ap-kept', name: 'Kept' };
  const unlinked = { id: 'ap-unlinked', name: 'Unlinked' };

  it('counts an attack pattern whose links all went with the filters', () => {
    expect(getHiddenByFilters([linked, kept], usage({ 'ap-linked': 2, 'ap-kept': 1 }), usage({ 'ap-kept': 1 }))).toEqual([linked]);
  });

  it('never counts an attack pattern with no link before the filters', () => {
    expect(getHiddenByFilters([unlinked, kept], usage({ 'ap-kept': 1 }), usage({ 'ap-kept': 1 }))).toEqual([]);
  });

  it('counts an attack pattern below the frequency, dropped from the usage after the filters', () => {
    const before = usage({ 'ap-linked': 1, 'ap-kept': 3 });
    expect(getHiddenByFilters([linked, kept, unlinked], before, usage({ 'ap-kept': 3 }))).toEqual([linked]);
  });

  it('hides nothing when the filters keep every link', () => {
    const before = usage({ 'ap-linked': 2 });
    expect(getHiddenByFilters([linked, unlinked], before, before)).toEqual([]);
  });
});
