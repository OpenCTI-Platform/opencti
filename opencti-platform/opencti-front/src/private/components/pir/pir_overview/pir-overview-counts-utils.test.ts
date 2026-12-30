import { describe, expect, it } from 'vitest';
import { buildPirCounts } from './pir-overview-counts-utils';

const NO_NEW = [] as { label: string; value: number }[];

describe('buildPirCounts()', () => {
  it('counts the four threat types of a threat landscape PIR, always in the same order', () => {
    const all = [
      { label: 'Threat-Actor-Group', value: 4 },
      { label: 'Threat-Actor-Individual', value: 3 },
      { label: 'Campaign', value: 2 },
      { label: 'Pir', value: 9 },
    ];
    const last24h = [{ label: 'Threat-Actor-Group', value: 1 }];

    expect(buildPirCounts('THREAT_LANDSCAPE', [], all, last24h)).toEqual([
      { label: 'Malware', value: 0, value24h: 0 },
      { label: 'Campaign', value: 2, value24h: 0 },
      { label: 'Intrusion-Set', value: 0, value24h: 0 },
      { label: 'Threat-Actor', value: 7, value24h: 1 },
    ]);
  });

  it('counts the flagged types of a custom PIR', () => {
    // The API changes the case of the types.
    const all = [{ label: 'Stixfile', value: 12 }, { label: 'Vulnerability', value: 20 }, { label: 'Pir', value: 32 }];
    const last24h = [{ label: 'Stixfile', value: 5 }];

    expect(buildPirCounts('THREAT_CUSTOM', ['StixFile', 'Vulnerability', 'Report'], all, last24h)).toEqual([
      { label: 'Vulnerability', value: 20, value24h: 0 },
      { label: 'StixFile', value: 12, value24h: 5 },
      { label: 'Report', value: 0, value24h: 0 },
    ]);
  });

  it('keeps the four types with the most flagged entities, each type once', () => {
    const all = ['A', 'B', 'C', 'D', 'E'].map((label, index) => ({ label, value: index }));

    const counts = buildPirCounts('THREAT_CUSTOM', ['A', 'B', 'C', 'D', 'E', 'E'], all, NO_NEW);

    expect(counts.map(({ label }) => label)).toEqual(['E', 'D', 'C', 'B']);
  });
});
