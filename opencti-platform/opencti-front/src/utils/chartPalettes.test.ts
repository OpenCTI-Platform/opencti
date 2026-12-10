import { describe, expect, it } from 'vitest';
import { COLORBLIND_PALETTE, getPaletteShades, HEATMAP_DEFAULT_GRADIENT, heatmapGradient, MAP_DEFAULT_GRADIENT, mapGradient, resolveValueColors } from './chartPalettes';
import { getBreakdownPalette } from '../components/dashboard/timeSeriesBreakdownRendering';

const values = (...keys: string[]) => keys.map((key) => ({ key }));

describe('resolveValueColors (TAS-1466, US.1)', () => {
  it('gives a value the same color whatever its rank', () => {
    const first = resolveValueColors(values('Phishing', 'Data leak', 'Brand Protection', 'Fraud'), null, 'dark');
    const second = resolveValueColors(values('Fraud', 'Brand Protection', 'Phishing', 'Data leak'), null, 'dark');
    const colorOf = (colors: string[], keys: string[], key: string) => colors[keys.indexOf(key)];
    const firstKeys = ['Phishing', 'Data leak', 'Brand Protection', 'Fraud'];
    const secondKeys = ['Fraud', 'Brand Protection', 'Phishing', 'Data leak'];
    firstKeys.forEach((key) => {
      expect(colorOf(first, firstKeys, key)).toBe(colorOf(second, secondKeys, key));
    });
  });

  it('never gives two values of a widget the same color while the palette has free ones', () => {
    const keys = Array.from({ length: 17 }, (_, i) => `value-${i}`);
    const colors = resolveValueColors(values(...keys), null, 'dark');
    expect(new Set(colors).size).toBe(17);
  });

  it('keeps an own color, then a vocabulary color, before the palette', () => {
    const colors = resolveValueColors([
      { key: 'TLP:RED', ownColor: '#c62828' },
      { key: 'Brand Protection', vocabularyColor: '#26c6da' },
      { key: 'Fraud', ownColor: '#ff7043', vocabularyColor: '#26c6da' },
    ], { id: 'colorblind' }, 'dark');
    expect(colors).toEqual(['#c62828', '#26c6da', '#ff7043']);
  });

  it('draws a white own color black in the light theme', () => {
    expect(resolveValueColors([{ key: 'TLP:CLEAR', ownColor: '#ffffff' }], null, 'light')).toEqual(['#000000']);
  });

  it('takes the other values from the widget palette', () => {
    const colors = resolveValueColors(values('a', 'b', 'c'), { id: 'colorblind' }, 'dark');
    colors.forEach((color) => expect(COLORBLIND_PALETTE.dark).toContain(color));
  });

  it('draws every value in the only color of a one-color custom palette', () => {
    const colors = resolveValueColors(values('a', 'b', 'c'), { id: 'custom', colors: ['#7C4DFF'] }, 'dark');
    expect(colors).toEqual(['#7c4dff', '#7c4dff', '#7c4dff']);
  });
});

describe('resolveValueColors with vocabularies (TAS-1466, US.2)', () => {
  // The incident types of the demo, in the order of the whole vocabulary
  const VOCABULARY = ['alert', 'compromise', 'cybercrime', 'data-leak', 'phishing', 'ransomware', 'typosquatting'];
  const vocabularyValue = (key: string) => ({ key, vocabularyIndex: VOCABULARY.indexOf(key) });

  it('gives a vocabulary value the same color whatever the other values of the widget', () => {
    // ransomware and cybercrime hash to the same color: with the hash, ransomware changed color between these widgets
    const all = resolveValueColors(VOCABULARY.map(vocabularyValue), null, 'dark');
    const top3 = resolveValueColors(['phishing', 'ransomware', 'data-leak'].map(vocabularyValue), null, 'dark');
    expect(top3).toEqual([all[4], all[5], all[3]]);
  });

  it('takes the palette color at the position of the value in the whole vocabulary', () => {
    const palette = getBreakdownPalette('dark')[0];
    expect(resolveValueColors([vocabularyValue('ransomware')], null, 'dark')).toEqual([palette[5]]);
  });

  it('keeps an admin color shared by two entries on both', () => {
    const colors = resolveValueColors([
      { key: 'low', vocabularyColor: '#17ab1f', vocabularyIndex: 0 },
      { key: 'informational', vocabularyColor: '#17ab1f', vocabularyIndex: 4 },
    ], null, 'dark');
    expect(colors).toEqual(['#17ab1f', '#17ab1f']);
  });

  it('keeps the values outside the vocabulary off the colors the vocabulary values took', () => {
    const colors = resolveValueColors([...VOCABULARY.map(vocabularyValue), { key: 'not-in-vocabulary' }], null, 'dark');
    expect(new Set(colors).size).toBe(colors.length);
  });
});

describe('getPaletteShades', () => {
  it('falls back to the Default palette for an absent or empty custom palette', () => {
    expect(getPaletteShades(undefined, 'dark')).toEqual(getBreakdownPalette('dark'));
    expect(getPaletteShades({ id: 'custom', colors: ['not-a-color'] }, 'light')).toEqual(getBreakdownPalette('light'));
  });
});

describe('gradients (TAS-1466, US.5)', () => {
  it('keeps the Default heatmap gradient without a custom one', () => {
    expect(heatmapGradient('dark', null)).toEqual(HEATMAP_DEFAULT_GRADIENT.dark);
    expect(heatmapGradient('light', { id: 'default' })).toEqual(HEATMAP_DEFAULT_GRADIENT.light);
  });

  it('draws a custom heatmap gradient from start to end, 0 keeping its neutral color', () => {
    const colors = heatmapGradient('dark', { id: 'custom', start: '#000000', end: '#ffffff' });
    expect(colors).toHaveLength(11);
    expect(colors[0]).toBe(HEATMAP_DEFAULT_GRADIENT.dark[0]);
    expect(colors[1]).toBe('#000000');
    expect(colors[10]).toBe('#ffffff');
  });

  it('gives the map as many levels as today, along the custom gradient', () => {
    expect(mapGradient(null)).toEqual(MAP_DEFAULT_GRADIENT);
    const colors = mapGradient({ id: 'custom', start: '#2a1a55', end: '#b388ff' });
    expect(colors).toHaveLength(MAP_DEFAULT_GRADIENT.length);
    expect([colors[0], colors[colors.length - 1]]).toEqual(['#2a1a55', '#b388ff']);
  });

  it('ignores a custom gradient with an invalid color', () => {
    expect(mapGradient({ id: 'custom', start: 'red', end: '#ffffff' })).toEqual(MAP_DEFAULT_GRADIENT);
  });
});
