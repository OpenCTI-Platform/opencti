import { describe, expect, it } from 'vitest';
import {
  COLORBLIND_PALETTE,
  getPaletteShades,
  HEATMAP_DEFAULT_GRADIENT,
  heatmapGradient,
  MAP_DEFAULT_GRADIENT,
  mapGradient,
  mapLevelColor,
  resolveValueColors,
} from './chartPalettes';
import { computeLogLevel } from './Number';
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

  it('follows the colors of a custom palette with a lighter then a darker shade on a dark theme', () => {
    expect(getPaletteShades({ id: 'saved', paletteId: 'p1', name: 'Red and black', colors: ['#FF0000', '#000000'] }, 'dark')).toEqual([
      ['#ff0000', '#000000'],
      ['#ff6666', '#666666'],
      // Black darkened stays black: a color already in the palette is not repeated
      ['#a60000'],
    ]);
    expect(getPaletteShades({ id: 'custom', colors: ['#ff0000', '#00ff00'] }, 'light')[1]).toEqual(['#a60000', '#00a600']);
  });

  it('keeps a one-color palette in its single hue', () => {
    expect(getPaletteShades({ id: 'custom', colors: ['#7c4dff'] }, 'dark')).toEqual([['#7c4dff']]);
  });
});

describe('a custom palette with fewer colors than values (TAS-1466)', () => {
  it('keeps the values apart with the derived shades, the first values in the colors as entered', () => {
    const palette = { id: 'custom' as const, colors: ['#e53935', '#1e88e5', '#43a047', '#fdd835', '#8e24aa'] };
    const keys = ['Phishing', 'Alert', 'Unknown', 'Fraud', 'Malware', 'Ransomware', 'Data leak', 'Spam', 'Botnet', 'Defacement'];
    const colors = resolveValueColors(values(...keys), palette, 'dark');
    expect(new Set(colors).size).toBe(keys.length);
    const sequence = getPaletteShades(palette, 'dark').flat();
    expect(colors.every((color) => sequence.includes(color))).toBe(true);
  });

  it('spreads vocabulary positions beyond the colors entered', () => {
    const palette = { id: 'custom' as const, colors: ['#e53935', '#1e88e5'] };
    const colors = resolveValueColors([0, 1, 2, 3].map((index) => ({ key: `v${index}`, vocabularyIndex: index })), palette, 'dark');
    expect(new Set(colors).size).toBe(4);
    expect(colors.slice(0, 2)).toEqual(['#e53935', '#1e88e5']);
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

describe('mapLevelColor (TAS-1466, US.5, with the log scale of #19498)', () => {
  const colors = mapGradient({ id: 'custom', start: '#ffffff', end: '#000000' });

  it('draws the lowest level in the first color of the gradient', () => {
    expect(mapLevelColor(0, colors)).toEqual('#ffffff');
    expect(mapLevelColor(9, colors)).toEqual('#000000');
  });

  it('follows the order of the gradient along the levels of the log scale', () => {
    // One outlier and small counts, as in #17961: each count keeps its own band, darker as it grows
    const levels = [1, 10, 50, 1000].map((value) => computeLogLevel(value, 1, 1001));
    const lightness = levels.map((level) => parseInt(mapLevelColor(level, colors).slice(1, 3), 16));
    expect([...lightness].sort((a, b) => b - a)).toEqual(lightness);
    expect(new Set(lightness).size).toEqual(levels.length);
  });

  it('keeps the middle color for a country without level, and clamps the others', () => {
    expect(mapLevelColor(undefined, MAP_DEFAULT_GRADIENT)).toEqual(MAP_DEFAULT_GRADIENT[5]);
    expect(mapLevelColor(12, MAP_DEFAULT_GRADIENT)).toEqual(MAP_DEFAULT_GRADIENT[9]);
    expect(mapLevelColor(-1, MAP_DEFAULT_GRADIENT)).toEqual(MAP_DEFAULT_GRADIENT[0]);
  });
});
