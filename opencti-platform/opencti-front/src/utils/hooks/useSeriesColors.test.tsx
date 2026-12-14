import React from 'react';
import { describe, expect, it } from 'vitest';
import testRender from '../tests/test-render';
import { DashboardColorsEnabledContext, useSeriesColors, WidgetPaletteContext } from './useWidgetValueColors';
import type { WidgetColorPalette } from '../chartPalettes';

type Serie = { name?: string; color?: string; data: number[] };

// Renders the hook under the palette of a widget and returns the colors it gives to the series
const colorsOf = (series: Serie[], palette: WidgetColorPalette | null = null, isEnabled = true) => {
  let result: Serie[] = [];
  const Probe = () => {
    result = useSeriesColors(series);
    return null;
  };
  testRender(
    <DashboardColorsEnabledContext.Provider value={isEnabled}>
      <WidgetPaletteContext.Provider value={palette}>
        <Probe />
      </WidgetPaletteContext.Provider>
    </DashboardColorsEnabledContext.Provider>,
  );
  return result.map(({ color }) => color);
};

const serie = (name: string, color?: string): Serie => ({ name, color, data: [1, 2] });

describe('useSeriesColors (TAS-1466 US.1)', () => {
  it('gives a series the same color whatever its position', () => {
    const [malwareFirst] = colorsOf([serie('Malware'), serie('Intrusion set'), serie('Report')]);
    const reordered = colorsOf([serie('Report'), serie('Intrusion set'), serie('Malware')]);
    expect(reordered[2]).toEqual(malwareFirst);
  });

  it('never gives one color to two series while the palette has free ones', () => {
    const colors = colorsOf(['A', 'B', 'C', 'D', 'E', 'F'].map((name) => serie(name)));
    expect(new Set(colors).size).toEqual(colors.length);
  });

  it('keeps the color a series already has (breakdown)', () => {
    const colors = colorsOf([serie('Malware', '#123456'), serie('Report')]);
    expect(colors[0]).toEqual('#123456');
    expect(colors[1]).toMatch(/^#[0-9a-f]{6}$/);
  });

  it('keeps the theme color of a single series when no palette is set', () => {
    expect(colorsOf([serie('Number of entities')])).toEqual([undefined]);
  });

  it('draws the series in the palette of the widget, a single one included', () => {
    const palette: WidgetColorPalette = { id: 'custom', colors: ['#aa0000', '#00bb00'] };
    expect(colorsOf([serie('Number of entities')], { id: 'custom', colors: ['#aa0000'] })).toEqual(['#aa0000']);
    const colors = colorsOf([serie('A'), serie('B')], palette);
    expect([...colors].sort()).toEqual(['#00bb00', '#aa0000']);
  });

  it('leaves the series untouched without DASHBOARD_COLORS, whatever the palette', () => {
    const palette: WidgetColorPalette = { id: 'custom', colors: ['#aa0000', '#00bb00'] };
    expect(colorsOf([serie('A'), serie('B', '#123456')], palette, false)).toEqual([undefined, '#123456']);
  });
});
