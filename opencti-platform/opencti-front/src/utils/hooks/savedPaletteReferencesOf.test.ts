import { describe, expect, it } from 'vitest';
import { savedPaletteReferencesOf } from './useSavedColorPalettes';
import { toB64 } from '../String';

const encode = (manifest: unknown) => toB64(JSON.stringify(manifest));
const saved = (paletteId: string) => ({ id: 'saved', paletteId, colors: ['#aa0000'] });

describe('savedPaletteReferencesOf (TAS-1466 US.4)', () => {
  it('lists the saved palettes of the dashboard and its widgets, whatever their order', () => {
    const manifest = encode({
      config: { colorPalette: saved('b') },
      widgets: { w1: { parameters: { colorPalette: saved('a') } }, w2: { parameters: { colorPalette: { id: 'colorblind' } } }, w3: {} },
    });
    expect(savedPaletteReferencesOf(manifest)).toEqual('a,b');
  });

  it('changes when a widget takes a saved palette, not when it only moves', () => {
    const before = encode({ widgets: { w1: { parameters: {} } } });
    const after = encode({ widgets: { w1: { parameters: { colorPalette: saved('a') } } } });
    const moved = encode({ widgets: { w1: { layout: { x: 2 }, parameters: { colorPalette: saved('a') } } } });
    expect(savedPaletteReferencesOf(before)).not.toEqual(savedPaletteReferencesOf(after));
    expect(savedPaletteReferencesOf(after)).toEqual(savedPaletteReferencesOf(moved));
  });

  it('reads an empty or unreadable manifest as no reference', () => {
    expect(savedPaletteReferencesOf(null)).toEqual('');
    expect(savedPaletteReferencesOf('not base64 json')).toEqual('');
  });
});
