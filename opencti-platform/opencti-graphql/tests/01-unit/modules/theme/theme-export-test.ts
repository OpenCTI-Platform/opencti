import { describe, expect, it } from 'vitest';
import { exportTheme } from '../../../../src/modules/theme/theme-export';
import { themeImportSchema } from '../../../../src/modules/theme/theme-import-schema';
import type { BasicStoreEntityTheme } from '../../../../src/modules/theme/theme-types';
import { CUSTOM_THEME_ID, themeConfiguration } from '../../../utils/configPresetBundle';

// What the store holds: the import fields, the identity of the theme, and fields that are never exported
const storedTheme = (overrides: Record<string, unknown> = {}) => ({
  ...themeConfiguration(),
  id: 'internal-id',
  standard_id: CUSTOM_THEME_ID,
  entity_type: 'Theme',
  built_in: false,
  ...overrides,
}) as unknown as BasicStoreEntityTheme;

describe('exportTheme', () => {
  it('exports the fields the import accepts, the standard id first, without the fields of the store', () => {
    const configuration = exportTheme(storedTheme());
    expect(configuration).toEqual(themeConfiguration());
    expect(Object.keys(configuration)[0]).toBe('standard_id');
    expect(configuration.standard_id).toBe(CUSTOM_THEME_ID);
    expect(configuration).not.toHaveProperty('built_in');
    expect(configuration).not.toHaveProperty('id');
  });

  it('leaves out a value that is null or absent', () => {
    const file = exportTheme(storedTheme({ theme_logo: null, theme_logo_collapsed: undefined, theme_login_aside_image: null }));
    expect(Object.keys(file)).not.toContain('theme_logo');
    expect(Object.keys(file)).not.toContain('theme_logo_collapsed');
    expect(Object.keys(file)).not.toContain('theme_login_aside_image');
  });

  it('keeps an empty string, which the import accepts', () => {
    expect(exportTheme(storedTheme({ theme_logo: '' })).theme_logo).toBe('');
  });

  it('is a file the strict import validation accepts, as it is', () => {
    const optionalFields = {
      theme_logo_collapsed: 'https://example.com/collapsed.png',
      theme_logo_login: 'https://example.com/login.png',
      theme_login_aside_color: '#112233',
      theme_login_aside_gradient_start: '#223344',
      theme_login_aside_gradient_end: '#334455',
      theme_login_aside_image: 'https://example.com/aside.png',
    };
    [storedTheme(), storedTheme(optionalFields), storedTheme({ theme_logo: null })].forEach((theme) => {
      expect(themeImportSchema.safeParse(exportTheme(theme)).success).toBe(true);
    });
  });
});

describe('theme file exported before the standard id was added', () => {
  it('is still accepted by the import validation, without standard id', () => {
    const { standard_id: _standardId, ...oldFile } = exportTheme(storedTheme());
    expect(themeImportSchema.safeParse(oldFile).success).toBe(true);
  });

  it('is refused with a standard id that is not one of a theme', () => {
    expect(themeImportSchema.safeParse({ ...exportTheme(storedTheme()), standard_id: 'not-a-standard-id' }).success).toBe(false);
  });
});

describe('theme chart palette and gradient (TAS-1466 US.7)', () => {
  const palette = JSON.stringify({ id: 'custom', colors: ['#00897b', '#ffb300'] });
  const gradient = JSON.stringify({ id: 'custom', start: '#004d40', end: '#ffd54f' });

  it('exports them and imports them back', () => {
    const file = exportTheme(storedTheme({ theme_chart_palette: palette, theme_chart_gradient: gradient }));
    expect(file.theme_chart_palette).toBe(palette);
    expect(themeImportSchema.safeParse(file).success).toBe(true);
  });

  it('keeps the snapshot of a saved palette', () => {
    const saved = JSON.stringify({ id: 'saved', paletteId: 'p-1', name: 'Client A', colors: ['#7c4dff'] });
    expect(themeImportSchema.safeParse({ ...themeConfiguration(), theme_chart_palette: saved }).success).toBe(true);
  });

  it('refuses what is not a chart palette or gradient', () => {
    const invalid = [
      { theme_chart_palette: 'not json' },
      { theme_chart_palette: JSON.stringify({ id: 'unknown' }) },
      { theme_chart_palette: JSON.stringify({ id: 'custom', colors: ['red'] }) },
      { theme_chart_gradient: JSON.stringify({ id: 'custom', start: '#000000', end: 'url(x)' }) },
    ];
    invalid.forEach((fields) => {
      expect(themeImportSchema.safeParse({ ...themeConfiguration(), ...fields }).success).toBe(false);
    });
  });
});
