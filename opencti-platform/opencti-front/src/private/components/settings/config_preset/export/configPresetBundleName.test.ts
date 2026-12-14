import { describe, expect, it } from 'vitest';
import { buildConfigPresetDefaultBundleName, sanitizeConfigPresetBundleName } from './configPresetBundleName';

describe('buildConfigPresetDefaultBundleName', () => {
  it('names the bundle after the UTC date and time of the export and the platform version', () => {
    expect(buildConfigPresetDefaultBundleName(new Date('2026-12-10T08:04:09.123Z'), '6.7.17')).toBe('opencti-config-20261210-080409-6.7.17');
  });

  it('leaves the version out when the platform does not give one', () => {
    expect(buildConfigPresetDefaultBundleName(new Date('2026-12-10T08:04:09.123Z'), null)).toBe('opencti-config-20261210-080409');
  });

  it('keeps out of the version the characters a file name cannot carry', () => {
    expect(buildConfigPresetDefaultBundleName(new Date('2026-12-10T08:04:09.123Z'), '6.8.0+build/1')).toBe('opencti-config-20261210-080409-6.8.0build1');
  });
});

describe('sanitizeConfigPresetBundleName', () => {
  it('keeps letters, digits, spaces and . _ - ( ), lowercased like the stored file', () => {
    expect(sanitizeConfigPresetBundleName('Préréglage Prod (V2) _ 2026-12.10')).toBe('préréglage prod (v2) _ 2026-12.10');
  });

  it('removes the separators and control characters of a path', () => {
    expect(sanitizeConfigPresetBundleName('../prod\\config\u0000:name*?')).toBe('..prodconfigname');
  });

  it('keeps the spaces as typed', () => {
    expect(sanitizeConfigPresetBundleName('  prod   preset ')).toBe('  prod   preset ');
  });

  it('cuts a name longer than 80 characters', () => {
    expect(sanitizeConfigPresetBundleName('a'.repeat(120))).toBe('a'.repeat(80));
  });
});
