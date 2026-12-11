export const BUNDLE_NAME_MAX_LENGTH = 80;

// Mirror of sanitizeBundleName in the back end: letters with their combining marks, digits, ZWNJ / ZWJ,
// spaces and . _ - ( ); everything else is removed, so the field shows the name the file will carry
// eslint-disable-next-line no-misleading-character-class -- ZWNJ and ZWJ are allowed on their own, not as part of a joined sequence
const BUNDLE_NAME_FORBIDDEN_CHARACTERS = /[^\p{L}\p{M}\p{N}‌‍ ._()-]/gu;

// Lowercased like the storage key of the stored zip, so the field shows the name of the downloaded file.
// The spaces are kept as typed: the back end collapses and trims them when the bundle is built
export const sanitizeConfigPresetBundleName = (bundleName: string): string => {
  const cleaned = bundleName.normalize('NFC').replace(BUNDLE_NAME_FORBIDDEN_CHARACTERS, '').toLowerCase();
  return Array.from(cleaned).slice(0, BUNDLE_NAME_MAX_LENGTH).join('');
};

// The name the platform proposes, shown in the field when the export drawer opens: opencti-config-YYYYMMDD-HHMMSS-VERSION (UTC)
export const buildConfigPresetDefaultBundleName = (date: Date, platformVersion?: string | null): string => {
  const iso = date.toISOString();
  const day = iso.slice(0, 10).replaceAll('-', '');
  const time = iso.slice(11, 19).replaceAll(':', '');
  const name = ['opencti-config', day, time, platformVersion].filter((part) => !!part).join('-');
  return sanitizeConfigPresetBundleName(name);
};
