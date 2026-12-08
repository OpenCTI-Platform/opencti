// Patterns (date-fns) of the date and time fields, for each language. A language not listed uses the default one.
const DEFAULT_DATE_PATTERN = 'yyyy-MM-dd';
const DEFAULT_TWELVE_HOURS = true;

const DATE_PATTERNS: Record<string, string> = {
  'de-de': 'dd.MM.yyyy',
  'es-es': 'dd/MM/yyyy',
  'fr-fr': 'dd/MM/yyyy',
  'it-it': 'dd/MM/yyyy',
  'ja-jp': 'yyyy/MM/dd',
};

const TWELVE_HOURS: Record<string, boolean> = {
  'de-de': false,
  'es-es': false,
  'fr-fr': false,
  'it-it': false,
};

/**
 * Pattern of a time field: hours and minutes, with seconds if asked, on the clock of the language.
 */
export const pickerTimeFormat = (locale: string, withSeconds: boolean): string => {
  const time = withSeconds ? 'mm:ss' : 'mm';
  return (TWELVE_HOURS[locale] ?? DEFAULT_TWELVE_HOURS) ? `hh:${time} a` : `HH:${time}`;
};

/**
 * Pattern of a date and time field: the date of the language, then its time.
 */
export const pickerDateTimeFormat = (locale: string, withSeconds: boolean): string => {
  return `${DATE_PATTERNS[locale] ?? DEFAULT_DATE_PATTERN} ${pickerTimeFormat(locale, withSeconds)}`;
};
