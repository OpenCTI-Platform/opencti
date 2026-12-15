// Patterns (date-fns) of the date, time and date-time fields, from the language and the date display of the user.
import { type DateDisplay, type DateFormat, DEFAULT_DATE_DISPLAY, displayClock } from './dateDisplay';

// Patterns of each language. A language not listed uses the default one.
const DEFAULT_DATE_PATTERN = 'yyyy-MM-dd';
const DEFAULT_TWELVE_HOURS = true;

const DATE_PATTERNS: Record<string, string> = {
  'de-de': 'dd.MM.yyyy',
  'es-es': 'dd/MM/yyyy',
  'fr-fr': 'dd/MM/yyyy',
  'it-it': 'dd/MM/yyyy',
  'ja-jp': 'yyyy/MM/dd',
  'vi-vn': 'dd/MM/yyyy',
};

const TWELVE_HOURS: Record<string, boolean> = {
  'de-de': false,
  'es-es': false,
  'fr-fr': false,
  'it-it': false,
  'vi-vn': false,
};

// Patterns (date-fns) of the chosen dates.
const CHOSEN_DATE_PATTERNS: Record<Exclude<DateFormat, 'auto'>, string> = {
  iso: 'yyyy-MM-dd',
  dmy_slash: 'dd/MM/yyyy',
  dmy_dot: 'dd.MM.yyyy',
  dmy_dash: 'dd-MM-yyyy',
  mdy_slash: 'MM/dd/yyyy',
};

/**
 * Pattern of a date-only field: the chosen date pattern. A date-only field never shows a time.
 * @param display the date display of the user
 * @returns the pattern, or undefined to keep the pattern of the language
 */
export const pickerDateFormat = ({ dateFormat }: DateDisplay): string | undefined => {
  return dateFormat === 'auto' ? undefined : CHOSEN_DATE_PATTERNS[dateFormat];
};

/**
 * Pattern of a time field: hours and minutes, with seconds if asked (whatever the precision of the chosen time),
 * on the chosen clock, else on the clock of the language.
 * @param locale the language of the user
 * @param withSeconds whether the field asks for seconds
 * @param display the date display of the user
 * @returns the pattern, e.g. "HH:mm"
 */
export const pickerTimeFormat = (locale: string, withSeconds: boolean, display: DateDisplay = DEFAULT_DATE_DISPLAY): string => {
  const time = withSeconds ? 'mm:ss' : 'mm';
  const twelveHours = displayClock(display) ?? TWELVE_HOURS[locale] ?? DEFAULT_TWELVE_HOURS;
  return twelveHours ? `hh:${time} a` : `HH:${time}`;
};

/**
 * Pattern of a date and time field: the chosen date pattern, else the date of the language, then the time.
 * @param locale the language of the user
 * @param withSeconds whether the field asks for seconds
 * @param display the date display of the user
 * @returns the pattern, e.g. "dd/MM/yyyy HH:mm"
 */
export const pickerDateTimeFormat = (locale: string, withSeconds: boolean, display: DateDisplay = DEFAULT_DATE_DISPLAY): string => {
  const date = pickerDateFormat(display) ?? DATE_PATTERNS[locale] ?? DEFAULT_DATE_PATTERN;
  return `${date} ${pickerTimeFormat(locale, withSeconds, display)}`;
};
