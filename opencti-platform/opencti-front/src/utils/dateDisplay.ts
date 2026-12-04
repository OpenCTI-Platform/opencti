import moment from 'moment';
import type { IntlShape } from 'react-intl';
import { EMPTY_VALUE } from './String';

// How every date of the UI is displayed, set on the platform and overridden by each user.
// "auto" keeps the display of each place: the date written in the language, with or without its time.
export type DateFormat = 'auto' | 'iso' | 'dmy_slash' | 'dmy_dot' | 'dmy_dash' | 'mdy_slash';
// A stored "none" (date only, no longer offered) is read as "auto", so it is not a time format of the display.
export type TimeFormat = 'auto' | 'minutes' | 'seconds' | 'minutes_12h' | 'seconds_12h';

export interface DateDisplay {
  dateFormat: DateFormat;
  timeFormat: TimeFormat;
}

export const DEFAULT_DATE_DISPLAY: DateDisplay = { dateFormat: 'auto', timeFormat: 'auto' };

const DATE_FORMATS: DateFormat[] = ['auto', 'iso', 'dmy_slash', 'dmy_dot', 'dmy_dash', 'mdy_slash'];
const TIME_FORMATS: TimeFormat[] = ['auto', 'minutes', 'seconds', 'minutes_12h', 'seconds_12h'];

export type ColumnMonth = 'short' | 'long' | 'numeric';
type Precision = 'none' | 'minutes' | 'seconds';

/**
 * What a place shows by default: its time precision, and how it writes the month
 * ("iso" for places that write YYYY-MM-DD by default, such as graph labels).
 */
export interface DatePlace {
  time: Precision;
  month: ColumnMonth | 'iso';
}

// Patterns of the chosen numeric dates, zero-padded.
const NUMERIC_DATE_PATTERNS: Record<Exclude<DateFormat, 'auto' | 'iso'>, string> = {
  dmy_slash: 'DD/MM/YYYY',
  dmy_dot: 'DD.MM.YYYY',
  dmy_dash: 'DD-MM-YYYY',
  mdy_slash: 'MM/DD/YYYY',
};

// The offset tells which time zone the time is in, as it is the one of the browser.
const ISO_PATTERNS: Record<Precision, string> = {
  none: 'YYYY-MM-DD',
  minutes: 'YYYY-MM-DD HH:mmZ',
  seconds: 'YYYY-MM-DD HH:mm:ssZ',
};

const TIME_PRECISIONS: Record<Exclude<TimeFormat, 'auto'>, Exclude<Precision, 'none'>> = {
  minutes: 'minutes',
  seconds: 'seconds',
  minutes_12h: 'minutes',
  seconds_12h: 'seconds',
};

const isTwelveHours = (timeFormat: TimeFormat) => timeFormat === 'minutes_12h' || timeFormat === 'seconds_12h';

/**
 * The time options of intl for a precision: the language's clock when the time is "auto", else 24 hours zero-padded or 12 hours.
 * @param precision how much of the time to show; "none" shows no time
 * @param timeFormat the time format of the date display
 * @returns the options to spread into intl.formatDate
 */
const timeOptions = (precision: Precision, timeFormat: TimeFormat): Intl.DateTimeFormatOptions => {
  if (precision === 'none') return {};
  const clock: Intl.DateTimeFormatOptions = {
    hour: 'numeric',
    minute: 'numeric',
    ...(precision === 'seconds' && { second: 'numeric' }),
  };
  if (timeFormat === 'auto') return clock;
  if (isTwelveHours(timeFormat)) return { ...clock, hour: 'numeric', hourCycle: 'h12' };
  return { ...clock, hour: '2-digit', minute: '2-digit', hourCycle: 'h23' };
};

/**
 * Label of the "auto" choice: it keeps the default of each place for the platform, and follows the platform for a user.
 * @param t the translation function
 * @param scope the platform settings or the user profile
 * @returns "Default" for the platform, "Platform default" for a user
 */
const automaticLabel = (t: (key: string) => string, scope: 'platform' | 'user') => t(scope === 'user' ? 'Platform default' : 'Default');

/**
 * Choices of the date format select, in display order. Pattern labels are written the same way in every language.
 * @param t the translation function
 * @param scope the platform settings or the user profile
 * @returns the value and label of each choice
 */
export const dateFormatOptions = (t: (key: string) => string, scope: 'platform' | 'user'): { value: DateFormat; label: string }[] => [
  { value: 'auto', label: automaticLabel(t, scope) },
  // A numeric date is labelled with its own pattern.
  ...Object.entries(NUMERIC_DATE_PATTERNS).map(([value, pattern]) => ({ value: value as DateFormat, label: pattern })),
  { value: 'iso', label: t('ISO 8601 (YYYY-MM-DD)') },
];

/**
 * Choices of the time format select, in display order. "Date only" is no longer offered.
 * @param t the translation function
 * @param scope the platform settings or the user profile
 * @returns the value and label of each choice
 */
export const timeFormatOptions = (t: (key: string) => string, scope: 'platform' | 'user'): { value: TimeFormat; label: string }[] => [
  { value: 'auto', label: automaticLabel(t, scope) },
  { value: 'minutes', label: 'HH:mm' },
  { value: 'seconds', label: 'HH:mm:ss' },
  { value: 'minutes_12h', label: 'h:mm AM/PM' },
  { value: 'seconds_12h', label: 'h:mm:ss AM/PM' },
];

/**
 * The format in force: the user's if set, else the platform's, else "auto". "none" and unknown values count as unset.
 * @param allowed the formats of the display
 * @param userFormat the stored format of the user
 * @param platformFormat the stored format of the platform
 * @returns the resolved format
 */
const resolveFormat = <T extends string>(allowed: T[], userFormat?: string | null, platformFormat?: string | null): T => {
  const isSet = (format?: string | null): format is T => !!format && format !== 'auto' && allowed.includes(format as T);
  if (isSet(userFormat)) return userFormat;
  if (isSet(platformFormat)) return platformFormat;
  return 'auto' as T;
};

/**
 * The date display of the user, each format overriding the platform one unless left to "auto".
 * @param me the stored date and time formats of the user
 * @param settings the stored date and time formats of the platform
 * @returns the date and time formats to display dates with
 */
export const resolveDateDisplay = (
  me: { date_format?: string | null; time_format?: string | null },
  settings: { platform_date_format?: string | null; platform_time_format?: string | null },
): DateDisplay => ({
  dateFormat: resolveFormat(DATE_FORMATS, me.date_format, settings.platform_date_format),
  timeFormat: resolveFormat(TIME_FORMATS, me.time_format, settings.platform_time_format),
});

/** ISO 8601 writes times on 24 hours: a 12-hour choice keeps only its precision. */
export const isIsoWithTwelveHours = ({ dateFormat, timeFormat }: DateDisplay) => dateFormat === 'iso' && isTwelveHours(timeFormat);

/**
 * Any date of the UI. The place decides whether its time is shown by default and how its month is written;
 * the date display of the user can force the time and write the date with a chosen pattern.
 */
export const formatDisplayDate = (
  intl: IntlShape,
  date: string | number | Date,
  { dateFormat, timeFormat }: DateDisplay,
  place: DatePlace,
) => {
  if (!moment(date).isValid()) return EMPTY_VALUE;
  const precision = timeFormat === 'auto' ? place.time : TIME_PRECISIONS[timeFormat];
  // A place written as ISO 8601 by default stays so until a date format is chosen.
  const writtenDate = dateFormat === 'auto' && place.month === 'iso' ? 'iso' : dateFormat;
  if (writtenDate === 'iso') {
    return moment(date).format(ISO_PATTERNS[precision]);
  }
  if (writtenDate !== 'auto') {
    const datePart = moment(date).format(NUMERIC_DATE_PATTERNS[writtenDate]);
    if (precision === 'none') return datePart;
    return `${datePart} ${intl.formatDate(date, timeOptions(precision, timeFormat))}`;
  }
  return intl.formatDate(date, {
    day: 'numeric',
    month: place.month as ColumnMonth,
    year: 'numeric',
    ...timeOptions(precision, timeFormat),
  });
};

/** A time alone, at the precision of the place unless a time format is chosen. */
export const formatDisplayTime = (
  intl: IntlShape,
  date: string | number | Date,
  { dateFormat, timeFormat }: DateDisplay,
  placeTime: 'minutes' | 'seconds',
) => {
  if (!moment(date).isValid()) return EMPTY_VALUE;
  const precision = timeFormat === 'auto' ? placeTime : TIME_PRECISIONS[timeFormat];
  if (dateFormat === 'iso') {
    return moment(date).format(precision === 'seconds' ? 'HH:mm:ss' : 'HH:mm');
  }
  return intl.formatDate(date, timeOptions(precision, timeFormat));
};

/** The example of the settings screens: 24 November 2026, 14:34:23, in the time zone of the browser. */
export const formatDateDisplayExample = (intl: IntlShape, display: DateDisplay) => {
  return formatDisplayDate(intl, new Date(2026, 10, 24, 14, 34, 23), display, { time: 'seconds', month: 'long' });
};
