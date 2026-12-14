// The date display model: how every date of the UI is written, set on the platform and overridden by each user.
// Its types, its resolution and its rules (time precision, clock), without any date library.
// dateDisplayFormat writes the dates as text (moment, intl); pickerFormats gives the patterns of the date fields (date-fns).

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
export type Precision = 'none' | 'minutes' | 'seconds';

/**
 * What a place shows by default: its time precision, and how it writes the month
 * ("iso" for places that write YYYY-MM-DD by default, such as graph labels).
 */
export interface DatePlace {
  time: Precision;
  month: ColumnMonth | 'iso';
}

/** The chosen numeric dates, as shown in the settings, zero-padded. They are also their moment patterns. */
export const NUMERIC_DATE_PATTERNS: Record<Exclude<DateFormat, 'auto' | 'iso'>, string> = {
  dmy_slash: 'DD/MM/YYYY',
  dmy_dot: 'DD.MM.YYYY',
  dmy_dash: 'DD-MM-YYYY',
  mdy_slash: 'MM/DD/YYYY',
};

const TIME_PRECISIONS: Record<Exclude<TimeFormat, 'auto'>, Exclude<Precision, 'none'>> = {
  minutes: 'minutes',
  seconds: 'seconds',
  minutes_12h: 'minutes',
  seconds_12h: 'seconds',
};

const isTwelveHours = (timeFormat: TimeFormat) => timeFormat === 'minutes_12h' || timeFormat === 'seconds_12h';

/**
 * The time precision written: the chosen one, else the one of the place.
 * @param timeFormat the time format of the date display
 * @param placeTime the precision the place shows by default
 * @returns the precision to write
 */
export const displayPrecision = <P extends Precision>(timeFormat: TimeFormat, placeTime: P): P | Exclude<Precision, 'none'> => {
  return timeFormat === 'auto' ? placeTime : TIME_PRECISIONS[timeFormat];
};

/**
 * The clock times are written with: ISO 8601 on 24 hours, a chosen time on its own clock, else the language's.
 * @param display the date display of the user
 * @returns true for 12 hours, false for 24 hours, undefined to keep the clock of the language
 */
export const displayClock = ({ dateFormat, timeFormat }: DateDisplay): boolean | undefined => {
  if (dateFormat === 'iso') return false;
  if (timeFormat === 'auto') return undefined;
  return isTwelveHours(timeFormat);
};

/** ISO 8601 writes times on 24 hours: a 12-hour choice keeps only its precision. */
export const isIsoWithTwelveHours = ({ dateFormat, timeFormat }: DateDisplay) => dateFormat === 'iso' && isTwelveHours(timeFormat);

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
 * The value of a date or time format select: a stored "none" (date only, no longer offered) or an unknown value
 * reads as "auto", so that the select never shows empty.
 * @param value the stored date or time format
 * @returns the value to select
 */
export const dateDisplayFieldValue = (value?: string | null): DateFormat | TimeFormat => {
  const known: string[] = [...DATE_FORMATS, ...TIME_FORMATS];
  return value && known.includes(value) ? value as DateFormat | TimeFormat : 'auto';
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
