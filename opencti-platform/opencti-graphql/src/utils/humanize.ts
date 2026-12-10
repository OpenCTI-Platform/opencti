import { DateTime } from 'luxon';
import convert, { type Unit } from 'convert';
import { FROM_START_STR, UNTIL_END_STR } from './format';

// How the history and activity messages are written: the date and time formats are the date display of the reader.
export type Formating = {
  locale: string;
  tz: string;
  unit_system: 'Imperial' | 'Metric';
  date_format?: string | null;
  time_format?: string | null;
};

export const DefaultFormating: Formating = {
  locale: 'en',
  tz: 'UTC',
  unit_system: 'Metric',
};

// Luxon patterns of the dates. "auto" keeps the date written before the date formats existed.
const DATE_PATTERNS: Record<string, string> = {
  auto: 'MMMM dd yyyy',
  iso: 'yyyy-MM-dd',
  dmy_slash: 'dd/MM/yyyy',
  dmy_dot: 'dd.MM.yyyy',
  dmy_dash: 'dd-MM-yyyy',
  mdy_slash: 'MM/dd/yyyy',
};

// Luxon patterns of the times. "auto" keeps the time written before the time formats existed.
const TIME_PATTERNS: Record<string, string> = {
  auto: 'h:mm:ss a',
  minutes: 'HH:mm',
  seconds: 'HH:mm:ss',
  minutes_12h: 'h:mm a',
  seconds_12h: 'h:mm:ss a',
};

// Luxon localized time with seconds: the clock of the language, "14:26:00" in French, "2:26:00 PM" in English.
const LANGUAGE_TIME_PATTERN = 'tt';

// ISO 8601 writes times on 24 hours: a 12-hour choice keeps only its precision.
const ISO_TIME_PATTERNS: Record<string, string> = {
  auto: 'HH:mm:ss',
  minutes: 'HH:mm',
  seconds: 'HH:mm:ss',
  minutes_12h: 'HH:mm',
  seconds_12h: 'HH:mm:ss',
};

/**
 * Luxon pattern of the dates of history and activity messages.
 * A missing, "none" or unknown format is read as "auto", which writes the date as before the date formats existed.
 * @param dateFormat the date format of the reader
 * @param timeFormat the time format of the reader
 * @returns the pattern, e.g. "dd/MM/yyyy HH:mm"
 */
export const historyDatePattern = (dateFormat?: string | null, timeFormat?: string | null): string => {
  const date = dateFormat && DATE_PATTERNS[dateFormat] ? dateFormat : 'auto';
  const time = timeFormat && TIME_PATTERNS[timeFormat] ? timeFormat : 'auto';
  if (date === 'iso') {
    // The offset tells which time zone the time is in.
    return `${DATE_PATTERNS.iso} ${ISO_TIME_PATTERNS[time]}ZZ`;
  }
  if (date === 'auto') {
    return `${DATE_PATTERNS.auto}, ${TIME_PATTERNS[time]}`;
  }
  // Once a date pattern is chosen, an "auto" time is written on the clock of the language, as in the UI.
  const timePattern = time === 'auto' ? LANGUAGE_TIME_PATTERN : TIME_PATTERNS[time];
  return `${DATE_PATTERNS[date]} ${timePattern}`;
};

export const humanizeWeight = (value: number, format: Formating = DefaultFormating) => {
  const unit = format.unit_system === 'Imperial' ? 'lb' : 'kg';
  return convert<number, Unit>(value, 'kg').to(unit).toFixed(2) + ' (' + unit + ')';
};

export const humanizeHeight = (value: number, format: Formating = DefaultFormating) => {
  const unit = format.unit_system === 'Imperial' ? 'ft' : 'm';
  return convert<number, Unit>(value, 'm').to(unit).toFixed(2) + ' (' + unit + ')';
};

export const humanizeDate = (value: string, format: Formating = DefaultFormating) => {
  if (value === FROM_START_STR || value === UNTIL_END_STR) {
    return ''; // These values are considered empty for human
  }
  const isoDate = DateTime.fromISO(value);
  if (!isoDate.isValid) {
    return 'Invalid date';
  }
  return isoDate
    .setZone(format.tz)
    .setLocale(format.locale)
    .toFormat(historyDatePattern(format.date_format, format.time_format));
};
