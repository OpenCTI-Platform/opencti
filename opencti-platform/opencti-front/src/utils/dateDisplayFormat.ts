// Writes the dates of the UI as text with the date display of the user: moment for the chosen patterns,
// intl for the dates written in the language and for the times.
import moment from 'moment';
import type { IntlShape } from 'react-intl';
import { EMPTY_VALUE } from './String';
import { type ColumnMonth, type DateDisplay, type DatePlace, displayClock, displayPrecision, NUMERIC_DATE_PATTERNS, type Precision } from './dateDisplay';

// The offset tells which time zone the time is in, as it is the one of the browser.
const ISO_PATTERNS: Record<Precision, string> = {
  none: 'YYYY-MM-DD',
  minutes: 'YYYY-MM-DD HH:mmZ',
  seconds: 'YYYY-MM-DD HH:mm:ssZ',
};

/**
 * The time options of intl for a precision, on the given clock: the language's, else 12 hours or 24 hours zero-padded.
 * @param precision how much of the time to show; "none" shows no time
 * @param twelveHours the clock of the date display: true for 12 hours, false for 24 hours, undefined for the language's
 * @returns the options to spread into intl.formatDate
 */
const timeOptions = (precision: Precision, twelveHours: boolean | undefined): Intl.DateTimeFormatOptions => {
  if (precision === 'none') return {};
  const clock: Intl.DateTimeFormatOptions = {
    hour: 'numeric',
    minute: 'numeric',
    ...(precision === 'seconds' && { second: 'numeric' }),
  };
  if (twelveHours === undefined) return clock;
  if (twelveHours) return { ...clock, hourCycle: 'h12' };
  return { ...clock, hour: '2-digit', minute: '2-digit', hourCycle: 'h23' };
};

/**
 * Any date of the UI. The place decides whether its time is shown by default and how its month is written;
 * the date display of the user can force the time and write the date with a chosen pattern.
 */
export const formatDisplayDate = (
  intl: IntlShape,
  date: string | number | Date,
  display: DateDisplay,
  place: DatePlace,
) => {
  if (!moment(date).isValid()) return EMPTY_VALUE;
  const precision = displayPrecision(display.timeFormat, place.time);
  // A place written as ISO 8601 by default stays so until a date format is chosen.
  const writtenDate = display.dateFormat === 'auto' && place.month === 'iso' ? 'iso' : display.dateFormat;
  if (writtenDate === 'iso') {
    return moment(date).format(ISO_PATTERNS[precision]);
  }
  if (writtenDate !== 'auto') {
    const datePart = moment(date).format(NUMERIC_DATE_PATTERNS[writtenDate]);
    if (precision === 'none') return datePart;
    return `${datePart} ${intl.formatDate(date, timeOptions(precision, displayClock(display)))}`;
  }
  return intl.formatDate(date, {
    day: 'numeric',
    month: place.month as ColumnMonth,
    year: 'numeric',
    ...timeOptions(precision, displayClock(display)),
  });
};

/** A calendar date stored at UTC midnight, formatted from its UTC day without applying a time zone. */
export const formatCalendarDate = (
  intl: IntlShape,
  date: string | number | Date,
  display: DateDisplay,
) => {
  const utcDate = moment.utc(date);
  if (!utcDate.isValid()) return EMPTY_VALUE;
  if (display.dateFormat === 'auto') {
    return intl.formatDate(utcDate.toDate(), {
      day: 'numeric',
      month: 'numeric',
      year: 'numeric',
      timeZone: 'UTC',
    });
  }
  if (display.dateFormat === 'iso') return utcDate.format(ISO_PATTERNS.none);
  return utcDate.format(NUMERIC_DATE_PATTERNS[display.dateFormat]);
};

/** A time alone, at the precision of the place unless a time format is chosen. */
export const formatDisplayTime = (
  intl: IntlShape,
  date: string | number | Date,
  display: DateDisplay,
  placeTime: 'minutes' | 'seconds',
) => {
  if (!moment(date).isValid()) return EMPTY_VALUE;
  return intl.formatDate(date, timeOptions(displayPrecision(display.timeFormat, placeTime), displayClock(display)));
};

/**
 * A day of a time series axis, in UTC as the buckets are: in the chosen date pattern or in the language, never
 * with a time.
 */
export const formatAxisDay = (intl: IntlShape, date: string | number | Date, display: DateDisplay) => {
  if (display.dateFormat === 'auto') {
    return intl.formatDate(date, { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' });
  }
  const pattern = display.dateFormat === 'iso' ? ISO_PATTERNS.none : NUMERIC_DATE_PATTERNS[display.dateFormat];
  return moment.utc(date).format(pattern);
};

/** The example of the settings screens: 24 November 2026, 14:34:23, in the time zone of the browser. */
export const formatDateDisplayExample = (intl: IntlShape, display: DateDisplay) => {
  return formatDisplayDate(intl, new Date(2026, 10, 24, 14, 34, 23), display, { time: 'seconds', month: 'long' });
};
