import moment from 'moment';
import type { IntlShape } from 'react-intl';
import { EMPTY_VALUE } from './String';
import type { ColumnMonth, DateDisplay, DatePlace } from './dateDisplay';
import { formatCalendarDate, formatDisplayDate, formatDisplayTime } from './dateDisplayFormat';

// Any value the language can write as a date (string, timestamp, Date, Moment...), as callers pass untyped values.
type DateValue = unknown;
type DisplayedDate = string | number | Date;

const FROM_START = 0;
const UNTIL_END = 100000000000000;

/**
 * Whether a formatted date string means "no date": empty, invalid, or a bound of an open date range (1970, 5138).
 * @param dateString a date already formatted, e.g. by moment().format()
 * @returns true if the date must not be displayed
 */
export const isDateStringNone = (dateString?: string | null) => {
  if (!dateString) return true;
  if (dateString === (new Date(FROM_START).toISOString())) return true;
  if (dateString === (new Date(UNTIL_END).toISOString())) return true;
  return (
    dateString.startsWith('Invalid')
    || dateString.startsWith('1970')
    || dateString.startsWith('5138')
  );
};

/**
 * Whether a date value means "no date": empty, invalid, or a bound of an open date range.
 * @param date any date value (string, timestamp, Date, Moment...)
 * @returns true if the date must not be displayed
 */
export const isNone = (date: unknown) => {
  if (!date) return true;
  if ((date as { length?: number }).length === 0) return true;
  if (date === (new Date(FROM_START).toISOString())) return true;
  if (date === (new Date(UNTIL_END).toISOString())) return true;
  const parsedDate = moment(date as moment.MomentInput).format();
  return isDateStringNone(parsedDate);
};

export interface DateFormatters {
  /** Long date: "February 6, 2024". */
  fld: (date: DateValue) => string;
  /** Long date with seconds: "February 6, 2024 at 11:54:07 AM". */
  fldt: (date: DateValue) => string;
  /** Short date: "Feb 6, 2024". */
  fsd: (date: DateValue) => string;
  /** Numeric date: "2/6/2024". */
  nsd: (date: DateValue) => string;
  /** Numeric date, never with a time, even when the date display forces one: a date picked without a time. */
  nnd: (date: DateValue) => string;
  /** Calendar date stored in UTC, never shifted by the viewer's time zone or time format. */
  calendarDate: (date: DateValue) => string;
  /** Short date with seconds: "Feb 6, 2024, 11:54:07 AM". */
  nsdt: (date: DateValue) => string;
  /** Numeric date with seconds: "2/6/2024, 11:54:07 AM". */
  fndt: (date: DateValue) => string;
  /** Standard date, like fsd. */
  fd: (date: DateValue) => string;
  /** Month and year: "Feb 2024". */
  md: (date: DateValue) => string;
  /** Month: "February". */
  mtd: (date: DateValue) => string;
  /** Month and year: "February 2024". */
  mtdy: (date: DateValue) => string;
  /** Year: "2024". */
  yd: (date: DateValue) => string;
  /** Time with seconds: "11:54:07 AM". */
  nt: (date: DateValue) => string;
  /** Date of a table cell, date only by default, like fd. */
  ftd: (date: DateValue, month?: ColumnMonth) => string;
  /** Date of a table cell, with seconds by default, like nsdt. */
  ftdt: (date: DateValue, month?: ColumnMonth) => string;
  /** Short date with minutes: "Feb 6, 2024, 11:54 AM". */
  mhd: (date: DateValue) => string;
  /** Numeric date with minutes: "2/6/2024 11:54 AM". */
  smhd: (date: DateValue) => string;
  /** Relative to now: "3 minutes ago", "in 2 days". */
  rd: (date: DateValue) => string;
  /** ISO 8601 date by default: "2024-02-06". */
  idd: (date: DateValue) => string;
}

const RELATIVE_UNITS: { unit: Intl.RelativeTimeFormatUnit; interval: number }[] = [
  { unit: 'month', interval: 2.592e9 },
  { unit: 'week', interval: 6.048e8 },
  { unit: 'day', interval: 8.64e7 },
  { unit: 'hour', interval: 3.6e6 },
  { unit: 'minute', interval: 6e4 },
  { unit: 'second', interval: 1e3 },
];

/**
 * The date helpers of inject18n and useFormatter, for the language and the date display of the user.
 */
export const buildDateFormatters = (intl: IntlShape, dateDisplay: DateDisplay): DateFormatters => {
  // Every helper displays nothing for an empty or invalid date.
  const displayed = <A extends unknown[]>(format: (date: DisplayedDate, ...args: A) => string) => {
    return (date: DateValue, ...args: A) => (isNone(date) ? EMPTY_VALUE : format(date as DisplayedDate, ...args));
  };
  const relativeDate = (date: DisplayedDate) => {
    const diff = new Date(date).getTime() - Date.now();
    const relative = RELATIVE_UNITS.find(({ interval }) => Math.abs(diff) > interval) ?? RELATIVE_UNITS[RELATIVE_UNITS.length - 1];
    return intl.formatRelativeTime(Math.round(diff / relative.interval), relative.unit);
  };
  // A date written as its place shows it by default, unless the date display forces its date or time.
  const place = (time: DatePlace['time'], month: DatePlace['month']) => displayed((date) => formatDisplayDate(intl, date, dateDisplay, { time, month }));
  const numericWithMinutes = place('minutes', 'numeric');
  return {
    fld: place('none', 'long'),
    fldt: place('seconds', 'long'),
    fsd: place('none', 'short'),
    nsd: place('none', 'numeric'),
    nnd: displayed((date) => formatDisplayDate(intl, date, { ...dateDisplay, timeFormat: 'auto' }, { time: 'none', month: 'numeric' })),
    calendarDate: displayed((date) => formatCalendarDate(intl, date, dateDisplay)),
    nsdt: place('seconds', 'short'),
    fndt: place('seconds', 'numeric'),
    fd: displayed((date) => {
      try {
        return formatDisplayDate(intl, date, dateDisplay, { time: 'none', month: 'short' });
      } catch {
        return EMPTY_VALUE;
      }
    }),
    md: displayed((date) => intl.formatDate(date, { month: 'short', year: 'numeric' })),
    mtd: displayed((date) => intl.formatDate(date, { month: 'long' })),
    mtdy: displayed((date) => intl.formatDate(date, { month: 'long', year: 'numeric' })),
    yd: displayed((date) => intl.formatDate(date, { year: 'numeric' })),
    nt: displayed((date) => formatDisplayTime(intl, date, dateDisplay, 'seconds')),
    ftd: displayed((date, month: ColumnMonth = 'short') => formatDisplayDate(intl, date, dateDisplay, { time: 'none', month })),
    ftdt: displayed((date, month: ColumnMonth = 'short') => formatDisplayDate(intl, date, dateDisplay, { time: 'seconds', month })),
    mhd: place('minutes', 'short'),
    // The comma the language puts between the date and the time is removed; a chosen date pattern has none.
    smhd: (date: DateValue) => {
      const written = numericWithMinutes(date);
      return dateDisplay.dateFormat === 'auto' ? written.replace(',', '') : written;
    },
    rd: displayed(relativeDate),
    idd: place('none', 'iso'),
  };
};
