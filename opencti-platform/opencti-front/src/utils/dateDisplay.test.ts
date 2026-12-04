import { describe, expect, it } from 'vitest';
import { createIntl } from 'react-intl';
import moment from 'moment';
import {
  dateFormatOptions,
  DEFAULT_DATE_DISPLAY,
  formatDateDisplayExample,
  formatDisplayDate,
  formatDisplayTime,
  isIsoWithTwelveHours,
  resolveDateDisplay,
  timeFormatOptions,
} from './dateDisplay';
import { EMPTY_VALUE } from './String';

const intl = createIntl({ locale: 'en-us', messages: {} });
const t = (key: string) => key;
// Built in local time, as dates are displayed in the time zone of the browser.
const date = new Date(2024, 1, 6, 11, 54, 7);
const afternoon = new Date(2024, 1, 6, 15, 32, 7);
const morning = new Date(2024, 1, 6, 9, 5, 3);
const offset = moment(date).format('Z');

const DATE_ONLY_SHORT = { time: 'none', month: 'short' } as const;
const SECONDS_SHORT = { time: 'seconds', month: 'short' } as const;

describe('dateDisplay', () => {
  describe('resolveDateDisplay', () => {
    it('should let the user override the platform, and fall back to auto', () => {
      expect(resolveDateDisplay({}, {})).toEqual(DEFAULT_DATE_DISPLAY);
      expect(resolveDateDisplay({ date_format: 'auto', time_format: 'auto' }, { platform_date_format: 'iso', platform_time_format: 'minutes' }))
        .toEqual({ dateFormat: 'iso', timeFormat: 'minutes' });
      expect(resolveDateDisplay({ date_format: 'dmy_dot', time_format: 'seconds_12h' }, { platform_date_format: 'iso', platform_time_format: 'minutes' }))
        .toEqual({ dateFormat: 'dmy_dot', timeFormat: 'seconds_12h' });
    });

    it('should read a stored "Date only" as unset', () => {
      expect(resolveDateDisplay({ time_format: 'none' }, { platform_time_format: 'minutes' }))
        .toEqual({ dateFormat: 'auto', timeFormat: 'minutes' });
      expect(resolveDateDisplay({ time_format: 'none' }, { platform_time_format: 'none' }))
        .toEqual(DEFAULT_DATE_DISPLAY);
    });

    it('should read an unknown value as unset', () => {
      expect(resolveDateDisplay({ date_format: '%future added value' }, {})).toEqual(DEFAULT_DATE_DISPLAY);
      expect(resolveDateDisplay({ date_format: '%future added value' }, { platform_date_format: null })).toEqual(DEFAULT_DATE_DISPLAY);
    });
  });

  describe('formatDisplayDate', () => {
    it('should keep the display of each place by default', () => {
      expect(formatDisplayDate(intl, date, DEFAULT_DATE_DISPLAY, DATE_ONLY_SHORT))
        .toEqual(intl.formatDate(date, { day: 'numeric', month: 'short', year: 'numeric' }));
      expect(formatDisplayDate(intl, date, DEFAULT_DATE_DISPLAY, SECONDS_SHORT))
        .toEqual(intl.formatDate(date, { second: 'numeric', minute: 'numeric', hour: 'numeric', day: 'numeric', month: 'short', year: 'numeric' }));
      expect(formatDisplayDate(intl, date, DEFAULT_DATE_DISPLAY, { time: 'seconds', month: 'long' }))
        .toEqual(intl.formatDate(date, { second: 'numeric', minute: 'numeric', hour: 'numeric', day: 'numeric', month: 'long', year: 'numeric' }));
      expect(formatDisplayDate(intl, date, DEFAULT_DATE_DISPLAY, { time: 'none', month: 'numeric' }))
        .toEqual(intl.formatDate(date, { day: 'numeric', month: 'numeric', year: 'numeric' }));
    });

    it('should write the date as ISO 8601 where the place does so by default', () => {
      expect(formatDisplayDate(intl, date, DEFAULT_DATE_DISPLAY, { time: 'none', month: 'iso' })).toEqual('2024-02-06');
    });

    it('should write a chosen date pattern, zero-padded, even where the month is in words', () => {
      expect(formatDisplayDate(intl, date, { dateFormat: 'dmy_slash', timeFormat: 'auto' }, DATE_ONLY_SHORT)).toEqual('06/02/2024');
      expect(formatDisplayDate(intl, date, { dateFormat: 'dmy_dash', timeFormat: 'auto' }, { time: 'none', month: 'long' })).toEqual('06-02-2024');
      expect(formatDisplayDate(intl, date, { dateFormat: 'mdy_slash', timeFormat: 'auto' }, { time: 'none', month: 'iso' })).toEqual('02/06/2024');
    });

    it('should add the time of the language after a chosen date pattern when the time is left to auto', () => {
      expect(formatDisplayDate(intl, date, { dateFormat: 'dmy_dash', timeFormat: 'auto' }, SECONDS_SHORT))
        .toEqual(`06-02-2024 ${intl.formatDate(date, { hour: 'numeric', minute: 'numeric', second: 'numeric' })}`);
      expect(formatDisplayDate(intl, date, { dateFormat: 'dmy_dash', timeFormat: 'auto' }, { time: 'minutes', month: 'short' }))
        .toEqual(`06-02-2024 ${intl.formatDate(date, { hour: 'numeric', minute: 'numeric' })}`);
    });

    it('should add a chosen time to every date, including date-only places', () => {
      expect(formatDisplayDate(intl, date, { dateFormat: 'dmy_dot', timeFormat: 'seconds' }, DATE_ONLY_SHORT)).toEqual('06.02.2024 11:54:07');
      expect(formatDisplayDate(intl, afternoon, { dateFormat: 'mdy_slash', timeFormat: 'minutes_12h' }, DATE_ONLY_SHORT)).toEqual('02/06/2024 3:32 PM');
      expect(formatDisplayDate(intl, afternoon, { dateFormat: 'dmy_slash', timeFormat: 'seconds_12h' }, DATE_ONLY_SHORT)).toEqual('06/02/2024 3:32:07 PM');
    });

    it('should write morning times with two digits on 24 hours and one on 12 hours', () => {
      expect(formatDisplayDate(intl, morning, { dateFormat: 'dmy_slash', timeFormat: 'minutes' }, DATE_ONLY_SHORT)).toEqual('06/02/2024 09:05');
      expect(formatDisplayDate(intl, morning, { dateFormat: 'dmy_slash', timeFormat: 'minutes_12h' }, DATE_ONLY_SHORT)).toEqual('06/02/2024 9:05 AM');
    });

    it('should keep the date of the place and force the time when only the time is chosen', () => {
      expect(formatDisplayDate(intl, date, { dateFormat: 'auto', timeFormat: 'minutes' }, DATE_ONLY_SHORT))
        .toEqual(intl.formatDate(date, { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }));
      expect(formatDisplayDate(intl, afternoon, { dateFormat: 'auto', timeFormat: 'seconds' }, DATE_ONLY_SHORT)).toContain('15:32:07');
      expect(formatDisplayDate(intl, morning, { dateFormat: 'auto', timeFormat: 'minutes' }, DATE_ONLY_SHORT)).toContain('09:05');
      expect(formatDisplayDate(intl, afternoon, { dateFormat: 'auto', timeFormat: 'minutes_12h' }, SECONDS_SHORT)).toContain('3:32 PM');
      // The automatic display keeps the clock of the language.
      expect(formatDisplayDate(intl, afternoon, DEFAULT_DATE_DISPLAY, SECONDS_SHORT)).toContain('3:32:07');
    });

    it('should write ISO 8601 times on 24 hours with the offset', () => {
      expect(formatDisplayDate(intl, date, { dateFormat: 'iso', timeFormat: 'auto' }, DATE_ONLY_SHORT)).toEqual('2024-02-06');
      expect(formatDisplayDate(intl, date, { dateFormat: 'iso', timeFormat: 'auto' }, { time: 'minutes', month: 'short' })).toEqual(`2024-02-06 11:54${offset}`);
      expect(formatDisplayDate(intl, date, { dateFormat: 'iso', timeFormat: 'auto' }, SECONDS_SHORT)).toEqual(`2024-02-06 11:54:07${offset}`);
      expect(formatDisplayDate(intl, date, { dateFormat: 'iso', timeFormat: 'minutes' }, DATE_ONLY_SHORT)).toEqual(`2024-02-06 11:54${offset}`);
      expect(formatDisplayDate(intl, afternoon, { dateFormat: 'iso', timeFormat: 'seconds_12h' }, DATE_ONLY_SHORT)).toEqual(`2024-02-06 15:32:07${offset}`);
    });

    it('should not display an invalid date', () => {
      expect(formatDisplayDate(intl, 'not a date', DEFAULT_DATE_DISPLAY, DATE_ONLY_SHORT)).toEqual(EMPTY_VALUE);
      expect(formatDisplayDate(intl, 'not a date', { dateFormat: 'iso', timeFormat: 'seconds' }, DATE_ONLY_SHORT)).toEqual(EMPTY_VALUE);
      expect(formatDisplayDate(intl, 'not a date', { dateFormat: 'dmy_slash', timeFormat: 'minutes' }, DATE_ONLY_SHORT)).toEqual(EMPTY_VALUE);
    });
  });

  describe('formatDisplayTime', () => {
    it('should write the time of the place in the language by default', () => {
      expect(formatDisplayTime(intl, afternoon, DEFAULT_DATE_DISPLAY, 'seconds'))
        .toEqual(intl.formatDate(afternoon, { hour: 'numeric', minute: 'numeric', second: 'numeric' }));
    });

    it('should write a chosen time', () => {
      expect(formatDisplayTime(intl, morning, { dateFormat: 'auto', timeFormat: 'minutes' }, 'seconds')).toEqual('09:05');
      expect(formatDisplayTime(intl, afternoon, { dateFormat: 'dmy_slash', timeFormat: 'seconds_12h' }, 'minutes')).toEqual('3:32:07 PM');
    });

    it('should write ISO 8601 times on 24 hours', () => {
      expect(formatDisplayTime(intl, afternoon, { dateFormat: 'iso', timeFormat: 'minutes_12h' }, 'seconds')).toEqual('15:32');
      expect(formatDisplayTime(intl, afternoon, { dateFormat: 'iso', timeFormat: 'auto' }, 'seconds')).toEqual('15:32:07');
    });

    it('should not display an invalid time', () => {
      expect(formatDisplayTime(intl, 'not a date', DEFAULT_DATE_DISPLAY, 'seconds')).toEqual(EMPTY_VALUE);
    });
  });

  describe('formatDateDisplayExample', () => {
    it('should render the example event of the settings', () => {
      expect(formatDateDisplayExample(intl, { dateFormat: 'dmy_slash', timeFormat: 'minutes' })).toEqual('24/11/2026 14:34');
      expect(formatDateDisplayExample(intl, { dateFormat: 'dmy_slash', timeFormat: 'seconds' })).toEqual('24/11/2026 14:34:23');
      expect(formatDateDisplayExample(intl, DEFAULT_DATE_DISPLAY))
        .toEqual(intl.formatDate(new Date(2026, 10, 24, 14, 34, 23), { day: 'numeric', month: 'long', year: 'numeric', hour: 'numeric', minute: 'numeric', second: 'numeric' }));
    });
  });

  describe('isIsoWithTwelveHours', () => {
    it('should be true only for ISO 8601 with a 12-hour time', () => {
      expect(isIsoWithTwelveHours({ dateFormat: 'iso', timeFormat: 'minutes_12h' })).toBe(true);
      expect(isIsoWithTwelveHours({ dateFormat: 'iso', timeFormat: 'seconds_12h' })).toBe(true);
      expect(isIsoWithTwelveHours({ dateFormat: 'iso', timeFormat: 'minutes' })).toBe(false);
      expect(isIsoWithTwelveHours({ dateFormat: 'iso', timeFormat: 'auto' })).toBe(false);
      expect(isIsoWithTwelveHours({ dateFormat: 'dmy_slash', timeFormat: 'minutes_12h' })).toBe(false);
    });
  });

  describe('options', () => {
    it('should list the date formats in order', () => {
      expect(dateFormatOptions(t, 'platform')).toEqual([
        { value: 'auto', label: 'Default' },
        { value: 'dmy_slash', label: 'DD/MM/YYYY' },
        { value: 'dmy_dot', label: 'DD.MM.YYYY' },
        { value: 'dmy_dash', label: 'DD-MM-YYYY' },
        { value: 'mdy_slash', label: 'MM/DD/YYYY' },
        { value: 'iso', label: 'ISO 8601 (YYYY-MM-DD)' },
      ]);
      expect(dateFormatOptions(t, 'user')[0]).toEqual({ value: 'auto', label: 'Platform default' });
    });

    it('should list the time formats in order, without "Date only"', () => {
      expect(timeFormatOptions(t, 'platform')).toEqual([
        { value: 'auto', label: 'Default' },
        { value: 'minutes', label: 'HH:mm' },
        { value: 'seconds', label: 'HH:mm:ss' },
        { value: 'minutes_12h', label: 'h:mm AM/PM' },
        { value: 'seconds_12h', label: 'h:mm:ss AM/PM' },
      ]);
      expect(timeFormatOptions(t, 'user')[0]).toEqual({ value: 'auto', label: 'Platform default' });
    });
  });
});
