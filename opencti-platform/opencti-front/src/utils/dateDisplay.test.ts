import { describe, expect, it } from 'vitest';
import {
  dateDisplayFieldValue,
  dateFormatOptions,
  DEFAULT_DATE_DISPLAY,
  displayClock,
  displayPrecision,
  isIsoWithTwelveHours,
  resolveDateDisplay,
  timeFormatOptions,
} from './dateDisplay';

const t = (key: string) => key;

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

  describe('dateDisplayFieldValue', () => {
    it('should read a stored "Date only" or an unknown value as auto in the selects', () => {
      expect(dateDisplayFieldValue('none')).toBe('auto');
      expect(dateDisplayFieldValue('%future added value')).toBe('auto');
      expect(dateDisplayFieldValue(null)).toBe('auto');
      expect(dateDisplayFieldValue('dmy_dot')).toBe('dmy_dot');
      expect(dateDisplayFieldValue('seconds_12h')).toBe('seconds_12h');
    });
  });

  describe('displayPrecision', () => {
    it('should keep the precision of the place unless a time is chosen', () => {
      expect(displayPrecision('auto', 'none')).toBe('none');
      expect(displayPrecision('minutes_12h', 'seconds')).toBe('minutes');
      expect(displayPrecision('seconds', 'none')).toBe('seconds');
    });
  });

  describe('displayClock', () => {
    it('should give the clock only when the time is chosen or the date is ISO 8601', () => {
      expect(displayClock(DEFAULT_DATE_DISPLAY)).toBeUndefined();
      expect(displayClock({ dateFormat: 'dmy_slash', timeFormat: 'auto' })).toBeUndefined();
      expect(displayClock({ dateFormat: 'auto', timeFormat: 'minutes' })).toBe(false);
      expect(displayClock({ dateFormat: 'auto', timeFormat: 'seconds_12h' })).toBe(true);
      expect(displayClock({ dateFormat: 'iso', timeFormat: 'minutes_12h' })).toBe(false);
      expect(displayClock({ dateFormat: 'iso', timeFormat: 'auto' })).toBe(false);
    });
  });
});
