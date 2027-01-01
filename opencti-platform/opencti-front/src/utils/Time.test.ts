import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  buildDate,
  buildCalendarDate,
  calendarDateToISOString,
  dateFiltersValueForDisplay,
  dateFormat,
  dayEndDate,
  daysBetweenDates,
  dayStartDate,
  formatDate,
  formatSeconds,
  formatUptime,
  jsDate,
  lastDayOfThePreviousMonth,
  minutesBefore,
  minutesBetweenDates,
  parse,
  secondsBetweenDates,
  streamEventIdToDate,
  stringFormatMinutes,
  timestamp,
  yearFormat,
} from './Time';

describe('Time utils', () => {
  describe('dateFiltersValueForDisplay', () => {
    it('should convert a date filter value to a date value for display', () => {
      expect(dateFiltersValueForDisplay('2025-10-02T22:00:00.000Z', 'lt')).toEqual('2025-10-02T22:00:00.000Z');
      expect(dateFiltersValueForDisplay('2025-10-02T22:00:00.000Z', 'lte')).toEqual(new Date('2025-10-01T22:00:00.000Z'));
      expect(dateFiltersValueForDisplay('2025-10-02T22:00:00.000Z', 'gte')).toEqual('2025-10-02T22:00:00.000Z');
      expect(dateFiltersValueForDisplay('2025-10-02T22:00:00.000Z', 'gt')).toEqual(new Date('2025-10-01T22:00:00.000Z'));
    });
  });

  describe('formatSeconds', () => {
    it('should format seconds into hh:MM:ss string', () => {
      expect(formatSeconds(0)).toBe('00');
      expect(formatSeconds(5)).toBe('05');
      expect(formatSeconds(60)).toBe('01:00');
      expect(formatSeconds(61)).toBe('01:01');
      expect(formatSeconds(3661)).toBe('01:01:01');
      expect(formatSeconds(7322)).toBe('02:02:02');
    });
  });

  describe('formatUptime', () => {
    it('should format uptime in seconds into a human-readable string', () => {
      const t = (s: string) => s;
      expect(formatUptime(null, t)).toBe('Not available');
      expect(formatUptime(undefined, t)).toBe('Not available');
      expect(formatUptime(45, t)).toBe('45 seconds');
      expect(formatUptime(1, t)).toBe('1 second');
      expect(formatUptime(60, t)).toBe('1 minute');
      expect(formatUptime(3661, t)).toBe('1 hour, 1 minute');
      expect(formatUptime(90061, t)).toBe('1 day, 1 hour, 1 minute');
      expect(formatUptime(180122, t)).toBe('2 days, 2 hours, 2 minutes');
    });
  });

  describe('buildDate', () => {
    it('should return a Date object or null', () => {
      expect(buildDate('2024-06-15')).toEqual(new Date('2024-06-15'));
      expect(buildDate(null)).toBeNull();
      expect(buildDate(undefined)).toBeNull();
    });
  });

  describe('calendar date helpers', () => {
    it('uses the UTC calendar day when building a date for the local picker', () => {
      const date = buildCalendarDate('1980-11-24T00:00:00.000Z');

      expect(date?.getFullYear()).toBe(1980);
      expect(date?.getMonth()).toBe(10);
      expect(date?.getDate()).toBe(24);
    });

    it('serializes a locally selected day as UTC midnight', () => {
      expect(calendarDateToISOString(new Date(1980, 10, 24, 15, 30)))
        .toBe('1980-11-24T00:00:00.000Z');
      expect(calendarDateToISOString(null)).toBeNull();
    });
  });

  describe('parse', () => {
    it('should return a Moment object from a date input', () => {
      const result = parse('2024-01-15T10:00:00.000Z');
      expect(result.isValid()).toBe(true);
      expect(result.year()).toBe(2024);
      expect(result.month()).toBe(0); // January = 0
      expect(result.date()).toBe(15);
    });
  });

  describe('formatDate', () => {
    it('should return an ISO string or null', () => {
      expect(formatDate('2024-06-15T10:00:00.000Z')).toContain('2024-06-15');
      expect(formatDate(null)).toBeNull();
      expect(formatDate(undefined)).toBeNull();
    });
  });

  describe('dayStartDate', () => {
    it('should return start of day', () => {
      const result = dayStartDate('2024-06-15T14:30:00.000Z');
      expect(result.getHours()).toBe(0);
      expect(result.getMinutes()).toBe(0);
      expect(result.getSeconds()).toBe(0);
    });
  });

  describe('dayEndDate', () => {
    it('should return end of day', () => {
      const result = dayEndDate('2024-06-15T14:30:00.000Z');
      expect(result.getHours()).toBe(23);
      expect(result.getMinutes()).toBe(59);
      expect(result.getSeconds()).toBe(59);
    });
  });

  describe('minutesBefore', () => {
    it('should return a date string N minutes before a given date', () => {
      const result = minutesBefore(30, '2024-06-15T10:00:00.000Z');
      // Compare timestamps instead of formatted-string substrings, since the formatted
      // output is timezone-dependent (this asserted UTC-formatted '09:30', which fails
      // outside UTC, e.g. under TZ=Europe/Paris).
      const expected = new Date('2024-06-15T10:00:00.000Z').getTime() - (30 * 60 * 1000);
      expect(new Date(result).getTime()).toBe(expected);
    });
  });

  describe('yearFormat', () => {
    it('should return the year as a string', () => {
      expect(yearFormat('2024-06-15')).toBe('2024');
      expect(yearFormat('-')).toBe('');
    });
  });

  describe('dateFormat', () => {
    it('should format a date with default or specific format', () => {
      expect(dateFormat('2024-06-15T10:00:00.000Z')).toBe('2024-06-15');
      expect(dateFormat('2024-06-15T10:00:00.000Z', 'YYYY')).toBe('2024');
      expect(dateFormat(null)).toBeNull();
    });
  });

  describe('timestamp', () => {
    it('should return unix timestamp or undefined', () => {
      expect(timestamp('2024-01-01T00:00:00.000Z')).toBe(1704067200);
      expect(timestamp(null)).toBeUndefined();
      expect(timestamp(undefined)).toBeUndefined();
    });
  });

  describe('jsDate', () => {
    it('should return a JS Date object', () => {
      const result = jsDate('2024-06-15T10:00:00.000Z');
      expect(result).toBeInstanceOf(Date);
      expect(result.getFullYear()).toBe(2024);
    });
  });

  describe('minutesBetweenDates', () => {
    it('should return the number of minutes between two dates', () => {
      expect(minutesBetweenDates('2024-01-01T10:00:00Z', '2024-01-01T10:30:00Z')).toBe(31);
    });
  });

  describe('secondsBetweenDates', () => {
    it('should return the number of seconds between two dates', () => {
      expect(secondsBetweenDates('2024-01-01T10:00:00Z', '2024-01-01T10:00:30Z')).toBe(31);
    });
  });

  describe('daysBetweenDates', () => {
    it('should return the number of days between two dates', () => {
      expect(daysBetweenDates('2024-01-01', '2024-01-10')).toBe(10);
    });
  });

  describe('stringFormatMinutes', () => {
    it('should format minutes into a human-readable string', () => {
      const t = (s: string) => s;
      expect(stringFormatMinutes(3065, t)).toBe('2 days 3 hours 5 minutes');
    });
  });

  describe('streamEventIdToDate', () => {
    it('should parse a stream event ID into an ISO date string', () => {
      // Stream event ID format: timestamp-sequence
      const ts = new Date('2024-06-15T10:00:00.000Z').getTime();
      const result = streamEventIdToDate(`${ts}-0`);
      expect(typeof result).toBe('string');
      expect(result).toContain('2024-06-15');
    });
  });

  describe('lastDayOfThePreviousMonth', () => {
    // Time series buckets are UTC calendar months: a bound computed in browser local
    // time would spill into the next UTC month and add a partial bucket to the axis.
    // See https://github.com/OpenCTI-Platform/opencti/issues/12150
    const initialTimeZone = process.env.TZ;
    beforeEach(() => {
      vi.useFakeTimers();
    });
    afterEach(() => {
      vi.useRealTimers();
      if (initialTimeZone === undefined) {
        delete process.env.TZ;
      } else {
        process.env.TZ = initialTimeZone;
      }
    });

    it('should return the UTC end of the previous month, milliseconds included', () => {
      vi.setSystemTime(new Date('2025-08-26T12:00:00.000Z'));
      expect(lastDayOfThePreviousMonth()).toEqual('2025-07-31T23:59:59.999Z');
    });

    it('should follow the UTC month even when the local date is still in the previous one', () => {
      // 2025-09-01T01:00Z is 2025-08-31 21:00 in New York: reading the clock locally
      // would yield July instead of August and drop a whole month from the axis.
      process.env.TZ = 'America/New_York';
      vi.setSystemTime(new Date('2025-09-01T01:00:00.000Z'));
      expect(lastDayOfThePreviousMonth()).toEqual('2025-08-31T23:59:59.999Z');
    });
  });
});
