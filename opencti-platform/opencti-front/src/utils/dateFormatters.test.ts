import { afterEach, describe, expect, it, vi } from 'vitest';
import { createIntl, IntlShape } from 'react-intl';
import { buildDateFormatters, DateFormatters } from './dateFormatters';
import { DEFAULT_DATE_DISPLAY } from './dateDisplay';
import { EMPTY_VALUE } from './String';

const intl = createIntl({ locale: 'en-us', messages: {} });
// Built in local time, as dates are displayed in the time zone of the browser.
const date = new Date(2024, 1, 6, 11, 54, 7);
const formatters = buildDateFormatters(intl, DEFAULT_DATE_DISPLAY);

const DATE_ONLY = { day: 'numeric', year: 'numeric' } as const;
const WITH_SECONDS = { hour: 'numeric', minute: 'numeric', second: 'numeric' } as const;
const WITH_MINUTES = { hour: 'numeric', minute: 'numeric' } as const;

// The display of each helper before the date and time formats applied to them.
const expectedDisplays: [keyof DateFormatters, string][] = [
  ['fld', intl.formatDate(date, { ...DATE_ONLY, month: 'long' })],
  ['fldt', intl.formatDate(date, { ...DATE_ONLY, month: 'long', ...WITH_SECONDS })],
  ['fsd', intl.formatDate(date, { ...DATE_ONLY, month: 'short' })],
  ['nsd', intl.formatDate(date, { ...DATE_ONLY, month: 'numeric' })],
  ['nnd', intl.formatDate(date, { ...DATE_ONLY, month: 'numeric' })],
  ['nsdt', intl.formatDate(date, { ...DATE_ONLY, month: 'short', ...WITH_SECONDS })],
  ['fndt', intl.formatDate(date, { ...DATE_ONLY, month: 'numeric', ...WITH_SECONDS })],
  ['fd', intl.formatDate(date, { ...DATE_ONLY, month: 'short' })],
  ['md', intl.formatDate(date, { month: 'short', year: 'numeric' })],
  ['mtd', intl.formatDate(date, { month: 'long' })],
  ['mtdy', intl.formatDate(date, { month: 'long', year: 'numeric' })],
  ['yd', intl.formatDate(date, { year: 'numeric' })],
  ['nt', intl.formatDate(date, WITH_SECONDS)],
  ['ftd', intl.formatDate(date, { ...DATE_ONLY, month: 'short' })],
  ['ftdt', intl.formatDate(date, { ...DATE_ONLY, month: 'short', ...WITH_SECONDS })],
  ['mhd', intl.formatDate(date, { ...DATE_ONLY, month: 'short', ...WITH_MINUTES })],
  ['smhd', intl.formatDate(date, { ...DATE_ONLY, month: 'numeric', ...WITH_MINUTES }).replace(',', '')],
  ['idd', '2024-02-06'],
];

// Helpers that write a date, as opposed to a month, a year, a time or a relative date.
const DATE_HELPERS: (keyof DateFormatters)[] = ['fld', 'fldt', 'fsd', 'nsd', 'nsdt', 'fndt', 'fd', 'mhd', 'smhd', 'ftd', 'ftdt', 'idd'];
const UNCHANGED_HELPERS: (keyof DateFormatters)[] = ['md', 'mtd', 'mtdy', 'yd'];

describe('dateFormatters', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it.each(expectedDisplays)('should keep the display of %s', (helper, expected) => {
    expect(formatters[helper](date)).toEqual(expected);
  });

  it('should keep the month given to the table helpers', () => {
    expect(formatters.ftd(date, 'long')).toEqual(intl.formatDate(date, { ...DATE_ONLY, month: 'long' }));
    expect(formatters.ftdt(date, 'numeric')).toEqual(intl.formatDate(date, { ...DATE_ONLY, month: 'numeric', ...WITH_SECONDS }));
  });

  it.each(DATE_HELPERS)('should write %s with the chosen date and time formats', (helper) => {
    const chosen = buildDateFormatters(intl, { dateFormat: 'dmy_slash', timeFormat: 'minutes' });
    expect(chosen[helper](date)).toEqual('06/02/2024 11:54');
  });

  it('should write nnd with the chosen date format and never a time', () => {
    expect(buildDateFormatters(intl, { dateFormat: 'dmy_slash', timeFormat: 'minutes' }).nnd(date)).toEqual('06/02/2024');
    expect(buildDateFormatters(intl, { dateFormat: 'iso', timeFormat: 'seconds' }).nnd(date)).toEqual('2024-02-06');
  });

  it('should display a stored UTC calendar date in the chosen format without applying the local time zone', () => {
    const dateOnly = buildDateFormatters(intl, { dateFormat: 'mdy_slash', timeFormat: 'minutes' });

    expect(dateOnly.calendarDate('2021-12-15T00:00:00.000Z')).toBe('12/15/2021');
  });

  it('should display calendar dates without a time in automatic and ISO formats', () => {
    expect(buildDateFormatters(intl, { dateFormat: 'auto', timeFormat: 'minutes' })
      .calendarDate('2021-12-15T00:00:00.000Z')).toBe('12/15/2021');
    expect(buildDateFormatters(intl, { dateFormat: 'iso', timeFormat: 'seconds' })
      .calendarDate('2021-12-15T00:00:00.000Z')).toBe('2021-12-15');
  });

  it('should write the time alone with the chosen time format', () => {
    expect(buildDateFormatters(intl, { dateFormat: 'dmy_slash', timeFormat: 'minutes' }).nt(date)).toEqual('11:54');
  });

  it('should keep the time of each helper when only the date format is chosen', () => {
    const chosen = buildDateFormatters(intl, { dateFormat: 'dmy_dot', timeFormat: 'auto' });
    expect(chosen.fd(date)).toEqual('06.02.2024');
    expect(chosen.fldt(date)).toEqual(`06.02.2024 ${intl.formatDate(date, WITH_SECONDS)}`);
    expect(chosen.mhd(date)).toEqual(`06.02.2024 ${intl.formatDate(date, WITH_MINUTES)}`);
  });

  it('should remove the comma of smhd only from a date written in the language', () => {
    const chosen = buildDateFormatters(intl, { dateFormat: 'auto', timeFormat: 'minutes' });
    expect(chosen.smhd(date)).toEqual(
      intl.formatDate(date, { ...DATE_ONLY, month: 'numeric', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).replace(',', ''),
    );
  });

  it.each(UNCHANGED_HELPERS)('should not apply the date display to %s', (helper) => {
    const chosen = buildDateFormatters(intl, { dateFormat: 'iso', timeFormat: 'seconds_12h' });
    expect(chosen[helper](date)).toEqual(formatters[helper](date));
  });

  it('should write a date relative to now', () => {
    vi.useFakeTimers();
    vi.setSystemTime(date);
    expect(formatters.rd(new Date(date.getTime() - 3 * 60 * 1000))).toEqual(intl.formatRelativeTime(-3, 'minute'));
    expect(formatters.rd(new Date(date.getTime() + 2 * 24 * 3600 * 1000))).toEqual(intl.formatRelativeTime(2, 'day'));
  });

  it('should not display an empty or invalid date', () => {
    const helpers = Object.keys(formatters) as (keyof DateFormatters)[];
    [null, undefined, '', '-', 'not a date', new Date(0).toISOString()].forEach((value) => {
      helpers.forEach((helper) => {
        expect(formatters[helper](value), `${helper}(${String(value)})`).toEqual(EMPTY_VALUE);
      });
    });
  });

  it('should not break the display of a standard date the language cannot write', () => {
    const failingIntl = {
      ...intl,
      formatDate: () => {
        throw new RangeError('Invalid time value');
      },
    } as unknown as IntlShape;
    expect(buildDateFormatters(failingIntl, DEFAULT_DATE_DISPLAY).fd(date)).toEqual(EMPTY_VALUE);
  });
});
