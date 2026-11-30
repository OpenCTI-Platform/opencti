import { afterEach, describe, expect, it, vi } from 'vitest';
import { createIntl, IntlShape } from 'react-intl';
import { buildDateFormatters, DateFormatters } from './dateFormatters';
import { DEFAULT_DATE_DISPLAY, formatTableDate } from './dateDisplay';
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
  ['nsdt', intl.formatDate(date, { ...DATE_ONLY, month: 'short', ...WITH_SECONDS })],
  ['fndt', intl.formatDate(date, { ...DATE_ONLY, month: 'numeric', ...WITH_SECONDS })],
  ['fd', intl.formatDate(date, { ...DATE_ONLY, month: 'short' })],
  ['md', intl.formatDate(date, { month: 'short', year: 'numeric' })],
  ['mtd', intl.formatDate(date, { month: 'long' })],
  ['mtdy', intl.formatDate(date, { month: 'long', year: 'numeric' })],
  ['yd', intl.formatDate(date, { year: 'numeric' })],
  ['nt', intl.formatDate(date, WITH_SECONDS)],
  ['ftd', formatTableDate(intl, date, DEFAULT_DATE_DISPLAY, 'none')],
  ['ftdt', formatTableDate(intl, date, DEFAULT_DATE_DISPLAY, 'seconds')],
  ['mhd', intl.formatDate(date, { ...DATE_ONLY, month: 'short', ...WITH_MINUTES })],
  ['smhd', intl.formatDate(date, { ...DATE_ONLY, month: 'numeric', ...WITH_MINUTES }).replace(',', '')],
];

describe('dateFormatters', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it.each(expectedDisplays)('should keep the display of %s', (helper, expected) => {
    expect(formatters[helper](date)).toEqual(expected);
  });

  it('should keep the month given to the table helpers', () => {
    expect(formatters.ftd(date, 'long')).toEqual(formatTableDate(intl, date, DEFAULT_DATE_DISPLAY, 'none', 'long'));
    expect(formatters.ftdt(date, 'numeric')).toEqual(formatTableDate(intl, date, DEFAULT_DATE_DISPLAY, 'seconds', 'numeric'));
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
