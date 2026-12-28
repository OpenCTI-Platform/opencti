import { describe, expect, it } from 'vitest';
import { pickerDateFormat, pickerDateTimeFormat, pickerTimeFormat } from './pickerFormats';
import { DEFAULT_DATE_DISPLAY } from './dateDisplay';

// The patterns of the date fields before the date and time formats applied to them.
const dateTimeFormats: [string, string, string][] = [
  ['de-de', 'dd.MM.yyyy HH:mm', 'dd.MM.yyyy HH:mm:ss'],
  ['en-us', 'yyyy-MM-dd hh:mm a', 'yyyy-MM-dd hh:mm:ss a'],
  ['es-es', 'dd/MM/yyyy HH:mm', 'dd/MM/yyyy HH:mm:ss'],
  ['fr-fr', 'dd/MM/yyyy HH:mm', 'dd/MM/yyyy HH:mm:ss'],
  ['it-it', 'dd/MM/yyyy HH:mm', 'dd/MM/yyyy HH:mm:ss'],
  ['ja-jp', 'yyyy/MM/dd hh:mm a', 'yyyy/MM/dd hh:mm:ss a'],
  ['ko-kr', 'yyyy-MM-dd hh:mm a', 'yyyy-MM-dd hh:mm:ss a'],
  ['zh-cn', 'yyyy-MM-dd hh:mm a', 'yyyy-MM-dd hh:mm:ss a'],
  ['ru-ru', 'yyyy-MM-dd hh:mm a', 'yyyy-MM-dd hh:mm:ss a'],
  ['vi-vn', 'dd/MM/yyyy HH:mm', 'dd/MM/yyyy HH:mm:ss'],
];

const timeFormats: [string, string, string][] = [
  ['de-de', 'HH:mm', 'HH:mm:ss'],
  ['en-us', 'hh:mm a', 'hh:mm:ss a'],
  ['es-es', 'HH:mm', 'HH:mm:ss'],
  ['fr-fr', 'HH:mm', 'HH:mm:ss'],
  ['it-it', 'HH:mm', 'HH:mm:ss'],
  ['ja-jp', 'hh:mm a', 'hh:mm:ss a'],
  ['ko-kr', 'hh:mm a', 'hh:mm:ss a'],
  ['zh-cn', 'hh:mm a', 'hh:mm:ss a'],
  ['ru-ru', 'hh:mm a', 'hh:mm:ss a'],
  ['vi-vn', 'HH:mm', 'HH:mm:ss'],
];

describe('pickerFormats', () => {
  it.each(dateTimeFormats)('should keep the date and time pattern of %s', (locale, withMinutes, withSeconds) => {
    expect(pickerDateTimeFormat(locale, false)).toEqual(withMinutes);
    expect(pickerDateTimeFormat(locale, true)).toEqual(withSeconds);
  });

  it.each(timeFormats)('should keep the time pattern of %s', (locale, withMinutes, withSeconds) => {
    expect(pickerTimeFormat(locale, false)).toEqual(withMinutes);
    expect(pickerTimeFormat(locale, true)).toEqual(withSeconds);
  });

  it.each(dateTimeFormats)('should keep the date and time pattern of %s with the default date display', (locale, withMinutes) => {
    expect(pickerDateTimeFormat(locale, false, DEFAULT_DATE_DISPLAY)).toEqual(withMinutes);
  });

  it('should write the chosen date pattern and time format', () => {
    expect(pickerDateTimeFormat('en-us', false, { dateFormat: 'dmy_slash', timeFormat: 'minutes' })).toEqual('dd/MM/yyyy HH:mm');
    expect(pickerDateTimeFormat('en-us', true, { dateFormat: 'dmy_dot', timeFormat: 'seconds_12h' })).toEqual('dd.MM.yyyy hh:mm:ss a');
    expect(pickerDateTimeFormat('en-us', false, { dateFormat: 'dmy_dash', timeFormat: 'seconds' })).toEqual('dd-MM-yyyy HH:mm');
    expect(pickerDateTimeFormat('de-de', true, { dateFormat: 'auto', timeFormat: 'minutes_12h' })).toEqual('dd.MM.yyyy hh:mm:ss a');
  });

  it('should keep the time of the language when only the date pattern is chosen', () => {
    expect(pickerDateTimeFormat('fr-fr', false, { dateFormat: 'mdy_slash', timeFormat: 'auto' })).toEqual('MM/dd/yyyy HH:mm');
    expect(pickerDateTimeFormat('en-us', false, { dateFormat: 'mdy_slash', timeFormat: 'auto' })).toEqual('MM/dd/yyyy hh:mm a');
  });

  it('should write ISO 8601 times on 24 hours', () => {
    expect(pickerDateTimeFormat('en-us', false, { dateFormat: 'iso', timeFormat: 'minutes_12h' })).toEqual('yyyy-MM-dd HH:mm');
    expect(pickerDateTimeFormat('en-us', true, { dateFormat: 'iso', timeFormat: 'auto' })).toEqual('yyyy-MM-dd HH:mm:ss');
    expect(pickerTimeFormat('en-us', false, { dateFormat: 'iso', timeFormat: 'auto' })).toEqual('HH:mm');
  });

  it('should write the chosen time format in a time field', () => {
    expect(pickerTimeFormat('fr-fr', false, { dateFormat: 'auto', timeFormat: 'minutes_12h' })).toEqual('hh:mm a');
    expect(pickerTimeFormat('en-us', true, { dateFormat: 'auto', timeFormat: 'seconds' })).toEqual('HH:mm:ss');
  });

  it('should write the chosen date pattern in a date field, never a time', () => {
    expect(pickerDateFormat({ dateFormat: 'dmy_dash', timeFormat: 'auto' })).toEqual('dd-MM-yyyy');
    expect(pickerDateFormat({ dateFormat: 'iso', timeFormat: 'minutes' })).toEqual('yyyy-MM-dd');
    // The date fields keep the pattern of their own language by default.
    expect(pickerDateFormat({ dateFormat: 'auto', timeFormat: 'minutes' })).toBeUndefined();
  });
});
