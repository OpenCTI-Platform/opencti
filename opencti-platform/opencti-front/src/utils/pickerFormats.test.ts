import { describe, expect, it } from 'vitest';
import { pickerDateTimeFormat, pickerTimeFormat } from './pickerFormats';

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
});
