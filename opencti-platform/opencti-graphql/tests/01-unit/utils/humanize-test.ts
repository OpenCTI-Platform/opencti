import { describe, expect, it } from 'vitest';
import { DefaultFormating, type Formating, historyDatePattern, humanizeDate } from '../../../src/utils/humanize';

const value = '2026-10-12T15:26:00.081Z';
const paris: Formating = { ...DefaultFormating, tz: 'Europe/Paris', locale: 'en' };
const humanize = (date_format?: string, time_format?: string) => humanizeDate(value, { ...paris, date_format, time_format } as Formating);

describe('Humanize utilities: humanizeDate', () => {
  it('should write the history date as today without a date or time format', () => {
    expect(humanizeDate(value, paris)).toEqual('October 12 2026, 5:26:00 PM');
    expect(humanize('auto', 'auto')).toEqual('October 12 2026, 5:26:00 PM');
  });

  it('should read a time format "none" as auto', () => {
    expect(humanize('auto', 'none')).toEqual('October 12 2026, 5:26:00 PM');
  });

  it('should read an unknown format as auto', () => {
    expect(humanize('DD/MM/YYYY', 'hours')).toEqual('October 12 2026, 5:26:00 PM');
  });

  it('should write the chosen date and time formats', () => {
    expect(humanize('dmy_slash', 'minutes')).toEqual('12/10/2026 17:26');
    expect(humanize('dmy_dot', 'seconds')).toEqual('12.10.2026 17:26:00');
    expect(humanize('mdy_slash', 'minutes_12h')).toEqual('10/12/2026 5:26 PM');
    expect(humanize('mdy_slash', 'seconds_12h')).toEqual('10/12/2026 5:26:00 PM');
    expect(humanize('auto', 'minutes')).toEqual('October 12 2026, 17:26');
  });

  it('should write an auto time on the clock of the language once a date format is chosen', () => {
    // Intl may put a narrow no-break space before the meridiem: it is compared as a space.
    expect(humanize('dmy_dash', 'auto').replace(/\s/g, ' ')).toEqual('12-10-2026 5:26:00 PM');
    const french = humanizeDate(value, { ...paris, locale: 'fr', date_format: 'dmy_slash', time_format: 'auto' } as Formating);
    expect(french).toEqual('12/10/2026 17:26:00');
    const german = humanizeDate(value, { ...paris, locale: 'de', date_format: 'dmy_dot', time_format: 'auto' } as Formating);
    expect(german).toEqual('12.10.2026 17:26:00');
    // Korean writes 12-hour times with the meridiem before the time.
    const korean = humanizeDate(value, { ...paris, locale: 'ko', date_format: 'dmy_slash', time_format: 'auto' } as Formating);
    expect(korean.replace(/\s/g, ' ')).toEqual('12/10/2026 오후 5:26:00');
  });

  it('should keep today\'s 12-hour time in every language without a date format', () => {
    const french = humanizeDate(value, { ...paris, locale: 'fr', date_format: 'auto', time_format: 'auto' } as Formating);
    expect(french).toEqual('octobre 12 2026, 5:26:00 PM');
  });

  it('should write ISO 8601 times on 24 hours with the offset', () => {
    expect(humanize('iso', 'auto')).toEqual('2026-10-12 17:26:00+02:00');
    expect(humanize('iso', 'minutes')).toEqual('2026-10-12 17:26+02:00');
    expect(humanize('iso', 'seconds_12h')).toEqual('2026-10-12 17:26:00+02:00');
    expect(humanize('iso', 'minutes_12h')).toEqual('2026-10-12 17:26+02:00');
  });

  it('should write morning times with two digits on 24 hours', () => {
    const morning = humanizeDate('2026-10-12T07:05:00.000Z', { ...paris, date_format: 'dmy_slash', time_format: 'minutes' } as Formating);
    expect(morning).toEqual('12/10/2026 09:05');
  });
});

describe('Humanize utilities: historyDatePattern', () => {
  it('should give today\'s pattern without a date or time format', () => {
    expect(historyDatePattern()).toEqual('MMMM dd yyyy, h:mm:ss a');
  });

  it('should give the localized time of the language with a date format and an auto time', () => {
    expect(historyDatePattern('dmy_slash', 'auto')).toEqual('dd/MM/yyyy tt');
  });
});
