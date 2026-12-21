import { describe, expect, it, vi } from 'vitest';
import { detectLanguage, FONTS, setArabicFontRuns } from './pdfFonts';

vi.mock('../../../relay/environment', () => ({ APP_BASE_PATH: '' }));

describe('Utils: detectLanguage', () => {
  it.each([
    ['Arabic', '<p>تقرير عن مجموعة التهديدات المتقدمة</p>'],
    ['Persian', '<p>گزارش تهدید پیشرفته</p>'],
    ['Urdu', '<p>رپورٹ کے مطابق</p>'],
    ['Arabic presentation forms', '<p>ﺳﻠﻤ</p>'],
    ['Arabic mixed with Latin indicators', '<td>عنوان IP</td><td>10.0.0.1</td>'],
  ])('picks a font with Arabic-script glyphs for %s text', (_, html) => {
    expect(detectLanguage(html)).toBe('Vazirmatn');
  });

  it('keeps Roboto for Latin-only content', () => {
    expect(detectLanguage('<p>APT28 used 10.0.0.1 and example.com</p>')).toBe('Roboto');
  });

  it('ignores a byte order mark in Cyrillic content', () => {
    expect(detectLanguage('<p>\uFEFFОтчёт APT28</p>')).toBe('Roboto');
  });

  it('keeps the CJK fonts for Japanese and Korean content', () => {
    expect(detectLanguage('<p>報告書</p>')).toBe('NotoSansJp');
    expect(detectLanguage('<p>보고서</p>')).toBe('NotoSansKr');
  });
});

describe('Utils: FONTS', () => {
  it('defines every style for the Arabic-script font, since pdfmake throws on a missing one', () => {
    expect(Object.keys(FONTS.Vazirmatn).sort()).toEqual(['bold', 'bolditalics', 'italics', 'normal']);
  });
});

describe('PDF fonts for Japanese and Korean content', () => {
  it.each(['こんにちは', '안녕하세요'])('provides fallback faces for italic text in %s', (text) => {
    const font = FONTS[detectLanguage(text)];
    expect(font.italics).toBe(font.normal);
    expect(font.bolditalics).toBe(font.bold);
  });
});

describe('Utils: setArabicFontRuns', () => {
  it('preserves Cyrillic and existing markup in mixed Arabic and Cyrillic content', () => {
    const html = '<td><strong>تَقْرِير APT28 (ФСБ)</strong></td>';
    const table = '<table><tbody><tr>' + html + '</tr></tbody></table>';
    expect(detectLanguage(table)).toBe('Roboto');
    const rendered = setArabicFontRuns(table, 'Roboto');
    const container = document.createElement('div');
    container.innerHTML = rendered;
    expect(container.querySelector('td > strong')?.textContent).toBe('تَقْرِير APT28 (ФСБ)');
    expect(container.querySelector('strong > span')?.textContent).toBe('تَقْرِير');
    expect(container.querySelector('strong > span')?.getAttribute('data-pdfmake')).toBe('{"font":"Vazirmatn"}');
    expect(container.querySelector('strong')?.lastChild?.textContent).toBe(' APT28 (ФСБ)');
  });

  it('keeps Persian joiners in a single font run beside CJK text', () => {
    const html = '<p>報告 می‌شود</p>';
    const container = document.createElement('div');
    container.innerHTML = setArabicFontRuns(html, detectLanguage(html));
    expect(container.querySelector('p > span')?.textContent).toBe('می‌شود');
  });
});
