import { describe, expect, it } from 'vitest';
import { detectLanguage, FONTS } from './pdfFonts';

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
