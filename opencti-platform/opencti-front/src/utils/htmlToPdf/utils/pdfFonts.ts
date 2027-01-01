import { APP_BASE_PATH } from '../../../relay/environment';
import { parseInertHtml } from './inertHtml';

const { protocol, hostname, port } = window.location;
const url = `${protocol}//${hostname}:${port || ''}`;

export const FONTS = {
  Roboto: {
    normal: `${url}${APP_BASE_PATH}/assets/static/Roboto-Regular.ttf`,
    bold: `${url}${APP_BASE_PATH}/assets/static/Roboto-Bold.ttf`,
    italics: `${url}${APP_BASE_PATH}/assets/static/Roboto-Italic.ttf`,
    bolditalics: `${url}${APP_BASE_PATH}/assets/static/Roboto-BoldItalic.ttf`,
  },
  Geologica: {
    normal: `${url}${APP_BASE_PATH}/assets/static/Geologica-Regular.ttf`,
    bold: `${url}${APP_BASE_PATH}/assets/static/Geologica-Bold.ttf`,
    italics: `${url}${APP_BASE_PATH}/assets/static/Geologica-Regular.ttf`,
    bolditalics: `${url}${APP_BASE_PATH}/assets/static/Geologica-Bold.ttf`,
  },
  IbmPlexSans: {
    normal: `${url}${APP_BASE_PATH}/assets/static/IBMPlexSans-Regular.ttf`,
    bold: `${url}${APP_BASE_PATH}/assets/static/IBMPlexSans-Bold.ttf`,
    italics: `${url}${APP_BASE_PATH}/assets/static/IBMPlexSans-RegularItalic.ttf`,
    bolditalics: `${url}${APP_BASE_PATH}/assets/static/IBMPlexSans-BoldItalic.ttf`,
  },
  NotoSansJp: {
    normal: `${url}${APP_BASE_PATH}/assets/static/NotoSansJP-Regular.ttf`,
    bold: `${url}${APP_BASE_PATH}/assets/static/NotoSansJP-Bold.ttf`,
    italics: `${url}${APP_BASE_PATH}/assets/static/NotoSansJP-Regular.ttf`,
    bolditalics: `${url}${APP_BASE_PATH}/assets/static/NotoSansJP-Bold.ttf`,
  },
  NotoSansKr: {
    normal: `${url}${APP_BASE_PATH}/assets/static/NotoSansKR-Regular.ttf`,
    bold: `${url}${APP_BASE_PATH}/assets/static/NotoSansKR-Bold.ttf`,
    italics: `${url}${APP_BASE_PATH}/assets/static/NotoSansKR-Regular.ttf`,
    bolditalics: `${url}${APP_BASE_PATH}/assets/static/NotoSansKR-Bold.ttf`,
  },
  // Arabic-script font whose Latin glyphs come from Roboto, so the IP addresses, hashes and
  // names that sit next to Arabic or Persian text keep rendering. It has no italic faces:
  // pdfmake throws on italic text when a style is missing, so map them to the upright ones.
  Vazirmatn: {
    normal: `${url}${APP_BASE_PATH}/assets/static/Vazirmatn-Regular.ttf`,
    bold: `${url}${APP_BASE_PATH}/assets/static/Vazirmatn-Bold.ttf`,
    italics: `${url}${APP_BASE_PATH}/assets/static/Vazirmatn-Regular.ttf`,
    bolditalics: `${url}${APP_BASE_PATH}/assets/static/Vazirmatn-Bold.ttf`,
  },
};

const isJapanese = (htmlData: string) => /[\u3000-\u303F\u3040-\u309F\u30A0-\u30FF\uFF00-\uFFEF\u4E00-\u9FAF\u3400-\u4DBF]/.test(htmlData);
const isKorean = (htmlData: string) => /[\u1100-\u11FF\u3130-\u318F\uAC00-\uD7AF]/.test(htmlData);
// Script_Extensions includes Arabic marks and presentation forms, but excludes U+FEFF.
const arabicScript = /\p{Script_Extensions=Arabic}/u;
const arabicRuns = /[\p{Script_Extensions=Arabic}\u200C\u200D]+/gu;
const cyrillicScript = /\p{Script=Cyrillic}/u;

export const detectLanguage = (htmlData: string) => {
  if (isJapanese(htmlData)) return 'NotoSansJp';
  if (isKorean(htmlData)) return 'NotoSansKr';
  if (arabicScript.test(htmlData) && !cyrillicScript.test(htmlData)) return 'Vazirmatn';
  return 'Roboto';
};

/** Keep the default font for surrounding text and apply Vazirmatn to complete Arabic runs. */
export const setArabicFontRuns = (html: string, defaultFont: string) => {
  if (defaultFont === 'Vazirmatn' || !arabicScript.test(html)) return html;

  const container = parseInertHtml(html);
  const doc = container.ownerDocument;
  const walker = doc.createTreeWalker(container, NodeFilter.SHOW_TEXT);
  const textNodes: Text[] = [];
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    if (!node.parentElement?.closest('script, style, textarea') && arabicScript.test(node.textContent ?? '')) {
      textNodes.push(node as Text);
    }
  }
  for (const node of textNodes) {
    const fragment = doc.createDocumentFragment();
    let offset = 0;
    for (const match of node.data.matchAll(arabicRuns)) {
      if (!arabicScript.test(match[0])) continue;
      fragment.append(node.data.slice(offset, match.index));
      const run = doc.createElement('span');
      run.setAttribute('data-pdfmake', JSON.stringify({ font: 'Vazirmatn' }));
      run.textContent = match[0];
      fragment.append(run);
      offset = match.index + match[0].length;
    }
    fragment.append(node.data.slice(offset));
    node.replaceWith(fragment);
  }
  return container.innerHTML;
};
