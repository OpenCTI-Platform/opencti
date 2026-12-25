import { renderToString } from 'react-dom/server';
import { compiler } from 'markdown-to-jsx';
import htmlToPdfmake from 'html-to-pdfmake';
import pdfMake from 'pdfmake/build/pdfmake';
import { Content, TDocumentDefinitions } from 'pdfmake/interfaces';
import { FintelDesign } from '@components/common/form/FintelDesignField';
import { APP_BASE_PATH } from '../../relay/environment';
import { capitalizeWords } from '../String';
import logoWhite from '../../static/images/logo_text_white.png';
import { getBase64ImageFromURL, isImageFromUrlSvg } from '../Image';
import { FONTS, detectLanguage } from './utils/pdfFonts';
import determineOrientation from './utils/pdfOrientation';
import setImagesWidth from './utils/pdfImageWidth';
import setTableFullWidth, { defaultTableLayout, getMaxTableColumnCount, VERY_WIDE_TABLE_COLUMN_THRESHOLD, WIDE_TABLE_COLUMN_THRESHOLD } from './utils/pdfTableWidth';
import addPageBreaks, { pdfPageBreaks } from './utils/pdfPageBreaks';
import removeUnnecessaryHtml from './utils/pdfUnnecessarytHtml';
import normalizeLineHeights from './utils/pdfLineHeight';
import pdfBackground from './utils/pdfBackground';
import pdfHeader from './utils/pdfHeader';
import pdfFooter from './utils/pdfFooter';
import { DARK, DARK_BLUE, GREY, WHITE } from './utils/constants';
import { dateFormat } from '../Time';
import { ensurePdfKitSupportedImages, removeImageNodes } from './utils/pdfImages';

type PdfPageSize = 'A4' | 'A3';
type PdfPageOrientation = 'portrait' | 'landscape';

const PDF_PAGE_DIMENSIONS: Record<PdfPageSize, { width: number; height: number }> = {
  A4: { width: 595.28, height: 841.89 },
  A3: { width: 841.89, height: 1190.55 },
};

export const resolvePdfPageGeometry = (
  pageSize: PdfPageSize,
  pageOrientation: PdfPageOrientation,
) => {
  const dimensions = PDF_PAGE_DIMENSIONS[pageSize];
  const pageWidth = pageOrientation === 'landscape' ? dimensions.height : dimensions.width;
  const pageHeight = pageOrientation === 'landscape' ? dimensions.width : dimensions.height;
  const backPageLogoMarginTop = Math.max(120, Math.round((pageHeight - 133) / 2));
  return { pageWidth, pageHeight, backPageLogoMarginTop };
};

/**
 * NOT MEANT FOR EXPORT
 *
 * Generate a PDF that can be downloaded.
 *
 * @param pdfMakeObject Definition of the PDF to generate.
 * @param checkOrientation True if check content to determine PDF orientation.
 * @returns PDF ready to be downloaded.
 */
/**
 * NOT MEANT FOR EXPORT
 *
 * Convert the images of a pdfmake definition to formats pdfkit can embed,
 * and drop the image nodes whose image cannot be used, so one bad image
 * does not make the whole export fail.
 */
const withPdfKitSupportedImages = async (
  images: TDocumentDefinitions['images'],
  content: Content,
) => {
  const { images: supportedImages, skipped } = await ensurePdfKitSupportedImages(images);
  return { images: supportedImages, content: removeImageNodes(content, skipped) };
};

const generatePdf = (
  pdfMakeObject: TDocumentDefinitions,
  checkOrientation = false,
) => {
  const docDefinition = { ...pdfMakeObject };
  if (checkOrientation) {
    docDefinition.pageOrientation = determineOrientation();
  }
  pdfMake.setTableLayouts(defaultTableLayout);
  pdfMake.setFonts(FONTS);
  return pdfMake.createPdf(docDefinition);
};

/**
 * Transform html file into a PDF that can be downloaded.
 *
 * @param fileName name of the file to transform.
 * @param content The content of the file.
 * @returns PDF object ready to be downloaded.
 */
export const htmlToPdf = async (
  fileName: string,
  content: string,
) => {
  let htmlData = removeUnnecessaryHtml(content);
  htmlData = setImagesWidth(htmlData);

  // Improve render for markdown files.
  if (fileName && fileName.endsWith('.md')) {
    htmlData = renderToString(compiler(htmlData, { wrapper: null }));
  }
  htmlData = setTableFullWidth(htmlData);
  htmlData = normalizeLineHeights(htmlData);

  // Detect CJK characters and pick a font that has CJK glyphs.
  // Roboto (the pdfmake default) has no CJK glyphs, so Japanese/Korean text
  // would otherwise be garbled in the exported PDF. See issue #15624.
  const selectedFont = detectLanguage(htmlData);

  // Transform html string into a JS object that lib pdfmake can understand.
  const pdfMakeObject = htmlToPdfmake(htmlData, {
    imagesByReference: true,
    ignoreStyles: ['font-family'], // Ignoring fonts to force Roboto later.
    defaultStyles: {
      th: { bold: true, fillColor: '', font: selectedFont },
      td: { font: selectedFont },
    },
  }) as unknown as TDocumentDefinitions; // Because wrong type when using imagesByReference: true.

  const { images, content: pdfContent } = await withPdfKitSupportedImages(
    normalizePdfMakeImageReferences(pdfMakeObject.images, resolvedEntityBaseUrl),
    pdfMakeObject.content,
  );
  pdfMakeObject.images = images;
  pdfMakeObject.content = pdfContent;

  pdfMakeObject.defaultStyle = {
    ...(pdfMakeObject.defaultStyle ?? {}),
    font: selectedFont,
  };

  return generatePdf(pdfMakeObject, false);
};
/**
 * Part to handle the embedded images of a file
 */
const normalizeEntityBaseUrl = (url: string) =>
  url
    .replace(/\/content\/?$/, '')
    .replace(/\/$/, '');

const entityBaseUrl = `${window.location.origin}${window.location.pathname}`.replace(/\/$/, '');
const resolvedEntityBaseUrl = normalizeEntityBaseUrl(entityBaseUrl);

const resolvePdfImageUrl = (rawUrl: string, baseUrl: string) => {
  if (/^https?:\/\//i.test(rawUrl) || rawUrl.startsWith('data:')) return rawUrl;
  if (rawUrl.startsWith('//')) return `${window.location.protocol}${rawUrl}`;
  if (rawUrl.startsWith('/')) return `${window.location.origin}${rawUrl}`;
  if (rawUrl.startsWith('storage/')) return `${window.location.origin}/${rawUrl}`;
  if (APP_BASE_PATH && rawUrl.startsWith(APP_BASE_PATH)) {
    return `${window.location.origin}${rawUrl}`;
  }
  return `${baseUrl}/${rawUrl.replace(/^\/+/, '')}`;
};

// The images of a document, as pdfmake types them. The helpers below return the same type as their input,
// because the values can be any of its members (binary content included), not only strings or image definitions.
type PdfMakeImages = NonNullable<TDocumentDefinitions['images']>;

const normalizePdfMakeImageReferences = (
  images: TDocumentDefinitions['images'],
  baseUrl: string,
): PdfMakeImages => {
  if (!images) return {};

  return Object.fromEntries(
    Object.entries(images).map(([key, value]) => {
      const strValue = typeof value === 'string' ? value : null;
      if (!strValue || strValue.startsWith('embedded/')) return [key, value] as const;
      return [key, resolvePdfImageUrl(strValue, baseUrl)] as const;
    }),
  );
};

// The markdown upload stores the file name already percent-encoded: normalize it before
// encoding it for the URL, otherwise the server receives a double-encoded name.
const encodeEmbeddedFileName = (fileName: string): string => {
  try {
    return encodeURIComponent(decodeURIComponent(fileName));
  } catch {
    return encodeURIComponent(fileName);
  }
};

export const resolvePdfMakeEmbeddedImages = async (
  images: TDocumentDefinitions['images'],
  resolvedEntityBaseUrl: string,
): Promise<PdfMakeImages> => {
  if (!images) return {};

  const entries = await Promise.all(
    Object.entries(images).map(async ([key, value]) => {
      const strValue = typeof value === 'string' ? value : null;
      if (!strValue?.startsWith('embedded/')) return [key, value] as const;

      const fileName = strValue.slice('embedded/'.length);
      const url = `${resolvedEntityBaseUrl}/embedded/${encodeEmbeddedFileName(fileName)}`;

      try {
        const img = await getBase64ImageFromURL(url);
        const resolved = img.startsWith('data:') ? img : `data:image/png;base64,${img}`;
        return [key, resolved] as const;
      } catch {
        // Keep the URL: the format check before rendering decides whether the image can be used.
        return [key, url] as const;
      }
    }),
  );

  return Object.fromEntries(entries);
};

/**
 * Transform html file into a PDF that can be downloaded.
 * /!\ Used for outcome templates reports.
 *
 * @param reportName Name the report outcome should have.
 * @param content HTML content.
 * @param templateName Name of the template used for PDF generation.
 * @param markingNames Markings of the outcome report.
 * @param fintelDesign Design of the template, optionally enriched with page options
 * @returns PDF object ready to be downloaded.
 */
export const htmlToPdfReport = async (
  reportName: string,
  content: string,
  templateName: string,
  markingNames: string[],
  fintelDesign?: FintelDesign | null | undefined,
  pageOptions?: {
    includeCoverPage?: boolean;
    includeBackPage?: boolean;
  },
) => {
  const formattedTemplateName = capitalizeWords(templateName);
  let logo;
  let isLogoSvg = false;

  if (fintelDesign?.file_id) {
    const url = `${APP_BASE_PATH}/storage/view/${encodeURIComponent(
      fintelDesign?.file_id,
    )}`;
    const { isSvg, content: svgContent } = await isImageFromUrlSvg(url);
    isLogoSvg = isSvg;
    if (!isLogoSvg) logo = await getBase64ImageFromURL(url);
    else logo = svgContent;
  }

  if (!logo) {
    logo = await getBase64ImageFromURL(logoWhite);
  }

  let htmlData = removeUnnecessaryHtml(content);
  htmlData = setImagesWidth(htmlData);
  const maxTableColumnCount = getMaxTableColumnCount(htmlData);
  const containsWideTable = maxTableColumnCount >= WIDE_TABLE_COLUMN_THRESHOLD;
  const containsVeryWideTable = maxTableColumnCount >= VERY_WIDE_TABLE_COLUMN_THRESHOLD;
  const pageSize: PdfPageSize = containsVeryWideTable ? 'A3' : 'A4';
  const pageOrientation: PdfPageOrientation = containsWideTable ? 'landscape' : 'portrait';
  const { pageWidth, pageHeight, backPageLogoMarginTop } = resolvePdfPageGeometry(pageSize, pageOrientation);
  const pageMargins: [number, number] = containsVeryWideTable ? [8, 20] : containsWideTable ? [10, 20] : [20, 30];
  htmlData = setTableFullWidth(htmlData, pageWidth - 2 * pageMargins[0]);
  htmlData = addPageBreaks(htmlData);
  htmlData = normalizeLineHeights(htmlData);

  const selectedFont = detectLanguage(htmlData);

  // Transform html string into a JS object that lib pdfmake can understand.
  const pdfMakeObject = htmlToPdfmake(htmlData, {
    removeExtraBlanks: true,
    imagesByReference: true,
    ignoreStyles: ['font-family'], // Ignoring fonts to force Roboto later.
    defaultStyles: {
      h1: { margin: [0, 20, 0, 10], color: DARK, fontSize: 32 },
      h2: { margin: [0, 20, 0, 10], color: DARK, fontSize: 28 },
      h3: { margin: [0, 20, 0, 10], color: DARK, fontSize: 24 },
      th: { bold: true, fillColor: '', font: selectedFont },
      td: { font: selectedFont },
    },
  }) as unknown as TDocumentDefinitions; // Because wrong type when using imagesByReference: true.

  const resolvedImages = entityBaseUrl && pdfMakeObject.images
    ? await resolvePdfMakeEmbeddedImages(
        pdfMakeObject.images,
        resolvedEntityBaseUrl,
      )
    : pdfMakeObject.images;

  const { images: normalizedImages, content: reportContent } = await withPdfKitSupportedImages(
    normalizePdfMakeImageReferences(resolvedImages, resolvedEntityBaseUrl),
    pdfMakeObject.content,
  );

  const linearGradiant = [
    fintelDesign?.gradiantFromColor || DARK,
    fintelDesign?.gradiantToColor || DARK_BLUE,
  ];
  const textColor = fintelDesign?.textColor || WHITE;
  const includeCoverPage = pageOptions?.includeCoverPage ?? true;
  const includeBackPage = pageOptions?.includeBackPage ?? true;

  const coverPage: Content[] = [
    {
      columns: [
        isLogoSvg
          ? { svg: logo, width: 133 }
          : { image: logo, width: 133 },
        {
          text: dateFormat(new Date()) ?? '',
          alignment: 'right',
          style: ['colorWhite'],
        },
      ],
    },
    {
      text: reportName,
      style: ['colorWhite', selectedFont, 'textXl'],
      marginTop: 200,
    },
    {
      text: formattedTemplateName,
      style: ['colorWhite', 'textMd'],
      marginTop: 10,
      pageBreak: 'after',
    },
  ];

  const backPage: Content[] = [
    {
      pageBreak: 'before',
      absolutePosition: { x: 0, y: 0 },
      canvas: [{
        type: 'rect',
        x: 0,
        y: 0,
        w: pageWidth,
        h: pageHeight,
        linearGradient: linearGradiant,
      }],
    },
    ...(isLogoSvg
      ? [{ svg: logo, width: 133, alignment: 'center' as const, margin: [0, backPageLogoMarginTop, 0, 0] as [number, number, number, number] }]
      : [{ image: logo, width: 133, alignment: 'center' as const, margin: [0, backPageLogoMarginTop, 0, 0] as [number, number, number, number] }]
    ),
  ];

  const docDefinition: TDocumentDefinitions = {
    pageMargins,
    pageSize,
    pageOrientation,
    styles: {
      colorWhite: { color: textColor },
      colorLight: { color: GREY },
      textMd: { fontSize: 14 },
      textXl: { fontSize: 40 },
      fontGeo: { font: 'Geologica' },
    },
    defaultStyle: {
      font: selectedFont,
      fontSize: 12,
    },
    ...pdfMakeObject,
    images: normalizedImages,
    content: [
      ...(includeCoverPage ? coverPage : []),
      {
        stack: reportContent as Content[],
      },
      ...(includeBackPage ? backPage : []),
    ] as Content[],
    background: pdfBackground(linearGradiant, { hasCoverPage: includeCoverPage }),
    header: pdfHeader(linearGradiant, { hasCoverPage: includeCoverPage, hasBackPage: includeBackPage }),
    footer: pdfFooter(markingNames, { hasCoverPage: includeCoverPage, hasBackPage: includeBackPage }),
    pageBreakBefore: pdfPageBreaks,
  };

  return generatePdf(docDefinition, false);
};
