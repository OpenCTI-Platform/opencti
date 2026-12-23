import type { MarkdownFieldLabels } from '@filigran/design-system';
import { useMemo } from 'react';
import { useFormatter } from '../i18n';

// Translated labels for the design system MarkdownField, which ships English
// defaults. Left out on purpose: `urlPlaceholder` ("url"), the same in every language.
const useMarkdownFieldLabels = (): Partial<MarkdownFieldLabels> => {
  const { t_i18n } = useFormatter();
  return useMemo(() => ({
    heading: t_i18n('Heading'),
    bold: t_i18n('Bold'),
    italic: t_i18n('Italic'),
    strikethrough: t_i18n('Strikethrough'),
    link: t_i18n('Link'),
    quote: t_i18n('Quote'),
    code: t_i18n('Code'),
    image: t_i18n('Add image'),
    list: t_i18n('Bullet list'),
    listOrdered: t_i18n('Numbered list'),
    listCheck: t_i18n('To do list'),
    askAi: t_i18n('Ask AI'),
    write: t_i18n('Write'),
    preview: t_i18n('Preview'),
    viewMode: t_i18n('Display mode'),
    more: t_i18n('More'),
    toolbar: t_i18n('Formatting'),
    addImages: t_i18n('Paste, drop, or click to add images'),
    dropImages: t_i18n('Release to upload images'),
    uploading: t_i18n('Uploading image'),
    limitWarning: t_i18n('You are approaching the character limit'),
    limitExceeded: t_i18n('You have exceeded the character limit'),
  }), [t_i18n]);
};

export default useMarkdownFieldLabels;
