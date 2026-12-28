import React, { ReactNode, useEffect, useRef, useState } from 'react';
import { styled } from '@mui/material/styles';
import { Tooltip, TooltipContent, TooltipTrigger } from '@filigran/design-system';
import callbackResizeObserver from '../../utils/resizeObservers';
import { emptyFilled } from '../../utils/String';

// An ellipsis needs all the text on the line of this element: the blocks of a formatted text become inline.
// Otherwise each block cuts its own text, and this element cannot tell that something is hidden.
const OneLine = styled('span')({
  '&& div, && p': {
    display: 'inline',
    overflow: 'visible',
  },
  // MarkdownDisplay sets these two inline
  '&& .markdown': {
    overflowWrap: 'normal !important',
    wordBreak: 'normal !important',
  },
});

// In pixels: two equal widths can differ by this much once computed
const ROUNDING_ERROR = 0.01;

interface ListLineTextProps {
  text?: string | null;
  /** Formatted text (markdown), shown instead of `text` */
  children?: ReactNode;
}

/**
 * The text of a list cell, on one line. When its column cuts it, it ends with an ellipsis
 * and shows in full in a tooltip, on hover and on keyboard focus. An empty text shows as EMPTY_VALUE.
 */
const ListLineText = ({ text, children }: ListLineTextProps) => {
  const textRef = useRef<HTMLSpanElement>(null);
  const [isCut, setIsCut] = useState(false);
  const [isOpen, setIsOpen] = useState(false);

  // Columns are percentages: the same text is cut or not depending on the width of the window
  useEffect(() => {
    const element = textRef.current;
    if (!element) {
      return undefined;
    }
    const measure = () => {
      // Not scrollWidth and clientWidth: they are whole numbers, and the ellipsis shows on a cut of less than a pixel
      const range = document.createRange();
      range.selectNodeContents(element);
      setIsCut(range.getBoundingClientRect().width > element.getBoundingClientRect().width + ROUNDING_ERROR);
    };
    measure();
    const observer = callbackResizeObserver(element, measure);
    return () => observer.disconnect();
  }, [text, children]);

  return (
    <Tooltip open={isCut && isOpen} onOpenChange={setIsOpen}>
      <TooltipTrigger asChild>
        <OneLine
          ref={textRef}
          // A tab stop only when there is hidden text to read
          tabIndex={isCut ? 0 : undefined}
          className="block truncate rounded-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-offset-2 focus-visible:ring-offset-focus focus-visible:ring-filigran-brand-primary"
        >
          {children ?? emptyFilled(text)}
        </OneLine>
      </TooltipTrigger>
      <TooltipContent className="break-words">{children ?? text}</TooltipContent>
    </Tooltip>
  );
};

export default ListLineText;
