import React, { ReactNode, useEffect, useRef, useState } from 'react';
import { Tooltip, TooltipContent, TooltipTrigger } from '@filigran/design-system';
import callbackResizeObserver from '../../utils/resizeObservers';
import { emptyFilled } from '../../utils/String';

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
    const measure = () => setIsCut(element.scrollWidth > element.clientWidth);
    measure();
    const observer = callbackResizeObserver(element, measure);
    return () => observer.disconnect();
  }, [text, children]);

  return (
    <Tooltip open={isCut && isOpen} onOpenChange={setIsOpen}>
      <TooltipTrigger asChild>
        <span
          ref={textRef}
          // A tab stop only when there is hidden text to read
          // eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex
          tabIndex={isCut ? 0 : undefined}
          // An ellipsis needs all the text on the line of this element: the blocks of a formatted text become inline
          className="block truncate rounded-sm [&_div]:inline [&_p]:inline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-offset-2 focus-visible:ring-offset-focus focus-visible:ring-filigran-brand-primary"
        >
          {children ?? emptyFilled(text)}
        </span>
      </TooltipTrigger>
      <TooltipContent className="break-words">{children ?? text}</TooltipContent>
    </Tooltip>
  );
};

export default ListLineText;
