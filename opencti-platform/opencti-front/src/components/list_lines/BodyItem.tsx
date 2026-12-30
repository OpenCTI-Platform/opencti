import React, { Children, HTMLAttributes, ReactNode } from 'react';
import { styled } from '@mui/material/styles';
import ListLineText from './ListLineText';
import { bodyItemStyle, selfClippedBodyItemStyle } from './listLineStyles';

const Cell = styled('div')(bodyItemStyle);

const TextCell = styled('div')({
  ...selfClippedBodyItemStyle,
  // The text gives up its width first, so that a chip or an icon next to it stays whole
  '& > *:not(.truncate)': {
    flexShrink: 0,
  },
});

const isText = (child: ReactNode): child is string | number => typeof child === 'string' || typeof child === 'number';

/**
 * A cell of a list line. The text placed directly in it is drawn by ListLineText: cut by the column,
 * it ends with an ellipsis and shows in full in a tooltip. Any other child (chip, icon...) is drawn as is.
 */
const BodyItem = ({ children, ...props }: HTMLAttributes<HTMLDivElement>) => {
  // JSX splits `{count} {unit}` into several children: consecutive texts are a single one
  const items = Children.toArray(children).reduce<ReactNode[]>((acc, child) => {
    const last = acc[acc.length - 1];
    if (isText(child) && isText(last)) {
      return [...acc.slice(0, -1), `${last}${child}`];
    }
    return [...acc, child];
  }, []);

  if (!items.some(isText)) {
    return <Cell {...props}>{children}</Cell>;
  }
  return (
    <TextCell {...props}>
      {items.map((item, index) => (isText(item) ? <ListLineText key={`text-${index}`} text={String(item)} /> : item))}
    </TextCell>
  );
};

export default BodyItem;
