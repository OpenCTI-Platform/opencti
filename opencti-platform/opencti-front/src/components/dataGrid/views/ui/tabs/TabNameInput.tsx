import React, { useEffect, useRef, useState } from 'react';
import { useTheme } from '@mui/material/styles';
import type { Theme } from '../../../../Theme';
import { useFormatter } from '../../../../i18n';
import { VIEW_NAME_MAX_LENGTH } from '../../model/dataTableViewsUtils';
import { TAB_MIN_WIDTH } from './tabsConstants';

/**
 * The name of a view, typed in its tab: Enter keeps it, Escape or an empty name leaves the view as it is.
 * A compact input of the height of a tab (the field of the design system has a label and a helper row, which would
 * make the row of the tabs taller).
 */
export const TabNameInput = ({ initialName, onCommit }: { initialName: string; onCommit: (name: string) => void }) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  const [value, setValue] = useState(initialName);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const isDone = useRef(false);
  useEffect(() => {
    inputRef.current?.focus();
    inputRef.current?.select();
  }, []);
  const done = (name: string) => {
    if (isDone.current) return;
    isDone.current = true;
    onCommit(name);
  };
  return (
    <input
      ref={inputRef}
      aria-label={t_i18n('View name')}
      value={value}
      maxLength={VIEW_NAME_MAX_LENGTH}
      onChange={(event) => setValue(event.target.value)}
      onKeyDown={(event) => {
        if (event.key === 'Enter') done(value);
        if (event.key === 'Escape') done(initialName);
      }}
      onBlur={() => done(value)}
      style={{
        flex: '0 1 200px',
        minWidth: TAB_MIN_WIDTH,
        alignSelf: 'center',
        boxSizing: 'border-box',
        width: 200,
        height: 28,
        padding: theme.spacing(0, 1),
        font: 'inherit',
        color: theme.palette.text.primary,
        background: theme.palette.background.paper,
        border: `1px solid ${theme.palette.primary.main}`,
        borderRadius: theme.shape.borderRadius,
        outline: 'none',
      }}
    />
  );
};

export default TabNameInput;
