import React, { useState } from 'react';
import { MenuItem } from '@filigran/design-system';
import { DeleteOutlined, GroupOutlined } from '@mui/icons-material';
import { useFormatter } from '../../../../i18n';
import type { DataTableViewNode } from '../../model/dataTableViewTypes';
import { DESTRUCTIVE_COLOR, TAB_NAME_MAX_WIDTH } from './tabsConstants';

/**
 * A view of the menu of all the views: a click opens it, a view the user manages can be deleted from its row, with its trash (shown on
 * the row under the mouse or the keyboard) or with the Delete key. The trash is not an item of the menu: the events of its pointer
 * do not reach the row, which would open the view.
 */
const ViewMenuRow = ({ view, isActive, isShared: isViewShared, onOpen, onDelete }: {
  view: DataTableViewNode;
  /** The view that is open: the only one that is ticked (the tabs tell which other views are open). */
  isActive: boolean;
  isShared: boolean;
  onOpen: () => void;
  onDelete?: () => void;
}) => {
  const { t_i18n } = useFormatter();
  const [isShown, setIsShown] = useState(false);
  const keepInRow = (event: React.SyntheticEvent) => event.stopPropagation();
  return (
    <MenuItem
      selected={isActive}
      onSelect={onOpen}
      onMouseEnter={() => setIsShown(true)}
      onMouseLeave={() => setIsShown(false)}
      onFocus={() => setIsShown(true)}
      onBlur={() => setIsShown(false)}
      onKeyDown={(event) => {
        if (onDelete && event.key === 'Delete') {
          event.preventDefault();
          onDelete();
        }
      }}
    >
      <span style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 16 }}>
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
          <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', maxWidth: TAB_NAME_MAX_WIDTH }}>{view.name}</span>
          {isViewShared && <GroupOutlined fontSize="inherit" aria-label={t_i18n('Shared')} titleAccess={t_i18n('Shared')} />}
        </span>
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
          {onDelete && (
            <span
              role="button"
              tabIndex={-1}
              aria-label={t_i18n('Delete view')}
              title={t_i18n('Delete view')}
              onClick={(event) => {
                keepInRow(event);
                onDelete();
              }}
              onPointerDown={keepInRow}
              onPointerUp={keepInRow}
              onKeyDown={keepInRow}
              // Its place is kept when it is not shown, so that the names do not move
              style={{ display: 'inline-flex', color: DESTRUCTIVE_COLOR, opacity: isShown ? 1 : 0, transition: 'opacity 120ms' }}
            >
              <DeleteOutlined fontSize="small" />
            </span>
          )}
        </span>
      </span>
    </MenuItem>
  );
};

export default ViewMenuRow;
