import React from 'react';
import { MenuItem, MenuSeparator } from '@filigran/design-system';
import { CloseOutlined, ContentCopyOutlined, DeleteOutlined, EditOutlined, LinkOutlined, ShareOutlined, StarBorderOutlined, StarOutlined } from '@mui/icons-material';
import { useFormatter } from '../../../../i18n';
import { MESSAGING$ } from '../../../../../relay/environment';
import { DEFAULT_VIEW_ID } from '../../model/dataTableViewState';
import type { DataTableViewsController } from '../../state/useDataTableViewsController';
import { DESTRUCTIVE_COLOR } from './tabsConstants';

/** Actions on a view: rename it, share it, open it first, copy its link, then (below the separator) close its tab, delete it. */
const ViewActionItems = ({ views, viewId }: { views: DataTableViewsController; viewId: string }) => {
  const { t_i18n } = useFormatter();
  const view = views.views?.find(({ id }) => id === viewId);
  const isDefault = viewId === DEFAULT_VIEW_ID;
  const isMyDefault = isDefault ? !views.defaultViewId : views.defaultViewId === viewId;
  const canManage = views.canManage(view);
  const copyLink = () => {
    navigator.clipboard?.writeText(views.getViewLink(viewId))
      .then(() => MESSAGING$.notifySuccess(t_i18n('Link copied')))
      .catch(() => MESSAGING$.notifyError(t_i18n('The link could not be copied')));
  };

  return (
    <>
      {view && canManage && (
        <MenuItem startIcon={<EditOutlined fontSize="small" />} onSelect={() => views.startRename(viewId)}>{t_i18n('Rename')}</MenuItem>
      )}
      {view && canManage && views.canShare && (
        <MenuItem startIcon={<ShareOutlined fontSize="small" />} onSelect={() => views.openDialog({ type: 'share', viewId })}>
          {t_i18n('Share view')}
        </MenuItem>
      )}
      {!isMyDefault && (
        <MenuItem startIcon={<StarBorderOutlined fontSize="small" />} onSelect={() => views.setDefault(isDefault ? undefined : viewId)}>
          {t_i18n('Set as my default view')}
        </MenuItem>
      )}
      {isMyDefault && !isDefault && (
        <MenuItem startIcon={<StarOutlined fontSize="small" />} onSelect={() => views.setDefault(undefined)}>
          {t_i18n('Remove as my default view')}
        </MenuItem>
      )}
      {view && (
        <MenuItem startIcon={<ContentCopyOutlined fontSize="small" />} onSelect={() => views.duplicateView(viewId)}>
          {t_i18n('Duplicate view')}
        </MenuItem>
      )}
      {view && <MenuItem startIcon={<LinkOutlined fontSize="small" />} onSelect={copyLink}>{t_i18n('Copy link')}</MenuItem>}
      {view && (
        <>
          <MenuSeparator />
          <MenuItem startIcon={<CloseOutlined fontSize="small" />} onSelect={() => views.closeViewTab(viewId)}>{t_i18n('Close tab')}</MenuItem>
        </>
      )}
      {view && canManage && (
        <MenuItem
          // The color of the errors of the design system: a deletion cannot be undone
          style={{ color: DESTRUCTIVE_COLOR }}
          startIcon={<DeleteOutlined fontSize="small" style={{ color: DESTRUCTIVE_COLOR }} />}
          onSelect={() => views.openDialog({ type: 'delete', viewId })}
        >
          {t_i18n('Delete view')}
        </MenuItem>
      )}
    </>
  );
};

export default ViewActionItems;
