import React from 'react';
import { MenuLabel } from '@filigran/design-system';
import { useFormatter } from '../../../../i18n';
import useAuth from '../../../../../utils/hooks/useAuth';
import { buildViewOptions } from '../../model/dataTableViewsUtils';
import type { DataTableViewNode } from '../../model/dataTableViewTypes';
import type { DataTableViewsController } from '../../state/useDataTableViewsController';
import DataTableSavedFiltersMenuItems, { type SavedFilterNode } from '../DataTableSavedFiltersMenuItems';
import ViewMenuRow from './ViewMenuRow';
import { isShared } from './tabsConstants';

/**
 * All the views of the list: the ones of the user and the ones shared with the user (shown with the icon of the shared views, as
 * in the tabs), then the saved filters of the list. The view that is open is ticked. A view whose tab was closed is found here,
 * and opens as a tab again.
 */
const DataTableViewsMenu = ({ views, savedFilters, onDelete }: {
  views: DataTableViewsController;
  savedFilters: SavedFilterNode[];
  onDelete: (viewId: string) => void;
}) => {
  const { t_i18n } = useFormatter();
  const { me } = useAuth();
  const { mine, shared } = buildViewOptions(views.views ?? [], me.id);
  const renderView = (view: DataTableViewNode) => (
    <ViewMenuRow
      key={view.id}
      view={view}
      isActive={view.id === views.activeViewId}
      isShared={isShared(view, me.id)}
      onOpen={() => views.openView(view.id)}
      onDelete={views.canManage(view) ? () => onDelete(view.id) : undefined}
    />
  );
  return (
    <>
      {/* The views of the user come first, without a title: the ones shared with the user are under theirs */}
      {mine.map(renderView)}
      {shared.length > 0 && <MenuLabel>{t_i18n('Shared with me')}</MenuLabel>}
      {shared.map(renderView)}
      <DataTableSavedFiltersMenuItems savedFilters={savedFilters} />
    </>
  );
};

export default DataTableViewsMenu;
