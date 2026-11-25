import React, { Suspense, useState } from 'react';
import { graphql, PreloadedQuery, usePreloadedQuery } from 'react-relay';
import Box from '@mui/material/Box';
import { useTheme } from '@mui/material/styles';
import { DeleteOutlined, EditOutlined } from '@mui/icons-material';
import { Select, SelectContent, SelectItem, SelectSeparator, SelectTrigger, SelectValue, Text } from '@filigran/design-system';
import Button from '@common/button/Button';
import IconButton from '@common/button/IconButton';
import type { Theme } from '../../Theme';
import { useFormatter } from '../../i18n';
import useAuth from '../../../utils/hooks/useAuth';
import useGranted, { KNOWLEDGE_KNSHAREDATATABLEVIEWS } from '../../../utils/hooks/useGranted';
import { useQueryLoadingWithLoadQuery } from '../../../utils/hooks/useQueryLoading';
import getSavedFilterScopeFilter from '../../saved_filters/getSavedFilterScopeFilter';
import { useDataTableContext } from '../components/DataTableContext';
import useDataTableViewActions from './useDataTableViewActions';
import DataTableViewDialog, { type DataTableViewDialogValues } from './DataTableViewDialog';
import DataTableViewDeleteDialog from './DataTableViewDeleteDialog';
import { buildViewOptions, canManageView, type ColumnSelection, getSavableSort, isViewModified, type ListSort } from './dataTableViewsUtils';
import type { DataTableViewsSectionQuery, DataTableViewsSectionQuery$variables } from './__generated__/DataTableViewsSectionQuery.graphql';

const dataTableViewsQuery = graphql`
  query DataTableViewsSectionQuery($filters: FilterGroup) {
    dataTableViews(first: 100, filters: $filters) @connection(key: "DataTableViews_dataTableViews") {
      edges {
        node {
          id
          name
          scope
          columns
          order_by
          order_mode
          creator_id
          currentUserAccessRight
          authorizedMembers {
            id
            name
            entity_type
            access_right
            member_id
            groups_restriction {
              id
              name
            }
          }
        }
      }
    }
  }
`;

const DEFAULT_VIEW = 'default';

export type DataTableViewNode = NonNullable<NonNullable<NonNullable<DataTableViewsSectionQuery['response']['dataTableViews']>['edges']>[number]>['node'];

type DataTableViewsSectionProps = {
  /** The view the panel shows, if any. */
  selectedViewId?: string;
  /** The columns currently chosen in the panel, not applied yet. */
  draft: ColumnSelection[];
  /** The sort the list will have once applied. */
  draftSort?: ListSort;
  /** A view (or the default one, undefined) is chosen: its columns are loaded in the panel. */
  onSelect: (view: DataTableViewNode | undefined) => void;
  /** A view has been created or updated with the columns of the panel: they can be applied. */
  onSaved: (viewId: string) => void;
  /** A view has been deleted. */
  onDeleted: (viewId: string) => void;
};

type DataTableViewsControlsProps = DataTableViewsSectionProps & {
  queryRef: PreloadedQuery<DataTableViewsSectionQuery>;
};

const DataTableViewsControls = ({ queryRef, selectedViewId, draft, draftSort, onSelect, onSaved, onDeleted }: DataTableViewsControlsProps) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  const { me } = useAuth();
  const canShare = useGranted([KNOWLEDGE_KNSHAREDATATABLEVIEWS]);
  const {
    columnsCatalog,
    defaultColumnIds,
    lockedColumnId,
    getColumnsConfig,
    useDataTablePaginationLocalStorage: { localStorageKey },
  } = useDataTableContext();
  const { dataTableViews } = usePreloadedQuery(dataTableViewsQuery, queryRef);
  const { addView, updateView, editView, deleteView, isSaving, isDeleting } = useDataTableViewActions(localStorageKey);
  const [isCreateOpen, setIsCreateOpen] = useState(false);
  const [isEditOpen, setIsEditOpen] = useState(false);
  const [isDeleteOpen, setIsDeleteOpen] = useState(false);

  const views = (dataTableViews?.edges ?? []).map(({ node }) => node);
  const { mine, shared } = buildViewOptions(views, me.id);
  const selectedView = views.find(({ id }) => id === selectedViewId);

  const selectionOptions = { catalogIds: Object.keys(columnsCatalog), defaultColumnIds, lockedColumnId };
  const isModified = !!selectedView && isViewModified(selectedView, draft, selectionOptions, draftSort);
  const canManage = !!selectedView && canManageView(selectedView, me.id, canShare);

  // What a view saves: the columns of the panel (with the hidden default ones, so that they stay hidden) and the sort.
  const getContent = () => {
    const sort = getSavableSort(draftSort, (columnId) => !!columnsCatalog[columnId]?.isSortable);
    return {
      columns: JSON.stringify(getColumnsConfig(draft.filter(({ id, visible }) => visible || defaultColumnIds.includes(id)))),
      order_by: sort?.sortBy,
      order_mode: sort ? (sort.orderAsc ? 'asc' : 'desc') : undefined,
    };
  };

  const getOwnerName = (view: DataTableViewNode) => view.authorizedMembers?.find((member) => member.member_id === view.creator_id)?.name;

  const handleCreate = ({ name, authorizedMembers }: DataTableViewDialogValues) => {
    addView(name, getContent(), authorizedMembers, (view) => {
      setIsCreateOpen(false);
      onSaved(view.id);
    });
  };
  // Rename and sharing do not touch the columns: the panel stays as it is.
  const handleEdit = ({ name, authorizedMembers }: DataTableViewDialogValues) => {
    if (!selectedView) return;
    const renamed = name !== selectedView.name ? name : undefined;
    if (!renamed && !authorizedMembers) {
      setIsEditOpen(false);
      return;
    }
    editView(selectedView.id, { name: renamed, authorizedMembers }, () => setIsEditOpen(false));
  };
  const handleUpdate = () => {
    if (selectedView) updateView(selectedView.id, getContent(), () => onSaved(selectedView.id));
  };
  const handleDelete = () => {
    if (!selectedView) return;
    deleteView(selectedView.id, () => {
      setIsDeleteOpen(false);
      onDeleted(selectedView.id);
    }, () => setIsDeleteOpen(false));
  };

  return (
    <>
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
        <Box sx={{ flex: 1, minWidth: 0 }}>
          <Select
            value={selectedView?.id ?? DEFAULT_VIEW}
            onValueChange={(value) => onSelect(views.find(({ id }) => id === value))}
          >
            <SelectTrigger aria-label={t_i18n('View')}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent aria-label={t_i18n('View')}>
              <SelectItem value={DEFAULT_VIEW}>{t_i18n('Default view')}</SelectItem>
              {mine.length > 0 && <SelectSeparator />}
              {mine.map((view) => <SelectItem key={view.id} value={view.id}>{view.name}</SelectItem>)}
              {shared.length > 0 && <SelectSeparator />}
              {shared.map((view) => (
                <SelectItem key={view.id} value={view.id}>
                  {[view.name, getOwnerName(view)].filter(Boolean).join(' · ')}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </Box>
        {canManage && (
          <>
            <IconButton size="small" aria-label={t_i18n('Edit view')} onClick={() => setIsEditOpen(true)}>
              <EditOutlined fontSize="small" />
            </IconButton>
            <IconButton size="small" aria-label={t_i18n('Delete view')} onClick={() => setIsDeleteOpen(true)}>
              <DeleteOutlined fontSize="small" />
            </IconButton>
          </>
        )}
      </Box>
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, marginTop: 1 }}>
        <Button variant="secondary" size="small" onClick={() => setIsCreateOpen(true)}>
          {t_i18n('Save as new view')}
        </Button>
        {canManage && (
          <Button variant="secondary" size="small" disabled={!isModified || isSaving} onClick={handleUpdate}>
            {t_i18n('Update view')}
          </Button>
        )}
        <Box sx={{ flex: 1 }} />
        {isModified && (
          <Text variant="content-caption" style={{ color: theme.palette.text.secondary }}>
            {t_i18n('Modified')}
          </Text>
        )}
      </Box>
      {isCreateOpen && (
        <DataTableViewDialog
          isSaving={isSaving}
          onClose={() => setIsCreateOpen(false)}
          onSubmit={handleCreate}
        />
      )}
      {isEditOpen && selectedView && (
        <DataTableViewDialog
          view={selectedView}
          isSaving={isSaving}
          onClose={() => setIsEditOpen(false)}
          onSubmit={handleEdit}
        />
      )}
      {isDeleteOpen && selectedView && (
        <DataTableViewDeleteDialog
          sharedMembersCount={(selectedView.authorizedMembers ?? []).filter((member) => member.member_id !== me.id).length}
          isDeleting={isDeleting}
          onClose={() => setIsDeleteOpen(false)}
          onConfirm={handleDelete}
        />
      )}
    </>
  );
};

/**
 * Views of the columns of the list, in the "Manage columns" panel: choose one to load its columns in the
 * panel, save the columns of the panel as a new view, or update / delete a view the user can manage.
 */
const DataTableViewsSection = (props: DataTableViewsSectionProps) => {
  const { t_i18n } = useFormatter();
  const { useDataTablePaginationLocalStorage: { localStorageKey } } = useDataTableContext();
  const queryOptions = { filters: getSavedFilterScopeFilter(localStorageKey) } as unknown as DataTableViewsSectionQuery$variables;
  const [queryRef] = useQueryLoadingWithLoadQuery<DataTableViewsSectionQuery>(dataTableViewsQuery, queryOptions);

  // While the views load, the panel shows the default view: the select is not usable yet.
  const loadingSelect = (
    <Select value={DEFAULT_VIEW} disabled>
      <SelectTrigger aria-label={t_i18n('View')}>
        <SelectValue />
      </SelectTrigger>
      <SelectContent aria-label={t_i18n('View')}>
        <SelectItem value={DEFAULT_VIEW}>{t_i18n('Default view')}</SelectItem>
      </SelectContent>
    </Select>
  );

  return (
    <Box sx={{ paddingX: 2, paddingBottom: 1 }}>
      {queryRef
        ? (
            <Suspense fallback={loadingSelect}>
              <DataTableViewsControls queryRef={queryRef} {...props} />
            </Suspense>
          )
        : loadingSelect}
    </Box>
  );
};

export default DataTableViewsSection;
