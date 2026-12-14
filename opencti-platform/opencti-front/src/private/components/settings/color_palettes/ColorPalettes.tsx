// TAS-1466 (US.8): Settings › Customization › Color palettes: the saved palettes, where they are used, and their management.
import React, { useState } from 'react';
import { graphql } from 'react-relay';
import { RecordSourceSelectorProxy } from 'relay-runtime';
import DeleteDialog from '../../../../components/DeleteDialog';
import useDeletion from '../../../../utils/hooks/useDeletion';
import useApiMutation from '../../../../utils/hooks/useApiMutation';
import { deleteNode } from '../../../../utils/store';
import { useFormatter } from '../../../../components/i18n';
import { emptyFilterGroup, useBuildEntityTypeBasedFilterContext } from '../../../../utils/filters/filtersUtils';
import { usePaginationLocalStorage } from '../../../../utils/hooks/useLocalStorage';
import useQueryLoading from '../../../../utils/hooks/useQueryLoading';
import { DataTableProps } from '../../../../components/dataGrid/dataTableTypes';
import { UsePreloadedPaginationFragment } from '../../../../utils/hooks/usePreloadedPaginationFragment';
import Breadcrumbs from '../../../../components/Breadcrumbs';
import DataTable from '../../../../components/dataGrid/DataTable';
import ItemIcon from '../../../../components/ItemIcon';
import PageContainer from '../../../../components/PageContainer';
import Alert from '../../../../components/Alert';
import useConnectedDocumentModifier from '../../../../utils/hooks/useConnectedDocumentModifier';
import { refreshSavedColorPalettes, usageSummary } from '../../../../utils/hooks/useSavedColorPalettes';
import ColorPaletteFormDrawer, { type ColorPaletteFormData } from './ColorPaletteFormDrawer';
import ColorPalettePopover from './ColorPalettePopover';
import type { ColorPalettesLinesPaginationQuery, ColorPalettesLinesPaginationQuery$variables } from './__generated__/ColorPalettesLinesPaginationQuery.graphql';
import type { ColorPalettesLines_data$data } from './__generated__/ColorPalettesLines_data.graphql';
import type { ColorPalettesLine_node$data } from './__generated__/ColorPalettesLine_node.graphql';

const colorPalettesQuery = graphql`
  query ColorPalettesLinesPaginationQuery(
    $search: String
    $count: Int!
    $cursor: ID
    $orderBy: ColorPaletteOrdering
    $orderMode: OrderingMode
    $filters: FilterGroup
  ) {
    ...ColorPalettesLines_data
    @arguments(search: $search, count: $count, cursor: $cursor, orderBy: $orderBy, orderMode: $orderMode, filters: $filters)
  }
`;

export const colorPalettesFragment = graphql`
  fragment ColorPalettesLines_data on Query
  @argumentDefinitions(
    search: { type: "String" }
    count: { type: "Int", defaultValue: 25 }
    cursor: { type: "ID" }
    orderBy: { type: "ColorPaletteOrdering", defaultValue: name }
    orderMode: { type: "OrderingMode", defaultValue: asc }
    filters: { type: "FilterGroup" }
  ) @refetchable(queryName: "ColorPalettesLinesRefetchQuery") {
    colorPalettes(search: $search, first: $count, after: $cursor, orderBy: $orderBy, orderMode: $orderMode, filters: $filters)
    @connection(key: "Pagination_colorPalettes") {
      edges {
        node {
          id
          ...ColorPalettesLine_node
        }
      }
      pageInfo {
        endCursor
        hasNextPage
        globalCount
      }
    }
  }
`;

const colorPalettesLineFragment = graphql`
  fragment ColorPalettesLine_node on ColorPalette {
    id
    entity_type
    name
    description
    colors
    canManage
    updated_at
    creators {
      id
      name
    }
    usage {
      widgets_count
      dashboards_count
      themes_count
      hidden_dashboards_count
      dashboards {
        id
        name
        widgets
        dashboard_palette
      }
      themes {
        id
        name
      }
    }
  }
`;

const colorPaletteDeleteMutation = graphql`
  mutation ColorPalettesDeleteMutation($id: ID!) {
    colorPaletteDelete(id: $id)
  }
`;

const LOCAL_STORAGE_KEY = 'view-color-palettes';

const ColorPalettes = () => {
  const { t_i18n, nsdt } = useFormatter();
  const { setTitle } = useConnectedDocumentModifier();
  setTitle(t_i18n('Color palettes | Customization | Settings'));
  const initialValues = { searchTerm: '', sortBy: 'name', orderAsc: true, openExports: false, filters: emptyFilterGroup };
  const { viewStorage, paginationOptions, helpers: storageHelpers } = usePaginationLocalStorage<ColorPalettesLinesPaginationQuery$variables>(
    LOCAL_STORAGE_KEY,
    initialValues,
  );
  const contextFilters = useBuildEntityTypeBasedFilterContext('ColorPalette', viewStorage.filters);
  const queryPaginationOptions = { ...paginationOptions, filters: contextFilters } as unknown as ColorPalettesLinesPaginationQuery$variables;
  const queryRef = useQueryLoading<ColorPalettesLinesPaginationQuery>(colorPalettesQuery, queryPaginationOptions);

  const [toEdit, setToEdit] = useState<ColorPaletteFormData | null>(null);
  const [toDuplicate, setToDuplicate] = useState<ColorPaletteFormData | null>(null);
  const [toDelete, setToDelete] = useState<ColorPalettesLine_node$data | null>(null);
  const deletion = useDeletion({});
  const [commitDelete] = useApiMutation(colorPaletteDeleteMutation);

  const submitDelete = () => {
    if (!toDelete) return;
    deletion.setDeleting(true);
    commitDelete({
      variables: { id: toDelete.id },
      updater: (store: RecordSourceSelectorProxy) => deleteNode(store, 'Pagination_colorPalettes', queryPaginationOptions, toDelete.id),
      onCompleted: () => {
        deletion.setDeleting(false);
        setToDelete(null);
        refreshSavedColorPalettes();
      },
      onError: () => deletion.setDeleting(false),
    });
  };

  const dataColumns: DataTableProps['dataColumns'] = {
    name: { id: 'name', label: t_i18n('Name'), percentWidth: 22, isSortable: true },
    colors: {
      id: 'colors',
      label: t_i18n('Colors'),
      percentWidth: 20,
      isSortable: false,
      render: ({ colors }: ColorPalettesLine_node$data) => (
        <span style={{ display: 'inline-flex', gap: 2 }} aria-hidden="true">
          {colors.map((color, index) => <span key={`${color}-${index}`} style={{ width: 12, height: 16, borderRadius: 2, background: color }} />)}
        </span>
      ),
    },
    usage: {
      id: 'usage',
      label: t_i18n('Used by'),
      percentWidth: 26,
      isSortable: false,
      render: ({ usage }: ColorPalettesLine_node$data) => usageSummary(usage, t_i18n),
    },
    creator: {
      id: 'creator',
      label: t_i18n('Creator'),
      percentWidth: 14,
      isSortable: false,
      render: ({ creators }: ColorPalettesLine_node$data) => creators?.[0]?.name ?? '-',
    },
    updated_at: {
      id: 'updated_at',
      label: t_i18n('Modified'),
      percentWidth: 18,
      isSortable: true,
      render: ({ updated_at }: ColorPalettesLine_node$data) => nsdt(updated_at),
    },
  };

  const preloadedPaginationProps = {
    linesQuery: colorPalettesQuery,
    linesFragment: colorPalettesFragment,
    queryRef,
    nodePath: ['colorPalettes', 'pageInfo', 'globalCount'],
    setNumberOfElements: storageHelpers.handleSetNumberOfElements,
  } as UsePreloadedPaginationFragment<ColorPalettesLinesPaginationQuery>;

  const deleteUsage = toDelete?.usage;
  const deleteIsUsed = !!deleteUsage && (deleteUsage.dashboards_count > 0 || deleteUsage.themes_count > 0);

  return (
    <div data-testid="color-palettes-page">
      <PageContainer withGap withRightMenu>
        <Breadcrumbs
          noMargin
          elements={[{ label: t_i18n('Settings') }, { label: t_i18n('Customization') }, { label: t_i18n('Color palettes'), current: true }]}
        />
        <Alert
          content={t_i18n('Saved palettes are shared with every user and can be selected in the Color palette field of any widget, dashboard or theme.')}
        />
        {queryRef && (
          <DataTable
            dataColumns={dataColumns}
            resolvePath={(data: ColorPalettesLines_data$data) => (data.colorPalettes?.edges ?? []).map((edge) => edge?.node).filter(Boolean)}
            storageKey={LOCAL_STORAGE_KEY}
            initialValues={initialValues}
            contextFilters={contextFilters}
            lineFragment={colorPalettesLineFragment}
            disableLineSelection
            preloadedPaginationProps={preloadedPaginationProps}
            onLineClick={(row: ColorPalettesLine_node$data) => {
              if (row.canManage) setToEdit(row);
            }}
            createButton={<ColorPaletteFormDrawer paginationOptions={queryPaginationOptions} />}
            icon={() => <ItemIcon type="ColorPalette" />}
            actions={(row: ColorPalettesLine_node$data) => (
              <ColorPalettePopover
                canManage={row.canManage}
                onUpdate={() => setToEdit(row)}
                onDuplicate={() => setToDuplicate(row)}
                onDelete={() => setToDelete(row)}
              />
            )}
            emptyStateMessage={t_i18n('Create your first color palette')}
          />
        )}
        {toEdit && (
          <ColorPaletteFormDrawer key={toEdit.id} palette={toEdit} isOpen onClose={() => setToEdit(null)} />
        )}
        {toDuplicate && (
          <ColorPaletteFormDrawer
            key={`copy-${toDuplicate.id}`}
            palette={toDuplicate}
            duplicate
            isOpen
            onClose={() => setToDuplicate(null)}
            paginationOptions={queryPaginationOptions}
          />
        )}
        <DeleteDialog
          deletion={deletion}
          isOpen={!!toDelete}
          onClose={() => setToDelete(null)}
          submitDelete={submitDelete}
          message={deleteIsUsed
            ? `${t_i18n('Used by')} ${usageSummary(deleteUsage, t_i18n)}. ${t_i18n('They will keep its current colors as their own Custom palette.')}`
            : t_i18n('Do you want to delete this color palette?')}
        />
      </PageContainer>
    </div>
  );
};

export default ColorPalettes;
