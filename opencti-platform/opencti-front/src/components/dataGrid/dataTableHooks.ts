import { useFragment } from 'react-relay';
import type { GraphQLTaggedNode, OperationType } from 'relay-runtime';
import type { KeyType } from 'react-relay/ReactRelayTypes';
import { DataTableColumn, DataTableVariant, UseDataTable } from './dataTableTypes';
import usePreloadedPaginationFragment, { UsePreloadedPaginationFragment } from '../../utils/hooks/usePreloadedPaginationFragment';
import { useFormatter } from '../i18n';
import useEntityToggle from '../../utils/hooks/useEntityToggle';
import useLocalStorage, { UseLocalStorageHelpers, usePaginationLocalStorage } from '../../utils/hooks/useLocalStorage';
import { useComputeLink } from '../../utils/hooks/useAppData';
import useUserMetric from '../../utils/hooks/useUserMetric';

export const useLineData = (lineFragment: GraphQLTaggedNode) => (row: KeyType) => useFragment(lineFragment, row);

export const useDataTable = (args: UsePreloadedPaginationFragment<OperationType>): UseDataTable => usePreloadedPaginationFragment(args) as UseDataTable;

export const useDataCellHelpers = (storageHelpers: UseLocalStorageHelpers | Record<string, unknown>, variant: DataTableVariant) => (column: DataTableColumn) => {
  const formatterHelper = useFormatter();
  // The units of the user: the cells of a measure (height, weight) show it as the biography does.
  const { len, wgt, lengthPrimaryUnit, weightPrimaryUnit } = useUserMetric();
  return {
    ...formatterHelper,
    len,
    wgt,
    lengthPrimaryUnit,
    weightPrimaryUnit,
    storageHelpers,
    column,
    variant,
  };
};

export const useDataTableToggle = useEntityToggle;

export const useDataTableComputeLink = useComputeLink;

export const useDataTableLocalStorage = useLocalStorage;

export const useDataTablePaginationLocalStorage = usePaginationLocalStorage;

export const useDataTableFormatter = useFormatter;
