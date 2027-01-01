import { useContext, useEffect, useMemo, useState } from 'react';
import { fetchQuery, graphql, useRelayEnvironment } from 'react-relay';
import { FilterDefinition, UserContext } from '../../utils/hooks/useAuth';
import { defaultColumnsMap, defaultRender } from './dataTableUtils';
import type { DataTableColumn, DataTableProps } from './dataTableTypes';
import useDataTableColumnsEnabled from './useDataTableColumnsEnabled';
import { isRegisteredReference } from './extraColumns/extraColumnsValues';
import type { useDataTableAvailableColumnsQuery } from './__generated__/useDataTableAvailableColumnsQuery.graphql';

// The attributes of an entity type a list can display, its custom fields included, as the backend decides.
const dataTableAttributesQuery = graphql`
  query useDataTableAvailableColumnsQuery($entityType: String!) {
    dataTableAttributes(entityType: $entityType) {
      name
      label
      sortable
    }
  }
`;

// Attributes of the data model whose column in the lists has another id.
const ATTRIBUTE_TO_COLUMN: Record<string, string> = {
  creator_id: 'creator',
};

// Attributes a list already shows in a default column of another id: not offered twice.
const ATTRIBUTE_DEFAULT_COLUMNS: Record<string, string> = {
  killChainPhases: 'killChainPhase',
  workflow_id: 'x_opencti_workflow_id',
};

type RenderHelpers = {
  t_i18n: (s: string) => string;
  ftd: (d: string) => string;
  fsd: (d: string) => string;
  len: (n: number) => string;
  wgt: (n: number) => string;
  lengthPrimaryUnit: string;
  weightPrimaryUnit: string;
};

// The history of measures of an individual: the backend gives the latest one, shown in the units of the user, with its date.
const MEASURE_ATTRIBUTES = ['height', 'weight'];
const renderMeasure = (attribute: string, value: unknown, helpers: RenderHelpers) => {
  const { measure, date_seen: date } = (value ?? {}) as { measure?: number; date_seen?: string };
  if (measure === undefined || measure === null) return defaultRender(null);
  const text = attribute === 'height' ? `${helpers.len(measure)} ${helpers.lengthPrimaryUnit}` : `${helpers.wgt(measure)} ${helpers.weightPrimaryUnit}`;
  return defaultRender(date ? `${text} (${helpers.fsd(date)})` : text);
};

// A value in the formats of the platform, for the attributes that have no column of their own.
const renderAttributeValue = (value: unknown, definition: FilterDefinition | undefined, helpers: RenderHelpers) => {
  if (typeof value === 'boolean') return defaultRender(helpers.t_i18n(value ? 'True' : 'False'));
  if (definition?.type === 'date' && typeof value === 'string') return defaultRender(helpers.ftd(value));
  return defaultRender(value);
};

// The objects an attribute references, by their names, as the backend gives them for the rows.
const renderReferences = (value: unknown) => {
  const names = Array.isArray(value) ? value.map((ref) => (ref as { name?: string } | null)?.name).filter((name) => !!name) : [];
  return defaultRender(names);
};

export type DataTableAttribute = { readonly name: string; readonly label?: string | null; readonly sortable: boolean };

/**
 * The columns a user can add to the list of an entity type: every attribute the backend gives for the type
 * (dataTableAttributes), its custom fields included, except the default columns of the list.
 * They are loaded by the table for the rows displayed (see DataTableExtraColumns), so the query of the list
 * stays as it is. They can be sorted on when the backend says so: the lists accept every attribute of their
 * entities the search engine can sort, under the id of its column.
 * An attribute is rendered by its registered column when it has one, otherwise from its type (references by their names).
 */
export const buildAvailableColumns = (
  attributes: readonly DataTableAttribute[],
  dataColumns: DataTableProps['dataColumns'],
  definitions: Map<string, FilterDefinition> | undefined,
): DataTableProps['dataColumns'] => {
  const availableColumns: DataTableProps['dataColumns'] = {};
  attributes.forEach(({ name: attribute, label, sortable }) => {
    const id = ATTRIBUTE_TO_COLUMN[attribute] ?? attribute;
    if (dataColumns[id] || (ATTRIBUTE_DEFAULT_COLUMNS[attribute] && dataColumns[ATTRIBUTE_DEFAULT_COLUMNS[attribute]])) return;
    const definition = definitions?.get(attribute);
    const registeredColumn = defaultColumnsMap.get(id);
    const isReference = definition?.type === 'id';
    // A registered column reads the value as the query of the list fetches it: references are only given in that shape for some of them.
    const isRegisteredRender = !!registeredColumn?.render && (!isReference || isRegisteredReference(attribute));
    const column: Partial<DataTableColumn> = {
      id,
      label: label ?? definition?.label ?? registeredColumn?.label ?? attribute,
      percentWidth: registeredColumn?.percentWidth ?? 12,
      isSortable: sortable,
      onDemandField: attribute,
    };
    if (MEASURE_ATTRIBUTES.includes(attribute)) {
      column.render = (data: Record<string, unknown>, helpers: RenderHelpers) => renderMeasure(attribute, data[attribute], helpers);
    } else if (!isRegisteredRender) {
      column.render = isReference
        ? (data: Record<string, unknown>) => renderReferences(data[attribute])
        : (data: Record<string, unknown>, helpers: RenderHelpers) => renderAttributeValue(data[attribute], definition, helpers);
    }
    availableColumns[id] = column;
  });
  return availableColumns;
};

/**
 * Columns of the list of an entity type: its default columns, and the columns a user can add.
 * The attributes of the type are asked to the backend without making the list wait: until they are known
 * (or without the feature, or for a list of several types), there is no column to add.
 */
const useDataTableAvailableColumns = (entityType: string | undefined, dataColumns: DataTableProps['dataColumns'], isColumnsList = false) => {
  const environment = useRelayEnvironment();
  const { schema } = useContext(UserContext);
  const isFeatureEnabled = useDataTableColumnsEnabled();
  const isEnabled = isFeatureEnabled && !!entityType;
  const [catalog, setCatalog] = useState<{ entityType: string; attributes: readonly DataTableAttribute[] | null }>();

  useEffect(() => {
    if (!isEnabled || !entityType) return undefined;
    const subscription = fetchQuery<useDataTableAvailableColumnsQuery>(environment, dataTableAttributesQuery, { entityType }, { fetchPolicy: 'store-or-network' })
      .subscribe({
        next: (data) => setCatalog({ entityType, attributes: data.dataTableAttributes }),
        // Without the attributes of the type, the list keeps its default columns.
        error: () => setCatalog({ entityType, attributes: null }),
      });
    return () => subscription.unsubscribe();
  }, [environment, entityType, isEnabled]);

  const attributes = isEnabled && catalog?.entityType === entityType ? catalog.attributes : undefined;
  const definitions = entityType ? schema?.filterKeysSchema.get(entityType) : undefined;

  return useMemo(() => {
    // A list that is not of one entity type (all the entities, the relationships...), or whose attributes cannot be given, has the panel
    // of the columns too, without attributes to add.
    if (isFeatureEnabled && isColumnsList && (!entityType || (catalog?.entityType === entityType && catalog.attributes === null))) {
      return { dataColumns, availableColumns: {}, isLoading: false };
    }
    if (!isEnabled) return { dataColumns, availableColumns: undefined, isLoading: false };
    return {
      dataColumns,
      availableColumns: attributes ? buildAvailableColumns(attributes, dataColumns, definitions) : undefined,
      isLoading: attributes === undefined,
    };
  }, [isFeatureEnabled, isColumnsList, entityType, catalog, isEnabled, attributes, dataColumns, definitions]);
};

export default useDataTableAvailableColumns;
