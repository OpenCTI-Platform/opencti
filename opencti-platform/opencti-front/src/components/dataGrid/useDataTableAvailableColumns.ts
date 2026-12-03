import { useContext, useEffect, useMemo, useState } from 'react';
import { fetchQuery, graphql, useRelayEnvironment } from 'react-relay';
import { FilterDefinition, UserContext } from '../../utils/hooks/useAuth';
import { defaultColumnsMap, defaultRender } from './dataTableUtils';
import type { DataTableColumn, DataTableProps } from './dataTableTypes';
import useDataTableViewsEnabled from './useDataTableViewsEnabled';
import { isRegisteredReference } from './extraColumns/extraColumnsValues';
import type { useDataTableAvailableColumnsQuery } from './__generated__/useDataTableAvailableColumnsQuery.graphql';

// The attributes of an entity type a list can display, its custom fields included, as the backend decides.
const dataTableAttributesQuery = graphql`
  query useDataTableAvailableColumnsQuery($entityType: String!) {
    dataTableAttributes(entityType: $entityType) {
      name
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

// Kind of value of an attribute, displayed next to its name when managing columns.
const SPECIFIC_TYPE_LABELS: Record<string, string> = {
  name: 'Text',
  objectLabel: 'Labels',
  objectMarking: 'Markings',
  workflow_id: 'Status',
};

const getTypeLabel = (attribute: string, definition?: FilterDefinition) => {
  if (SPECIFIC_TYPE_LABELS[attribute]) return SPECIFIC_TYPE_LABELS[attribute];
  switch (definition?.type) {
    case 'date':
      return 'Date';
    case 'integer':
    case 'float':
      return 'Number';
    case 'boolean':
      return 'Boolean';
    case 'id':
      return definition.multiple ? 'References' : 'Reference';
    case 'enum':
    case 'vocabulary':
      return 'Enum';
    case 'string':
    case 'text':
      return 'Text';
    default:
      return undefined;
  }
};

type RenderHelpers = { t_i18n: (s: string) => string; ftd: (d: string) => string };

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

export type DataTableAttribute = { readonly name: string; readonly sortable: boolean };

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
  attributes.forEach(({ name: attribute, sortable }) => {
    const id = ATTRIBUTE_TO_COLUMN[attribute] ?? attribute;
    if (dataColumns[id] || (ATTRIBUTE_DEFAULT_COLUMNS[attribute] && dataColumns[ATTRIBUTE_DEFAULT_COLUMNS[attribute]])) return;
    const definition = definitions?.get(attribute);
    const registeredColumn = defaultColumnsMap.get(id);
    const isReference = definition?.type === 'id';
    // A registered column reads the value as the query of the list fetches it: references are only given in that shape for some of them.
    const isRegisteredRender = !!registeredColumn?.render && (!isReference || isRegisteredReference(attribute));
    const column: Partial<DataTableColumn> = {
      id,
      label: definition?.label ?? registeredColumn?.label ?? attribute,
      percentWidth: registeredColumn?.percentWidth ?? 12,
      typeLabel: getTypeLabel(attribute, definition),
      isSortable: sortable,
      onDemandField: attribute,
    };
    if (!isRegisteredRender) {
      column.render = isReference
        ? (data: Record<string, unknown>) => renderReferences(data[attribute])
        : (data: Record<string, unknown>, helpers: RenderHelpers) => renderAttributeValue(data[attribute], definition, helpers);
    }
    availableColumns[id] = column;
  });
  return availableColumns;
};

/**
 * Columns of the list of an entity type: its default columns, typed, and the columns a user can add.
 * The attributes of the type are asked to the backend without making the list wait: until they are known
 * (or without the feature, or for a list of several types), there is no column to add.
 */
const useDataTableAvailableColumns = (entityType: string | undefined, dataColumns: DataTableProps['dataColumns']) => {
  const environment = useRelayEnvironment();
  const { schema } = useContext(UserContext);
  const isEnabled = useDataTableViewsEnabled() && !!entityType;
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
    if (!isEnabled) return { dataColumns, availableColumns: undefined, isLoading: false };
    const typedDataColumns = Object.fromEntries(Object.entries(dataColumns).map(([id, column]) => {
      const attribute = Object.keys(ATTRIBUTE_TO_COLUMN).find((key) => ATTRIBUTE_TO_COLUMN[key] === id) ?? id;
      return [id, { ...column, typeLabel: getTypeLabel(attribute, definitions?.get(attribute)) }];
    }));
    return {
      dataColumns: typedDataColumns,
      availableColumns: attributes ? buildAvailableColumns(attributes, dataColumns, definitions) : undefined,
      isLoading: attributes === undefined,
    };
  }, [isEnabled, attributes, dataColumns, definitions]);
};

export default useDataTableAvailableColumns;
