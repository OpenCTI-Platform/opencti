import React, { Component, ReactNode, Suspense, useCallback, useEffect, useMemo, useState } from 'react';
import { graphql, useLazyLoadQuery } from 'react-relay';
import { AttributeValue, chunkIds, toRowValues } from './extraColumnsValues';
import DataTableExtraColumnsContext from './DataTableExtraColumnsContext';
import type { DataTableExtraColumnsQuery, DataTableExtraColumnsQuery$data } from './__generated__/DataTableExtraColumnsQuery.graphql';

// The attributes of the rows displayed that their columns read, as the backend gives them: any attribute
// of any type, references by their names, so that no list has to know them.
const extraColumnsQuery = graphql`
  query DataTableExtraColumnsQuery($ids: [ID!]!, $attributes: [String!]!) {
    dataTableAttributeValues(ids: $ids, attributes: $attributes) {
      entity_id
      values {
        name
        value
        refs {
          ref_id
          entity_type
          name
          color
        }
      }
    }
  }
`;

/** What is known of the extra columns of a row: the values, and which attributes were asked for. */
export interface ExtraColumnsRow {
  values: Record<string, unknown>;
  fields: ReadonlySet<string>;
}

export type ExtraColumnsRows = Record<string, ExtraColumnsRow>;

/** The rows of the response, each with the values of its attributes under the fields the columns read. */
export const toExtraColumnsNodes = (data: DataTableExtraColumnsQuery$data): Record<string, unknown>[] => (
  (data.dataTableAttributeValues ?? []).map(({ entity_id, values }) => ({
    id: entity_id,
    ...toRowValues(values as ReadonlyArray<AttributeValue>),
  }))
);

// A row asked for but not returned (deleted, not visible) is complete too: its cells show no value.
export const mergeExtraColumnsRows = (
  previous: ExtraColumnsRows,
  ids: readonly string[],
  fields: readonly string[],
  nodes: ReadonlyArray<Record<string, unknown> | null | undefined>,
): ExtraColumnsRows => {
  const next = { ...previous };
  const nodesById = new Map(nodes.filter((node) => !!node).map((node) => [(node as { id: string }).id, node as Record<string, unknown>]));
  ids.forEach((id) => {
    const known = previous[id];
    next[id] = {
      // A row the response omits (deleted, no longer visible) loses what was loaded of it
      values: nodesById.has(id) ? { ...known?.values, ...nodesById.get(id) } : {},
      fields: new Set([...(known?.fields ?? []), ...fields]),
    };
  });
  return next;
};

type OnLoaded = (ids: readonly string[], fields: readonly string[], nodes: ReadonlyArray<Record<string, unknown> | null | undefined>) => void;

interface ChunkProps {
  ids: readonly string[];
  fields: readonly string[];
  onLoaded: OnLoaded;
}

// Loads the extra columns of a group of rows. Each display of the columns asks the backend again (store-and-network),
// so that the values follow the changes made meanwhile.
const ExtraColumnsChunk = ({ ids, fields, onLoaded }: ChunkProps) => {
  const variables = useMemo(() => ({ ids: [...ids], attributes: [...fields] }), [ids, fields]);
  const data = useLazyLoadQuery<DataTableExtraColumnsQuery>(extraColumnsQuery, variables, { fetchPolicy: 'store-and-network' });
  useEffect(() => {
    onLoaded(ids, fields, toExtraColumnsNodes(data as DataTableExtraColumnsQuery$data));
  }, [data]);
  return null;
};

// The cells of a failed request show no value instead of waiting forever, and the table stays usable.
class ExtraColumnsChunkBoundary extends Component<{ onError: () => void; children: ReactNode }, { hasError: boolean }> {
  state = { hasError: false };

  static getDerivedStateFromError() {
    return { hasError: true };
  }

  componentDidCatch() {
    this.props.onError();
  }

  render() {
    return this.state.hasError ? null : this.props.children;
  }
}

interface DataTableExtraColumnsProps {
  rowIds: readonly string[];
  /** The attributes the displayed extra columns read (see getOnDemandAttributes). */
  fields: readonly string[];
  chunkSize: number;
  children: ReactNode;
}

/**
 * Loads the extra columns of the given rows and gives them to the lines of its children.
 * Nothing is requested while no extra column is displayed. The rows are loaded by groups of `chunkSize`,
 * each group by one request that does not make the table wait.
 */
const DataTableExtraColumns = ({ rowIds, fields: displayedFields, chunkSize, children }: DataTableExtraColumnsProps) => {
  const [rows, setRows] = useState<ExtraColumnsRows>({});
  const fieldsKey = displayedFields.join(',');
  const fields = useMemo(() => (fieldsKey ? fieldsKey.split(',') : []), [fieldsKey]);
  const chunks = useMemo(() => (fields.length > 0 ? chunkIds(rowIds, chunkSize) : []), [fields, rowIds.join(','), chunkSize]);
  const onLoaded = useCallback<OnLoaded>((ids, loadedFields, nodes) => {
    setRows((previous) => mergeExtraColumnsRows(previous, ids, loadedFields, nodes));
  }, []);

  return (
    <DataTableExtraColumnsContext.Provider value={rows}>
      {chunks.map((chunk) => (
        <ExtraColumnsChunkBoundary key={`${fieldsKey}|${chunk.join(',')}`} onError={() => onLoaded(chunk, fields, [])}>
          <Suspense fallback={null}>
            <ExtraColumnsChunk ids={chunk} fields={fields} onLoaded={onLoaded} />
          </Suspense>
        </ExtraColumnsChunkBoundary>
      ))}
      {children}
    </DataTableExtraColumnsContext.Provider>
  );
};

export default DataTableExtraColumns;
