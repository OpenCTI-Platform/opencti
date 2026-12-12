// The columns a user adds to a list are not fetched by the query of the list: the table loads them for
// the rows displayed, only while they are displayed, from the attributes the backend gives for these rows
// (dataTableAttributeValues). A column loaded this way knows the attribute it reads (onDemandField).

export interface AttributeRef {
  readonly ref_id: string;
  readonly entity_type: string;
  readonly name: string;
  readonly color?: string | null;
}

export interface AttributeValue {
  readonly name: string;
  readonly value?: unknown;
  readonly refs?: ReadonlyArray<AttributeRef> | null;
}

/** The attributes the displayed columns read, each once, sorted so that the same columns always give the same request. */
export const getOnDemandAttributes = (columns: ReadonlyArray<{ visible?: boolean; onDemandField?: string }>): string[] => {
  const attributes = new Set<string>();
  columns.forEach(({ visible, onDemandField }) => {
    if (visible && onDemandField) attributes.add(onDemandField);
  });
  return [...attributes].sort();
};

/** Splits the ids in groups of the given size: a group is loaded by one request and kept once loaded. */
export const chunkIds = (ids: readonly string[], size: number): string[][] => {
  const chunks: string[][] = [];
  for (let index = 0; index < ids.length; index += 1) {
    if (index % size === 0) chunks.push([]);
    chunks[chunks.length - 1].push(ids[index]);
  }
  return chunks;
};

const toMembers = (refs: ReadonlyArray<AttributeRef>) => refs.map(({ ref_id, name, entity_type }) => ({ id: ref_id, name, entity_type }));

// The references the registered columns of the lists render, given in the shape the queries of the lists fetch them,
// under the field these columns read.
const REGISTERED_REFS: Record<string, { field: string; toValue: (refs: ReadonlyArray<AttributeRef>) => unknown }> = {
  objectLabel: { field: 'objectLabel', toValue: (refs) => refs.map(({ ref_id, name, color }) => ({ id: ref_id, value: name, color })) },
  objectMarking: {
    field: 'objectMarking',
    toValue: (refs) => refs.map(({ ref_id, name, color }) => ({ id: ref_id, definition: name, definition_type: '', x_opencti_color: color, x_opencti_order: 0 })),
  },
  createdBy: { field: 'createdBy', toValue: (refs) => toMembers(refs)[0] ?? null },
  creator_id: { field: 'creators', toValue: toMembers },
  objectAssignee: { field: 'objectAssignee', toValue: toMembers },
  objectParticipant: { field: 'objectParticipant', toValue: toMembers },
};

/** The attributes rendered by a registered column of the lists, whatever their kind. */
export const isRegisteredReference = (attribute: string) => !!REGISTERED_REFS[attribute];

/** The values of the attributes of a row, under the fields the columns read. */
export const toRowValues = (values: ReadonlyArray<AttributeValue>): Record<string, unknown> => {
  const row: Record<string, unknown> = {};
  values.forEach(({ name, value, refs }) => {
    if (!refs) {
      row[name] = value;
      return;
    }
    const registered = REGISTERED_REFS[name];
    if (registered) {
      row[registered.field] = registered.toValue(refs);
    } else {
      row[name] = refs;
    }
  });
  return row;
};
