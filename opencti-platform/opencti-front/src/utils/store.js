import { ConnectionHandler } from 'relay-runtime';

export const isNodeInConnection = (payload, conn) => {
  const records = conn.getLinkedRecords('edges');
  const recordsIds = records.map((n) => n.getLinkedRecord('node').getValue('id'));
  const payloadId = payload.getValue('id');
  return recordsIds.includes(payloadId);
};

export const insertNode = (
  store,
  key,
  filters,
  rootField,
  objectId,
  linkedRecord,
  input,
  relKey,
) => {
  // Build record ids
  let record;
  if (objectId) {
    record = store.get(objectId);
  } else {
    record = store.get(store.getRoot().getDataID());
  }
  // Connections cannot use count as a filter because we NEED to update the count when we push new elements
  const params = { ...filters };
  delete params.count;
  delete params.id;
  let conn;
  if (Object.keys(params).length === 0) {
    conn = ConnectionHandler.getConnection(record, key);
  } else {
    conn = ConnectionHandler.getConnection(record, key, params);
  }
  if (conn) {
    // Build the payload to add
    let payload;
    if (linkedRecord && input && relKey) {
      const result = store
        .getRootField(rootField)
        .getLinkedRecord(linkedRecord, input);
      payload = result.getLinkedRecord(relKey);
    } else if (relKey) {
      const result = store.getRootField(rootField);
      payload = result.getLinkedRecord(relKey);
    } else {
      payload = store.getRootField(rootField);
    }
    // If payload id not already in the list, add the node and increment global count
    if (!isNodeInConnection(payload, conn)) {
      const newEdge = payload.setLinkedRecord(payload, 'node');
      ConnectionHandler.insertEdgeBefore(conn, newEdge);
      const pageInfo = conn.getLinkedRecord('pageInfo');
      if (!pageInfo) return;
      const globalCount = pageInfo.getValue('globalCount');
      if (!Number.isInteger(globalCount)) return;
      pageInfo.setValue(globalCount + 1, 'globalCount');
    }
  }
  // When the connection is not mounted (e.g. the mutation is triggered from a
  // screen that does not render the paginated list), there is nothing to
  // update: the list will be refetched on its next mount.
};

// Insert the ongoing exports returned by an exportAsk mutation in the entity
// files list, so they are displayed in progress right away.
export const insertOngoingExports = (store, entityId, rootField, input) => {
  const entity = store.get(entityId);
  const conn = entity ? ConnectionHandler.getConnection(entity, 'Pagination_exportFiles') : null;
  // Files list not mounted: it will be refetched on its next mount.
  if (!conn) return;
  const payloads = store.getRootField(rootField)?.getLinkedRecords('exportAsk', { input }) ?? [];
  payloads.forEach((payload) => {
    const newEdge = ConnectionHandler.createEdge(store, conn, payload, 'FileEdge');
    ConnectionHandler.insertEdgeBefore(conn, newEdge);
  });
};

/**
 * Removes a node from a connection of the store, and lowers the total of the connection.
 * Nothing happens when the container or its connection is not in the store (list not mounted):
 * the list will be refetched on its next mount.
 *
 * @param {import('relay-runtime').RecordSourceSelectorProxy} store The store, as given to a mutation updater.
 * @param {string} containerId Id of the record holding the connection, e.g. the entity whose list it is.
 * @param {string} key Key of the connection, as in its `@connection(key: ...)`.
 * @param {Record<string, unknown> | undefined} filters Filters of the connection; `count` and `id` are ignored.
 * @param {string} id Id of the node to remove.
 * @param {{ decrementWhenNotLoaded?: boolean }} [options]
 * @param {boolean} [options.decrementWhenNotLoaded=false] Lower the total even when the node is not loaded in the
 * connection, so that a paginated list keeps a right total (e.g. its "Show more" count). Only for a caller that knows
 * the node was in this list on the server, such as a relation just removed: by default, a node not loaded may not
 * belong to this list at all, and the total is kept.
 *
 * @example
 * // A reference detached from an entity, maybe not loaded in its paginated panel
 * deleteNodeFromId(store, entityId, 'Pagination_externalReferences', undefined, referenceId, { decrementWhenNotLoaded: true });
 */
export const deleteNodeFromId = (store, containerId, key, filters, id, options = {}) => {
  const record = store.get(containerId);
  // The container is not in the store: no list of it to update
  if (!record) {
    return;
  }
  // Connections cannot use count as a filter because we NEED to update the count when we remove new elements
  const params = { ...filters };
  delete params.count;
  delete params.id;

  let conn;
  if (Object.keys(params).length === 0) {
    conn = ConnectionHandler.getConnection(record, key);
  } else {
    conn = ConnectionHandler.getConnection(record, key, params);
  }

  // When the connection is not mounted (e.g. the mutation is triggered from a
  // screen that does not render the paginated list), there is nothing to
  // update: the list will be refetched on its next mount.
  if (!conn) {
    return;
  }

  const edges = conn.getLinkedRecords('edges') || [];
  const nodeExists = edges.some((edge) => {
    const node = edge.getLinkedRecord('node');
    return node.getValue('id') === id;
  });

  if (!nodeExists && !options.decrementWhenNotLoaded) {
    return;
  }

  if (nodeExists) {
    ConnectionHandler.deleteNode(conn, id);
  }

  const pageInfo = conn.getLinkedRecord('pageInfo');
  if (pageInfo) {
    const globalCount = pageInfo.getValue('globalCount');

    if (Number.isInteger(globalCount) && globalCount > 0) {
      const newCount = globalCount - 1;
      pageInfo.setValue(newCount, 'globalCount');
    }
  }
};

export const deleteNode = (store, key, filters, id) => {
  deleteNodeFromId(store, store.getRoot().getDataID(), key, filters, id);
};

export const deleteNodeFromContainer = (store, containerId, key, filters, id) => {
  deleteNodeFromId(store, containerId ?? store.getRoot().getDataID(), key, filters, id);
};

export const deleteNodeFromEdge = (store, path, rootId, deleteId, params) => {
  const node = store.get(rootId);
  const records = node.getLinkedRecord(path, params);
  const edges = records.getLinkedRecords('edges') || [];
  const newEdges = edges.filter((n) => n.getLinkedRecord('node').getValue('id') !== deleteId);
  records.setLinkedRecords(newEdges, 'edges');
};

export const insertNodeFromEdge = (store, parentId, edgesPath, dataPath, params) => {
  const node = store.get(parentId);
  const records = node.getLinkedRecord(edgesPath, params);
  const payload = store.getRootField(dataPath);
  const newEdge = payload.setLinkedRecord(payload, 'node');
  ConnectionHandler.insertEdgeBefore(records, newEdge);
};
