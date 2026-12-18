import { describe, it, expect } from 'vitest';
import { commitLocalUpdate, commitMutation, ConnectionHandler, GraphQLTaggedNode } from 'relay-runtime';
import { createMockEnvironment, MockPayloadGenerator } from 'relay-test-utils';
import FileManagerExportMutation from '@components/common/files/__generated__/FileManagerExportMutation.graphql';
import StixCoreObjectFilesAndHistoryExportMutation from '@components/common/stix_core_objects/__generated__/StixCoreObjectFilesAndHistoryExportMutation.graphql';
import { deleteNodeFromId, insertOngoingExports } from './store';

const ENTITY_ID = 'report--1';
const input = {
  format: 'application/json',
  exportType: 'simple',
  contentMaxMarkings: [],
  fileMarkings: [],
};

const setupEnvironment = ({ withFilesList }: { withFilesList: boolean }) => {
  const environment = createMockEnvironment();
  commitLocalUpdate(environment, (store) => {
    const entity = store.create(ENTITY_ID, 'Report');
    if (withFilesList) {
      const conn = store.create(`client:${ENTITY_ID}:__Pagination_exportFiles_connection`, 'FileConnection');
      conn.setLinkedRecords([], 'edges');
      entity.setLinkedRecord(conn, '__Pagination_exportFiles_connection');
    }
  });
  return environment;
};

const askExport = (
  environment: ReturnType<typeof createMockEnvironment>,
  mutation: GraphQLTaggedNode,
  rootField: string,
) => {
  commitMutation(environment, {
    mutation,
    variables: { id: ENTITY_ID, input },
    updater: (store) => insertOngoingExports(store, ENTITY_ID, rootField, input),
  });
  environment.mock.resolveMostRecentOperation((operation) => MockPayloadGenerator.generate(operation, {
    File: () => ({ id: 'export-file-1', name: 'export.json', uploadStatus: 'progress' }),
  }));
};

const readExportFiles = (environment: ReturnType<typeof createMockEnvironment>) => {
  let files: { id: unknown; uploadStatus: unknown }[] | null = null;
  commitLocalUpdate(environment, (store) => {
    const entity = store.get(ENTITY_ID);
    const conn = entity ? ConnectionHandler.getConnection(entity, 'Pagination_exportFiles') : null;
    files = conn
      ? (conn.getLinkedRecords('edges') ?? []).map((edge) => {
          const node = edge?.getLinkedRecord('node');
          return { id: node?.getValue('id'), uploadStatus: node?.getValue('uploadStatus') };
        })
      : null;
  });
  return files;
};

describe('Function: insertOngoingExports()', () => {
  it.each([
    ['stixCoreObjectEdit', FileManagerExportMutation],
    ['stixDomainObjectEdit', StixCoreObjectFilesAndHistoryExportMutation],
  ])('should insert the ongoing export in the files list from %s', (rootField, mutation) => {
    const environment = setupEnvironment({ withFilesList: true });
    askExport(environment, mutation, rootField);
    expect(readExportFiles(environment)).toEqual([{ id: 'export-file-1', uploadStatus: 'progress' }]);
  });

  it('should do nothing when the files list is not mounted', () => {
    const environment = setupEnvironment({ withFilesList: false });
    expect(() => askExport(environment, FileManagerExportMutation, 'stixCoreObjectEdit')).not.toThrow();
    expect(readExportFiles(environment)).toBeNull();
  });
});

describe('Function: deleteNodeFromId()', () => {
  const OBJECT_ID = 'malware--1';
  const KEY = 'Pagination_externalReferences';

  // A panel list holding the given references, out of a total of `globalCount`
  const setupList = (loadedIds: string[], globalCount: number) => {
    const environment = createMockEnvironment();
    commitLocalUpdate(environment, (store) => {
      const object = store.create(OBJECT_ID, 'Malware');
      const conn = store.create(`client:${OBJECT_ID}:__${KEY}_connection`, 'ExternalReferenceConnection');
      const edges = loadedIds.map((id) => {
        const node = store.create(id, 'ExternalReference');
        node.setValue(id, 'id');
        const edge = store.create(`client:edge:${id}`, 'ExternalReferenceEdge');
        edge.setLinkedRecord(node, 'node');
        return edge;
      });
      conn.setLinkedRecords(edges, 'edges');
      const pageInfo = store.create(`client:${OBJECT_ID}:pageInfo`, 'PageInfo');
      pageInfo.setValue(globalCount, 'globalCount');
      conn.setLinkedRecord(pageInfo, 'pageInfo');
      object.setLinkedRecord(conn, `__${KEY}_connection`);
    });
    return environment;
  };

  const readList = (environment: ReturnType<typeof createMockEnvironment>) => {
    let list = { ids: [] as unknown[], globalCount: undefined as unknown };
    commitLocalUpdate(environment, (store) => {
      const object = store.get(OBJECT_ID);
      const conn = object ? ConnectionHandler.getConnection(object, KEY) : null;
      list = {
        ids: (conn?.getLinkedRecords('edges') ?? []).map((edge) => edge?.getLinkedRecord('node')?.getValue('id')),
        globalCount: conn?.getLinkedRecord('pageInfo')?.getValue('globalCount'),
      };
    });
    return list;
  };

  const remove = (environment: ReturnType<typeof createMockEnvironment>, id: string, options?: { decrementWhenNotLoaded?: boolean }) => {
    commitLocalUpdate(environment, (store) => deleteNodeFromId(store, OBJECT_ID, KEY, undefined, id, options));
  };

  it('should remove a loaded node and lower the total', () => {
    const environment = setupList(['ref-1', 'ref-2'], 20);
    remove(environment, 'ref-1');
    expect(readList(environment)).toEqual({ ids: ['ref-2'], globalCount: 19 });
  });

  it('should keep the total when the node is not loaded, by default', () => {
    const environment = setupList(['ref-1', 'ref-2'], 20);
    remove(environment, 'ref-15');
    expect(readList(environment)).toEqual({ ids: ['ref-1', 'ref-2'], globalCount: 20 });
  });

  it('should lower the total when the node is not loaded, if asked', () => {
    const environment = setupList(['ref-1', 'ref-2'], 20);
    remove(environment, 'ref-15', { decrementWhenNotLoaded: true });
    expect(readList(environment)).toEqual({ ids: ['ref-1', 'ref-2'], globalCount: 19 });
  });

  it('should remove a loaded node and lower the total only once, if asked', () => {
    const environment = setupList(['ref-1', 'ref-2'], 20);
    remove(environment, 'ref-1', { decrementWhenNotLoaded: true });
    expect(readList(environment)).toEqual({ ids: ['ref-2'], globalCount: 19 });
  });

  it('should never lower the total below 0', () => {
    const environment = setupList([], 0);
    remove(environment, 'ref-15', { decrementWhenNotLoaded: true });
    expect(readList(environment)).toEqual({ ids: [], globalCount: 0 });
  });
});
