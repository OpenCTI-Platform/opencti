import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import gql from 'graphql-tag';
import { Readable } from 'node:stream';
import { ADMIN_USER, API_URI, generateBasicAuth, getAuthUser, testContext, USER_CONNECTOR, USER_EDITOR } from '../../utils/testQuery';
import { queryAsAdminWithSuccess } from '../../utils/testQueryHelper';
import { basePath } from '../../../src/config/conf';
import { deleteFile, loadFile, uploadToStorage } from '../../../src/database/file-storage';
import { internalLoadById } from '../../../src/database/middleware-loader';

const MALWARE_ADD = gql`
  mutation ImportPendingStorageTestMalwareAdd($input: MalwareAddInput!) {
    malwareAdd(input: $input) {
      id
    }
  }
`;

const MALWARE_DELETE = gql`
  mutation ImportPendingStorageTestMalwareDelete($id: ID!) {
    malwareEdit(id: $id) {
      delete
    }
  }
`;

const NOT_FOUND = 'File not found or restricted';
const ROUTES = ['get', 'view', 'html'] as const;

const storageRead = (route: (typeof ROUTES)[number], fileId: string, authorization?: string) => fetch(`${API_URI}${basePath}/storage/${route}/${encodeURIComponent(fileId)}`, {
  headers: authorization ? { authorization } : {},
});

const workbenchFile = (filename: string) => ({
  createReadStream: () => Readable.from([JSON.stringify({ type: 'bundle', id: 'bundle--00000000-0000-4000-8000-000000000001', objects: [] })]),
  filename,
  mimetype: 'application/json',
  encoding: '7bit',
});

// USER_EDITOR holds KNOWLEDGE only, USER_CONNECTOR also holds KNOWLEDGE_KNASKIMPORT
const editorAuthorization = generateBasicAuth(USER_EDITOR.email, USER_EDITOR.password);
const connectorAuthorization = generateBasicAuth(USER_CONNECTOR.email, USER_CONNECTOR.password);

describe('Storage routes and global analyst workbenches (import/pending)', () => {
  const suffix = Date.now();
  let globalWorkbenchId: string;
  let attachedWorkbenchId: string;
  let globalImportId: string;
  let supportFileId: string;
  let malwareId: string;

  beforeAll(async () => {
    const { data } = await queryAsAdminWithSuccess({ query: MALWARE_ADD, variables: { input: { name: `import-pending-storage-${suffix}` } } });
    malwareId = data.malwareAdd.id;
    const entity = await internalLoadById(testContext, ADMIN_USER, malwareId);
    const globalUpload = await uploadToStorage(testContext, ADMIN_USER, 'import/pending', workbenchFile(`global-workbench-${suffix}.json`), {});
    globalWorkbenchId = globalUpload.upload.id;
    const attachedUpload = await uploadToStorage(testContext, ADMIN_USER, 'import/pending', workbenchFile(`attached-workbench-${suffix}.json`), { entity });
    attachedWorkbenchId = attachedUpload.upload.id;
    const globalImportUpload = await uploadToStorage(testContext, ADMIN_USER, 'import/global', workbenchFile(`global-import-${suffix}.json`), {});
    globalImportId = globalImportUpload.upload.id;
    const supportUpload = await uploadToStorage(testContext, ADMIN_USER, 'support', workbenchFile(`support-file-${suffix}.json`), {});
    supportFileId = supportUpload.upload.id;
  });

  afterAll(async () => {
    // Every cleanup runs, whatever the outcome of the others
    await Promise.allSettled([
      ...[globalWorkbenchId, attachedWorkbenchId, globalImportId, supportFileId]
        .filter((fileId) => !!fileId)
        .map((fileId) => deleteFile(testContext, ADMIN_USER, fileId)),
      malwareId ? queryAsAdminWithSuccess({ query: MALWARE_DELETE, variables: { id: malwareId } }) : Promise.resolve(),
    ]);
  });

  it('stores the workbenches under import/pending', () => {
    expect(globalWorkbenchId).toBe(`import/pending/global-workbench-${suffix}.json`);
    expect(attachedWorkbenchId).toContain('import/pending/');
  });

  describe.each(ROUTES)('/storage/%s', (route) => {
    it('serves a global workbench to an admin', async () => {
      const res = await storageRead(route, globalWorkbenchId, generateBasicAuth());
      expect(res.status).toBe(200);
      await res.arrayBuffer();
    });

    it('serves a global workbench to a user holding the import capability', async () => {
      const res = await storageRead(route, globalWorkbenchId, connectorAuthorization);
      expect(res.status).toBe(200);
      await res.arrayBuffer();
    });

    it('refuses a global workbench to a knowledge user without the import capability', async () => {
      const res = await storageRead(route, globalWorkbenchId, editorAuthorization);
      expect(res.status).toBe(404);
      expect(((await res.json()) as { error: string }).error).toBe(NOT_FOUND);
    });

    it('refuses a global workbench to a knowledge user through a case variant of the path', async () => {
      const variant = globalWorkbenchId.replace(/^import\/pending\//, 'Import/Pending/');
      const adminRes = await storageRead(route, variant, generateBasicAuth());
      expect(adminRes.status).toBe(200);
      await adminRes.arrayBuffer();
      const res = await storageRead(route, variant, editorAuthorization);
      expect(res.status).toBe(404);
      expect(((await res.json()) as { error: string }).error).toBe(NOT_FOUND);
    });

    it('refuses a support file to a knowledge user through a case variant of the path', async () => {
      const variant = supportFileId.replace(/^support\//, 'Support/');
      const adminRes = await storageRead(route, variant, generateBasicAuth());
      expect(adminRes.status).toBe(200);
      await adminRes.arrayBuffer();
      const res = await storageRead(route, variant, editorAuthorization);
      expect(res.status).toBe(404);
      expect(((await res.json()) as { error: string }).error).toBe(NOT_FOUND);
    });

    it('refuses a global workbench to an anonymous caller', async () => {
      const res = await storageRead(route, globalWorkbenchId);
      expect(res.status).toBe(403);
      await res.arrayBuffer();
    });

    it('still serves a workbench attached to an entity to a knowledge user', async () => {
      const res = await storageRead(route, attachedWorkbenchId, editorAuthorization);
      expect(res.status).toBe(200);
      await res.arrayBuffer();
    });
  });

  describe('loadFile', () => {
    it('returns nothing for a global workbench when the user lacks the import capability and dontThrow is set', async () => {
      const editor = await getAuthUser(USER_EDITOR.id);
      expect(await loadFile(testContext, editor, globalWorkbenchId, { dontThrow: true })).toBeUndefined();
      await expect(loadFile(testContext, editor, globalWorkbenchId)).rejects.toThrow(NOT_FOUND);
    });

    it('returns a global workbench to a user holding the import capability', async () => {
      const connector = await getAuthUser(USER_CONNECTOR.id);
      expect((await loadFile(testContext, connector, globalWorkbenchId))?.id).toBe(globalWorkbenchId);
    });

    it('returns an entity workbench to a knowledge user', async () => {
      const editor = await getAuthUser(USER_EDITOR.id);
      expect((await loadFile(testContext, editor, attachedWorkbenchId))?.id).toBe(attachedWorkbenchId);
    });

    it('refuses a global workbench to a knowledge user behind a draft prefix', async () => {
      const editor = await getAuthUser(USER_EDITOR.id);
      expect(await loadFile(testContext, editor, `draft/some-draft/${globalWorkbenchId}`, { dontThrow: true })).toBeUndefined();
      expect(await loadFile(testContext, editor, `draft/a/draft/b/${globalWorkbenchId}`, { dontThrow: true })).toBeUndefined();
    });

    it('refuses a support file to a knowledge user, also through a case variant of the path', async () => {
      const editor = await getAuthUser(USER_EDITOR.id);
      const variant = supportFileId.replace(/^support\//, 'Support/');
      expect(await loadFile(testContext, editor, supportFileId, { dontThrow: true })).toBeUndefined();
      expect(await loadFile(testContext, editor, variant, { dontThrow: true })).toBeUndefined();
    });

    it('refuses a global import to a knowledge user, also through a case variant of the path', async () => {
      const editor = await getAuthUser(USER_EDITOR.id);
      const variant = globalImportId.replace(/^import\/global\//, 'Import/Global/');
      expect(await loadFile(testContext, editor, globalImportId, { dontThrow: true })).toBeUndefined();
      expect(await loadFile(testContext, editor, variant, { dontThrow: true })).toBeUndefined();
      const admin = await getAuthUser(ADMIN_USER.id);
      expect((await loadFile(testContext, admin, variant))?.id).toBe(globalImportId);
    });
  });
});
