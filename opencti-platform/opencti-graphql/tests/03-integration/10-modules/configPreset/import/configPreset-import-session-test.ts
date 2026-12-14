import { afterEach, describe, expect, it, vi } from 'vitest';
import gql from 'graphql-tag';
import { buildZip, CUSTOM_THEME_ID, validBundleFiles } from '../../../../utils/configPresetBundle';
import { createUploadFromBuffer, queryAsAdmin, queryAsAdminWithSuccess, queryAsUserIsExpectedForbidden } from '../../../../utils/testQueryHelper';
import { previewConfigPresetAsAdmin } from '../../../../utils/configPresetPreview';
import { ADMIN_USER, testContext, USER_EDITOR } from '../../../../utils/testQuery';
import { getClientBase, lockResource, redisSetConfigPresetImportSession } from '../../../../../src/database/redis';
import { CONFIG_PRESET_IMPORT_LOCK_KEY } from '../../../../../src/modules/configPreset/import/configPreset-import-lock';
import * as sessionDomain from '../../../../../src/modules/configPreset/import/configPreset-import-session-domain';
import { applyConfigPresetImportEvent, applyConfigPresetImportRunEvent } from '../../../../../src/modules/configPreset/import/configPreset-import-session-domain';
import * as fileStorage from '../../../../../src/database/file-storage';
import * as rawFileStorage from '../../../../../src/database/raw-file-storage';
import * as documentDomain from '../../../../../src/modules/internal/document/document-domain';
import { getConfigPresetPlatformId } from '../../../../../src/modules/configPreset/import/configPreset-import-utils';

const SESSION_FIELDS = 'status file_id revision selections { type items excluded_items item_modes { key mode } } started_at total available_events results { key } outcome';

const UPLOAD_MUTATION = gql`mutation ConfigPresetSessionUpload($file: Upload!) { configPresetImportUpload(file: $file) { id } }`;
const SESSION_QUERY = gql(`query ConfigPresetSession { configPresetImportSession { ${SESSION_FIELDS} } }`);
const SAVE_MUTATION = gql(`
  mutation ConfigPresetSessionSave($file_id: ID!, $selections: [ConfigPresetSelectionInput!]!, $revision: Int!) {
    configPresetImportSessionSave(file_id: $file_id, selections: $selections, revision: $revision) { ${SESSION_FIELDS} }
  }
`);
const CLEAR_MUTATION = gql`mutation ConfigPresetSessionClear($delete_file: Boolean) { configPresetImportSessionClear(delete_file: $delete_file) }`;

const upload = async () => {
  const content = await buildZip(validBundleFiles());
  const result = await queryAsAdminWithSuccess({ query: UPLOAD_MUTATION, variables: { file: createUploadFromBuffer(content, 'bundle.zip') } });
  return result.data?.configPresetImportUpload.id as string;
};
const readSession = async () => (await queryAsAdminWithSuccess({ query: SESSION_QUERY })).data?.configPresetImportSession;
const zipExists = async (fileId: string) => (await previewConfigPresetAsAdmin(fileId, 'openCTI_version')).errors === undefined;
const selections = [{ type: 'messages', items: ['banner'] }, { type: 'branding', excluded_items: [CUSTOM_THEME_ID] }];

describe('Config preset import session', () => {
  afterEach(async () => {
    vi.restoreAllMocks();
    await queryAsAdmin({ query: CLEAR_MUTATION, variables: { delete_file: true } });
    // An applying session is cleared through the store, no event leaves it
    await getClientBase().del(`config_preset_import_session_${ADMIN_USER.id}`);
    // The uploads a test left behind, when it made the cleanup of the previous ones fail
    const pending = await documentDomain.allFilesForPaths(testContext, ADMIN_USER, ['config_preset/import']);
    for (let i = 0; i < pending.length; i += 1) {
      await fileStorage.deleteFile(testContext, ADMIN_USER, pending[i].id, { forceDelete: true });
    }
  });

  it('has no session before any upload', async () => {
    expect(await readSession()).toBeNull();
  });

  it('creates a draft session on upload, and a new upload replaces it with an empty selection', async () => {
    const first = await upload();
    const session = await readSession();
    expect(session).toMatchObject({ status: 'DRAFT', file_id: first, revision: 0, selections: [], started_at: null, total: 0, results: [], outcome: null });
    expect(session.available_events).toEqual(['UPLOAD', 'SAVE', 'START_OVER', 'START']);
    await queryAsAdminWithSuccess({ query: SAVE_MUTATION, variables: { file_id: first, selections, revision: 1 } });
    const second = await upload();
    expect(await readSession()).toMatchObject({ status: 'DRAFT', file_id: second, revision: 0, selections: [] });
  });

  it('saves the selection and ignores a lower revision', async () => {
    const fileId = await upload();
    const saved = await queryAsAdminWithSuccess({ query: SAVE_MUTATION, variables: { file_id: fileId, selections, revision: 2 } });
    expect(saved.data?.configPresetImportSessionSave).toMatchObject({
      revision: 2,
      selections: [{ type: 'messages', items: ['banner'], excluded_items: null, item_modes: null }, { type: 'branding', items: null, excluded_items: [CUSTOM_THEME_ID], item_modes: null }],
    });
    const stale = await queryAsAdminWithSuccess({ query: SAVE_MUTATION, variables: { file_id: fileId, selections: [], revision: 1 } });
    expect(stale.data?.configPresetImportSessionSave).toMatchObject({ revision: 2, selections: expect.any(Array) });
    expect(stale.data?.configPresetImportSessionSave.selections).toHaveLength(2);
  });

  it('saves the mode of the items that have one, null for a type that has none', async () => {
    const fileId = await upload();
    const withMode = [{ type: 'messages', items: ['banner'] }, { type: 'branding', excluded_items: [], item_modes: [{ key: CUSTOM_THEME_ID, mode: 'COPY' }] }];
    const saved = await queryAsAdminWithSuccess({ query: SAVE_MUTATION, variables: { file_id: fileId, selections: withMode, revision: 1 } });
    expect(saved.data?.configPresetImportSessionSave.selections).toMatchObject([{ type: 'messages', item_modes: null }, { type: 'branding', item_modes: [{ key: CUSTOM_THEME_ID, mode: 'COPY' }] }]);
    expect((await readSession()).selections).toMatchObject([{ type: 'messages', item_modes: null }, { type: 'branding', item_modes: [{ key: CUSTOM_THEME_ID, mode: 'COPY' }] }]);
  });

  it('refuses a save without a session and for another file', async () => {
    const withoutSession = await queryAsAdmin({ query: SAVE_MUTATION, variables: { file_id: 'config_preset/import/x/y.zip', selections, revision: 1 } });
    expect(withoutSession.errors?.[0].message).toContain('not available');
    await upload();
    const otherFile = await queryAsAdmin({ query: SAVE_MUTATION, variables: { file_id: 'config_preset/import/x/y.zip', selections, revision: 1 } });
    expect(otherFile.errors?.[0].extensions?.data).toMatchObject({ reason: 'file_missing' });
  });

  it('clears the session, and the pending zip only with delete_file', async () => {
    const kept = await upload();
    await queryAsAdminWithSuccess({ query: CLEAR_MUTATION, variables: { delete_file: false } });
    expect(await readSession()).toBeNull();
    expect(await zipExists(kept)).toBe(true);
    const deleted = await upload();
    await queryAsAdminWithSuccess({ query: CLEAR_MUTATION, variables: { delete_file: true } });
    expect(await readSession()).toBeNull();
    expect(await zipExists(deleted)).toBe(false);
  });

  // A session stored as applying is read as applying while the import lock is held (see the running and interrupted tests)
  it('refuses an upload while applying, before storing anything', async () => {
    const fileId = await upload();
    await applyConfigPresetImportEvent(testContext, ADMIN_USER, 'START', { started_at: new Date().toISOString(), total: 1, type_totals: [], selections: [] });
    const lock = await lockResource([CONFIG_PRESET_IMPORT_LOCK_KEY]);
    try {
      expect((await readSession()).status).toEqual('APPLYING');
      const content = await buildZip(validBundleFiles());
      const result = await queryAsAdmin({ query: UPLOAD_MUTATION, variables: { file: createUploadFromBuffer(content, 'other.zip') } });
      expect(result.errors?.[0].message).toContain('An import is in progress');
      expect(await zipExists(fileId)).toBe(true);
      expect((await readSession()).file_id).toEqual(fileId);
    } finally {
      await lock.unlock();
    }
  });

  it('reads a session of another platform, of an unknown version or status, or unreadable, as no session', async () => {
    await upload();
    const key = `config_preset_import_session_${ADMIN_USER.id}`;
    const session = JSON.parse((await getClientBase().get(key))!);
    const platformId = await getConfigPresetPlatformId(testContext);
    expect(session.platform_id).toEqual(platformId);
    await redisSetConfigPresetImportSession(ADMIN_USER.id, { ...session, platform_id: 'another-platform' });
    expect(await readSession()).toBeNull();
    await redisSetConfigPresetImportSession(ADMIN_USER.id, { ...session, v: 99 });
    expect(await readSession()).toBeNull();
    await redisSetConfigPresetImportSession(ADMIN_USER.id, { ...session, status: 'UNKNOWN' });
    expect(await readSession()).toBeNull();
    await getClientBase().set(key, '{ not json');
    expect(await readSession()).toBeNull();
    await redisSetConfigPresetImportSession(ADMIN_USER.id, session);
    expect(await readSession()).toMatchObject({ status: 'DRAFT' });
  });

  it('does not lose the applying state with two concurrent writes of the same session', async () => {
    const fileId = await upload();
    const start = applyConfigPresetImportEvent(testContext, ADMIN_USER, 'START', { started_at: new Date().toISOString(), total: 1, type_totals: [], selections: [] });
    const save = applyConfigPresetImportEvent(testContext, ADMIN_USER, 'SAVE', { file_id: fileId, selections: [], revision: 9 });
    await Promise.allSettled([start, save]);
    const lock = await lockResource([CONFIG_PRESET_IMPORT_LOCK_KEY]);
    try {
      expect((await readSession()).status).toEqual('APPLYING');
    } finally {
      await lock.unlock();
    }
  });

  it('keeps the session with a TTL of 30 days', async () => {
    await upload();
    const ttl = await getClientBase().ttl(`config_preset_import_session_${ADMIN_USER.id}`);
    expect(ttl).toBeGreaterThan(29 * 24 * 60 * 60);
    expect(ttl).toBeLessThanOrEqual(30 * 24 * 60 * 60);
  });

  describe('the results of a run', () => {
    const startedAt = '2026-01-01T00:00:00.000Z';
    const resultsKey = (at = startedAt) => `config_preset_import_{${ADMIN_USER.id}_${at}}_results`;
    const result = (key: string) => ({ type: 'labels', key, status: 'CREATED' as const, reason: null });
    const startRun = async () => {
      await upload();
      await applyConfigPresetImportEvent(testContext, ADMIN_USER, 'START', { started_at: startedAt, total: 3, type_totals: [], selections: [] });
    };
    const storedSession = async () => JSON.parse((await getClientBase().get(`config_preset_import_session_${ADMIN_USER.id}`))!);

    it('are appended to a list of their own, in order, and the stored session does not hold them', async () => {
      await startRun();
      const keys = ['a', 'b', 'c'];
      for (let i = 0; i < keys.length; i += 1) {
        expect(await applyConfigPresetImportRunEvent(testContext, ADMIN_USER, startedAt, 'ITEM_PROCESSED', { results: [result(keys[i])] })).toBe(true);
      }
      expect((await storedSession()).results).toEqual([]);
      expect(await getClientBase().llen(resultsKey())).toBe(3);
      const lock = await lockResource([CONFIG_PRESET_IMPORT_LOCK_KEY]);
      try {
        const session = await readSession();
        expect(session.status).toEqual('APPLYING');
        expect(session.results.map(({ key }: { key: string }) => key)).toEqual(keys);
      } finally {
        await lock.unlock();
      }
    });

    it('are appended by batch in one write: in order, counted by type and outcome, the problems kept apart', async () => {
      await startRun();
      const batch = [
        result('a'),
        { type: 'labels', key: 'b', status: 'FAILED' as const, reason: 'no' },
        result('c'),
        { type: 'messages', key: 'd', status: 'OVERWRITTEN' as const, reason: null },
      ];
      expect(await applyConfigPresetImportRunEvent(testContext, ADMIN_USER, startedAt, 'ITEM_PROCESSED', { results: batch })).toBe(true);
      expect(await applyConfigPresetImportRunEvent(testContext, ADMIN_USER, startedAt, 'ITEM_PROCESSED', { results: [result('e')] })).toBe(true);
      const stored = (await getClientBase().lrange(resultsKey(), 0, -1)).map((raw) => JSON.parse(raw).key);
      expect(stored).toEqual(['a', 'b', 'c', 'd', 'e']);
      const tag = `{${ADMIN_USER.id}_${startedAt}}`;
      expect(await getClientBase().hgetall(`config_preset_import_${tag}_counts`)).toEqual({ 'labels|created': '3', 'labels|failed': '1', 'messages|overwritten': '1' });
      expect((await getClientBase().lrange(`config_preset_import_${tag}_problems_labels`, 0, -1)).map((raw) => JSON.parse(raw).key)).toEqual(['b']);
    });

    describe('as the screens read them', () => {
      const PROGRESS_QUERY = gql(`query ConfigPresetSessionProgress {
        configPresetImportSession {
          status processed type_counts { type type_label created overwritten unchanged skipped failed } problems { key status } recent { key }
        }
      }`);
      const readProgress = async () => (await queryAsAdminWithSuccess({ query: PROGRESS_QUERY })).data?.configPresetImportSession;
      const append = (type: string, key: string, status: 'CREATED' | 'OVERWRITTEN' | 'SKIPPED' | 'FAILED', code: string | null = null) => {
        return applyConfigPresetImportRunEvent(testContext, ADMIN_USER, startedAt, 'ITEM_PROCESSED', { results: [{ type, key, status, reason: status === 'FAILED' ? 'no' : null, code }] });
      };

      it('give the counts by type, the first problems of each type and the last items, whatever the number of results', async () => {
        await startRun();
        for (let i = 0; i < 120; i += 1) {
          await append('labels', `ok-${i}`, 'CREATED');
        }
        for (let i = 0; i < 105; i += 1) {
          await append('labels', `ko-${i}`, 'FAILED');
        }
        await append('labels', 'same', 'SKIPPED', 'unchanged');
        await append('messages', 'late', 'FAILED');
        await append('messages', 'banner', 'OVERWRITTEN');
        const progress = await readProgress();
        expect(progress.processed).toBe(228);
        expect(progress.type_counts).toHaveLength(2);
        expect(progress.type_counts.find(({ type }: { type: string }) => type === 'labels')).toMatchObject({
          type_label: 'Labels', created: 120, overwritten: 0, unchanged: 1, skipped: 0, failed: 105,
        });
        expect(progress.type_counts.find(({ type }: { type: string }) => type === 'messages')).toMatchObject({ overwritten: 1, created: 0, failed: 1 });
        // Twenty problems per type at most, in the order of processing: a type processed late still lists its own
        const keys = progress.problems.map(({ key }: { key: string }) => key);
        expect(keys).toHaveLength(21);
        expect(keys.filter((key: string) => key.startsWith('ko-'))).toEqual(Array.from({ length: 20 }, (_, i) => `ko-${i}`));
        expect(keys).toContain('late');
        expect(progress.recent.map(({ key }: { key: string }) => key)).toEqual(['ko-98', 'ko-99', 'ko-100', 'ko-101', 'ko-102', 'ko-103', 'ko-104', 'same', 'late', 'banner']);
        expect(await getClientBase().llen(`config_preset_import_{${ADMIN_USER.id}_${startedAt}}_results`)).toBe(228);
      });

      it('are summarized from the results of a session that kept them inside it', async () => {
        await startRun();
        const session = await storedSession();
        const inline = [
          { type: 'labels', key: 'a', status: 'CREATED', reason: null },
          { type: 'labels', key: 'b', status: 'FAILED', reason: 'no' },
        ];
        await redisSetConfigPresetImportSession(ADMIN_USER.id, { ...session, status: 'FINISHED', outcome: 'COMPLETED', results: inline });
        const progress = await readProgress();
        expect(progress.processed).toBe(2);
        expect(progress.type_counts).toMatchObject([{ type: 'labels', created: 1, failed: 1 }]);
        expect(progress.problems).toEqual([{ key: 'b', status: 'FAILED' }]);
      });

      it('are empty for a draft', async () => {
        await upload();
        expect(await readProgress()).toMatchObject({ status: 'DRAFT', processed: 0, type_counts: [], problems: [], recent: [] });
      });

      it('are deleted with the results when the run goes away', async () => {
        await startRun();
        await append('labels', 'a', 'FAILED');
        await applyConfigPresetImportRunEvent(testContext, ADMIN_USER, startedAt, 'ABORT', { reason: null, message: 'test' });
        const tag = `{${ADMIN_USER.id}_${startedAt}}`;
        expect(await getClientBase().exists(`config_preset_import_${tag}_results`, `config_preset_import_${tag}_problems_labels`, `config_preset_import_${tag}_counts`)).toBe(0);
      });
    });

    it('keep the list with a TTL of 30 days, and after the end of the run', async () => {
      await startRun();
      await applyConfigPresetImportRunEvent(testContext, ADMIN_USER, startedAt, 'ITEM_PROCESSED', { results: [result('a')] });
      const ttl = await getClientBase().ttl(resultsKey());
      expect(ttl).toBeGreaterThan(29 * 24 * 60 * 60);
      await applyConfigPresetImportRunEvent(testContext, ADMIN_USER, startedAt, 'FINISH', { outcome: 'COMPLETED', counts: { created: 1, overwritten: 0, skipped: 0, failed: 0 }, report_id: null });
      const session = await readSession();
      expect(session).toMatchObject({ status: 'FINISHED', outcome: 'COMPLETED' });
      expect(session.results).toMatchObject([{ key: 'a' }]);
    });

    it('are read from the session of a version that stored them inside it', async () => {
      await startRun();
      const session = await storedSession();
      await redisSetConfigPresetImportSession(ADMIN_USER.id, { ...session, status: 'FINISHED', outcome: 'COMPLETED', results: [result('old-1'), result('old-2')] });
      expect((await readSession()).results).toMatchObject([{ key: 'old-1' }, { key: 'old-2' }]);
    });

    it('are skipped for a run that does not own the session, and no list is created', async () => {
      await startRun();
      const other = '2020-01-01T00:00:00.000Z';
      expect(await applyConfigPresetImportRunEvent(testContext, ADMIN_USER, other, 'ITEM_PROCESSED', { results: [result('x')] })).toBe(false);
      expect(await getClientBase().exists(resultsKey(other))).toBe(0);
    });

    it('are deleted with the session, when it is closed, and when the import goes back to the draft', async () => {
      await startRun();
      await applyConfigPresetImportRunEvent(testContext, ADMIN_USER, startedAt, 'ITEM_PROCESSED', { results: [result('a')] });
      await applyConfigPresetImportRunEvent(testContext, ADMIN_USER, startedAt, 'ABORT', { reason: null, message: 'test' });
      expect(await getClientBase().exists(resultsKey())).toBe(0);
      expect(await readSession()).toMatchObject({ status: 'DRAFT', started_at: null, results: [] });
      await applyConfigPresetImportEvent(testContext, ADMIN_USER, 'START', { started_at: startedAt, total: 1, type_totals: [], selections: [] });
      await applyConfigPresetImportRunEvent(testContext, ADMIN_USER, startedAt, 'ITEM_PROCESSED', { results: [result('b')] });
      await applyConfigPresetImportRunEvent(testContext, ADMIN_USER, startedAt, 'FINISH', { outcome: 'COMPLETED', counts: { created: 1, overwritten: 0, skipped: 0, failed: 0 }, report_id: null });
      await queryAsAdminWithSuccess({ query: CLEAR_MUTATION, variables: { delete_file: true } });
      expect(await getClientBase().exists(resultsKey())).toBe(0);
      expect(await readSession()).toBeNull();
    });
  });

  it('keeps a new upload when a previous one cannot be deleted', async () => {
    const previous = await upload();
    vi.spyOn(fileStorage, 'deleteFile').mockRejectedValueOnce(new Error('storage down'));
    const uploaded = await upload();
    expect(uploaded).not.toEqual(previous);
    expect(await readSession()).toMatchObject({ status: 'DRAFT', file_id: uploaded });
  });

  it('keeps a new upload when the previous ones cannot be listed', async () => {
    await upload();
    vi.spyOn(documentDomain, 'allFilesForPaths').mockRejectedValueOnce(new Error('elastic down'));
    const uploaded = await upload();
    expect(await readSession()).toMatchObject({ status: 'DRAFT', file_id: uploaded });
  });

  it('deletes the upload when the session refuses it', async () => {
    vi.spyOn(sessionDomain, 'applyConfigPresetImportEvent').mockRejectedValueOnce(new Error('redis down'));
    const content = await buildZip(validBundleFiles());
    const { errors } = await queryAsAdmin({ query: UPLOAD_MUTATION, variables: { file: createUploadFromBuffer(content, 'bundle.zip') } });
    expect(errors?.[0].message).toContain('redis down');
    expect(await documentDomain.allFilesForPaths(testContext, ADMIN_USER, ['config_preset/import'])).toHaveLength(0);
    expect(await readSession()).toBeNull();
  });

  it('returns the refusal of the session even when the refused upload cannot be deleted', async () => {
    vi.spyOn(sessionDomain, 'applyConfigPresetImportEvent').mockRejectedValueOnce(new Error('redis down'));
    vi.spyOn(fileStorage, 'deleteFile').mockRejectedValueOnce(new Error('storage down'));
    const content = await buildZip(validBundleFiles());
    const { errors } = await queryAsAdmin({ query: UPLOAD_MUTATION, variables: { file: createUploadFromBuffer(content, 'bundle.zip') } });
    expect(errors?.[0].message).toContain('redis down');
    expect(await readSession()).toBeNull();
  });

  it('answers a missing file when the stored zip cannot be downloaded', async () => {
    const fileId = await upload();
    vi.spyOn(rawFileStorage, 'downloadFile').mockResolvedValueOnce(null as never);
    const { errors } = await previewConfigPresetAsAdmin(fileId, 'openCTI_version');
    expect(errors?.[0].extensions?.data).toMatchObject({ reason: 'file_missing' });
  });

  it('clears the session even when the pending zip cannot be deleted', async () => {
    const fileId = await upload();
    vi.spyOn(fileStorage, 'deleteFile').mockRejectedValueOnce(new Error('storage down'));
    await queryAsAdminWithSuccess({ query: CLEAR_MUTATION, variables: { delete_file: true } });
    expect(await readSession()).toBeNull();
    expect(await zipExists(fileId)).toBe(true);
  });

  it('refuses the session query and mutations to a user without BYPASS', async () => {
    await queryAsUserIsExpectedForbidden(USER_EDITOR, { query: SESSION_QUERY });
    await queryAsUserIsExpectedForbidden(USER_EDITOR, { query: SAVE_MUTATION, variables: { file_id: 'x', selections: [], revision: 1 } });
    await queryAsUserIsExpectedForbidden(USER_EDITOR, { query: CLEAR_MUTATION, variables: { delete_file: true } });
  });
});
