import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import gql from 'graphql-tag';
import { buildZip, validBundleFiles } from '../../../../utils/configPresetBundle';
import { createUploadFromBuffer, queryAsAdmin, queryAsAdminWithSuccess } from '../../../../utils/testQueryHelper';
import { ADMIN_USER, testContext } from '../../../../utils/testQuery';
import { getSettings, setPlatformBootstrapStatus, settingsEditField } from '../../../../../src/domain/settings';
import * as userDomain from '../../../../../src/modules/user/user-domain';
import { CONFIG_PRESET_FAMILIES } from '../../../../../src/modules/configPreset/configPreset-registry';
import { isConfigPresetImportLocked } from '../../../../../src/modules/configPreset/import/configPreset-import-lock';

// The wizard starts the import and follows its session: the start answers once the session is applying, whatever the size of the bundle.

const UPLOAD_MUTATION = gql`mutation ConfigPresetStartUpload($file: Upload!) { configPresetImportUpload(file: $file) { id } }`;
const START_MUTATION = gql`
  mutation ConfigPresetStartImport($file_id: ID!, $selections: [ConfigPresetSelectionInput!]!) {
    configPresetImportStart(file_id: $file_id, selections: $selections) { status file_id total abort_error { reason message } }
  }
`;
const SESSION_QUERY = gql`query ConfigPresetStartSession { configPresetImportSession { status file_id outcome abort_error { reason message } } }`;
const SETTINGS_QUERY = gql`query ConfigPresetStartSettings { settings { id platform_banner_text platform_banner_level } }`;

const upload = async () => {
  const result = await queryAsAdminWithSuccess({ query: UPLOAD_MUTATION, variables: { file: createUploadFromBuffer(await buildZip(validBundleFiles()), 'bundle.zip') } });
  return result.data?.configPresetImportUpload.id as string;
};
const start = (fileId: string) => queryAsAdmin({ query: START_MUTATION, variables: { file_id: fileId, selections: [{ type: 'messages' }] } });
const readSession = async () => (await queryAsAdminWithSuccess({ query: SESSION_QUERY })).data?.configPresetImportSession;
const messagesImporter = () => CONFIG_PRESET_FAMILIES.find((family) => family.id === 'messages')!.importer!;

describe('Config preset import: the import started in the background', () => {
  let before: { platform_banner_text: string | null; platform_banner_level: string | null };

  beforeEach(async () => {
    before = (await queryAsAdminWithSuccess({ query: SETTINGS_QUERY })).data?.settings;
  });

  afterEach(async () => {
    vi.restoreAllMocks();
    await vi.waitFor(async () => expect(await isConfigPresetImportLocked()).toBe(false), { timeout: 20_000 });
    const settings = await getSettings(testContext);
    await settingsEditField(testContext, ADMIN_USER, settings.id, [
      { key: 'platform_banner_text', value: [before.platform_banner_text ?? ''] },
      { key: 'platform_banner_level', value: [before.platform_banner_level ?? ''] },
    ]);
    await setPlatformBootstrapStatus(testContext, ADMIN_USER, 'pending');
    await queryAsAdmin({ query: gql`mutation ConfigPresetStartClear { configPresetImportSessionClear(delete_file: true) }` });
  }, 60_000);

  it('answers with the session once it is applying, and the import goes on to its end', async () => {
    const fileId = await upload();
    let release!: () => void;
    const released = new Promise<void>((resolve) => {
      release = resolve;
    });
    const apply = messagesImporter().apply;
    vi.spyOn(messagesImporter(), 'apply').mockImplementation(async (...args) => {
      await released;
      return apply(...args);
    });
    const { data, errors } = await start(fileId);
    expect(errors).toBeUndefined();
    expect(data?.configPresetImportStart).toMatchObject({ status: 'APPLYING', file_id: fileId, abort_error: null });
    expect(data?.configPresetImportStart.total).toBeGreaterThan(0);
    release();
    await vi.waitFor(async () => expect((await readSession()).status).toBe('FINISHED'), { timeout: 20_000, interval: 200 });
    expect((await readSession()).outcome).toBe('COMPLETED');
  });

  it('keeps on the session the error of an import that stops before its first item, until the next start', async () => {
    const fileId = await upload();
    // Thrown once the session is applying: the start has answered by then. Not only once: a run still computing in the background (left by
    // another test file) can read a user too, and would take the only failure
    const missingUser = vi.spyOn(userDomain, 'resolveUserByIdFromCache').mockResolvedValue(undefined as never);
    const { errors } = await start(fileId);
    expect(errors).toBeUndefined();
    await vi.waitFor(async () => expect((await readSession()).status).toBe('DRAFT'), { timeout: 20_000, interval: 200 });
    missingUser.mockRestore();
    expect((await readSession()).abort_error.message).toContain('The user who started the import no longer exists');
    // The session leaves applying before the lock is released: the lock follows shortly
    await vi.waitFor(async () => expect(await isConfigPresetImportLocked()).toBe(false), { timeout: 5000, interval: 100 });
    const again = await start(fileId);
    expect(again.data?.configPresetImportStart.abort_error).toBeNull();
  });

  it('refuses at once an import that cannot start, and leaves the session as it was', async () => {
    const first = await upload();
    // Another upload replaced the zip
    await upload();
    const { errors } = await start(first);
    expect(errors?.[0].extensions?.data).toMatchObject({ reason: 'file_missing' });
    expect(await readSession()).toMatchObject({ status: 'DRAFT', abort_error: null });
  });
});
