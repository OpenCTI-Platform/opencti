import { afterAll, describe, expect, it } from 'vitest';
import { gunzipSync } from 'node:zlib';
import gql from 'graphql-tag';
import { buildZip, validBundleFiles } from '../../../../utils/configPresetBundle';
import { createUploadFromBuffer, queryAsAdmin, queryAsAdminWithSuccess } from '../../../../utils/testQueryHelper';
import { previewConfigPresetAsAdmin } from '../../../../utils/configPresetPreview';
import { ADMIN_USER, testContext } from '../../../../utils/testQuery';
import { getClientBase } from '../../../../../src/database/redis';
import { setPlatformBootstrapStatus } from '../../../../../src/domain/settings';

// Each change of the selection starts a dry run in the background; the wizard follows it, then reads its results.

const UPLOAD_MUTATION = gql`mutation ConfigPresetDryRunRunUpload($file: Upload!) { configPresetImportUpload(file: $file) { id } }`;
const RUN_FIELDS = 'run_id kind file_id status percent error_reason error_message';
const START_MUTATION = gql`
  mutation ConfigPresetDryRunRunStart(
    $file_id: ID!
    $selections: [ConfigPresetSelectionInput!]!
    $credentials: [ConfigPresetItemCredentialsInput!]
  ) {
    configPresetImportDryRunStart(file_id: $file_id, selections: $selections, credentials: $credentials) { ${RUN_FIELDS} }
  }
`;
const RESULT_QUERY = gql`
  query ConfigPresetDryRunRunResult($file_id: ID!, $run_id: ID!) { configPresetImportDryRunResult(file_id: $file_id, run_id: $run_id) { type key status reason code } }
`;
const LEGACY_MUTATION = gql`
  mutation ConfigPresetDryRunRunLegacy($file_id: ID!, $selections: [ConfigPresetSelectionInput!]!) {
    configPresetImport(file_id: $file_id, selections: $selections, dry_run: true) { results { type key status reason code } }
  }
`;
const PREVIEW_FIELDS = 'types { key lockedByEnterpriseEdition items { key expected { status reason code } } }';

const upload = async () => {
  const result = await queryAsAdminWithSuccess({ query: UPLOAD_MUTATION, variables: { file: createUploadFromBuffer(await buildZip(validBundleFiles()), 'bundle.zip') } });
  return result.data?.configPresetImportUpload.id as string;
};
const start = async (fileId: string, selections: unknown[], credentials?: unknown[]) => {
  return (await queryAsAdminWithSuccess({ query: START_MUTATION, variables: { file_id: fileId, selections, credentials } })).data?.configPresetImportDryRunStart;
};
const readResults = async (fileId: string, runId: string) => {
  return (await queryAsAdminWithSuccess({ query: RESULT_QUERY, variables: { file_id: fileId, run_id: runId } })).data?.configPresetImportDryRunResult;
};
const byKey = (results: { type: string; key: string }[]) => [...results].sort((a, b) => `${a.type}/${a.key}`.localeCompare(`${b.type}/${b.key}`));

describe('Config preset import: the dry run computed in the background', () => {
  afterAll(async () => {
    await queryAsAdmin({ query: gql`mutation ConfigPresetDryRunRunClear { configPresetImportSessionClear(delete_file: true) }` });
    await setPlatformBootstrapStatus(testContext, ADMIN_USER, 'pending');
  }, 60_000);

  it('answers a small dry run as done at once, with the results of the dry run that waits', async () => {
    const fileId = await upload();
    const selections = [{ type: 'messages' }, { type: 'branding' }];
    const run = await start(fileId, selections);
    expect(run).toMatchObject({ kind: 'DRY_RUN', file_id: fileId, status: 'DONE', percent: 100 });
    const results = await readResults(fileId, run.run_id);
    const legacy = (await queryAsAdminWithSuccess({ query: LEGACY_MUTATION, variables: { file_id: fileId, selections } })).data?.configPresetImport.results;
    expect(results.length).toBeGreaterThan(0);
    expect(byKey(results)).toEqual(byKey(legacy));
  });

  it('gives in the preview the results of the dry run of everything, so that the first one of a new upload is not sent', async () => {
    const fileId = await upload();
    const preview = (await previewConfigPresetAsAdmin(fileId, PREVIEW_FIELDS)).preview;
    const types = (preview.types as { key: string; lockedByEnterpriseEdition: boolean; items: { key: string; expected: object }[] }[])
      .filter((type) => !type.lockedByEnterpriseEdition && type.items.length > 0);
    const run = await start(fileId, types.map(({ key }) => ({ type: key })));
    expect(run.status).toBe('DONE');
    const expected = types.flatMap((type) => type.items.map((item) => ({ type: type.key, key: item.key, ...item.expected })));
    expect(byKey(await readResults(fileId, run.run_id))).toEqual(byKey(expected));
  });

  it('keeps no credential in Redis, neither in the state nor in the results', async () => {
    const fileId = await upload();
    const secret = 'dry-run-secret-that-must-not-be-stored';
    const run = await start(fileId, [{ type: 'messages' }], [{ type: 'messages', key: 'banner', values: [{ key: 'token', secret }] }]);
    expect(run.status).toBe('DONE');
    const state = await getClientBase().get(`config_preset_import_run_{${run.run_id}}_state`);
    const result = await getClientBase().getBuffer(`config_preset_import_run_{${run.run_id}}_result`);
    expect(state).not.toContain(secret);
    expect(gunzipSync(result!).toString()).not.toContain(secret);
  });

  it('serves only the results of the last dry run of the file', async () => {
    const fileId = await upload();
    const first = await start(fileId, [{ type: 'messages' }]);
    const second = await start(fileId, [{ type: 'branding' }]);
    expect(await readResults(fileId, first.run_id)).toBeNull();
    expect((await readResults(fileId, second.run_id)).every(({ type }: { type: string }) => type !== 'messages')).toBe(true);
  });

  it('renews the preview of the file with each dry run, so that its pages outlive a long work on the selection', async () => {
    const fileId = await upload();
    await previewConfigPresetAsAdmin(fileId, 'openCTI_version');
    const pointer = `config_preset_import_run_current_${ADMIN_USER.id}_PREVIEW`;
    await getClientBase().expire(pointer, 5);
    await start(fileId, [{ type: 'messages' }]);
    expect(await getClientBase().ttl(pointer)).toBeGreaterThan(60);
  });

  it('fails a dry run of a selection that cannot be imported, with its message', async () => {
    const fileId = await upload();
    const run = await start(fileId, [{ type: 'messages', items: [] }]);
    expect(run.status).toBe('FAILED');
    expect(run.error_message).toBe('Select at least one configuration item to import');
  });
});
