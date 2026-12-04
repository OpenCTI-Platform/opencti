import { afterAll, afterEach, beforeAll, describe, expect, it, vi, type MockInstance } from 'vitest';
import { GetObjectCommand, S3Client } from '@aws-sdk/client-s3';
import gql from 'graphql-tag';
import { buildZip, itemFile, validBundleFiles } from '../../../../utils/configPresetBundle';
import { createUploadFromBuffer, queryAsAdmin, queryAsAdminWithSuccess } from '../../../../utils/testQueryHelper';
import { setPlatformBootstrapStatus } from '../../../../../src/domain/settings';
import { ADMIN_USER, testContext } from '../../../../utils/testQuery';
import { getLabelStandardId } from '../../../../../src/modules/label/label-import';
import { CONFIG_PRESET_FAMILIES } from '../../../../../src/modules/configPreset/configPreset-registry';
import { CONFIG_PRESET_IMPORT_PAGED_FROM } from '../../../../../src/modules/configPreset/import/configPreset-import-domain';
import { __resetConfigPresetImportCacheForTests } from '../../../../../src/modules/configPreset/import/configPreset-import-cache';

// The wizard starts the preview, follows its run, then reads its result; the pages are read from the run, on any node.

const PREFIX = 'cppreviewrun';
const COUNT = CONFIG_PRESET_IMPORT_PAGED_FROM + 10;
const LABELS = Array.from({ length: COUNT }, (_, i) => `${PREFIX}${String(i).padStart(3, '0')}`);

const UPLOAD_MUTATION = gql`mutation ConfigPresetPreviewRunUpload($file: Upload!) { configPresetImportUpload(file: $file) { id } }`;
const RUN_FIELDS = 'run_id kind file_id status percent error_reason error_message';
const START_MUTATION = gql`
  mutation ConfigPresetPreviewRunStart($file_id: ID!, $restart: Boolean) { configPresetImportPreviewStart(file_id: $file_id, restart: $restart) { ${RUN_FIELDS} } }
`;
const RUN_QUERY = gql`
  query ConfigPresetPreviewRunState($file_id: ID!) { configPresetImportRun(file_id: $file_id, kind: PREVIEW) { ${RUN_FIELDS} } }
`;
const PREVIEW_FIELDS = 'openCTI_version ignored types { key conflictsCount items { key expected { status } } itemsPageInfo { globalCount hasNextPage } }';
const RESULT_QUERY = gql`
  query ConfigPresetPreviewRunResult($file_id: ID!, $run_id: ID!) { configPresetImportPreviewResult(file_id: $file_id, run_id: $run_id) { ${PREVIEW_FIELDS} } }
`;
const ITEMS_QUERY = gql`
  query ConfigPresetPreviewRunItems($file_id: ID!, $first: Int) {
    configPresetImportItems(file_id: $file_id, type: "labels", first: $first) { pageInfo { globalCount } edges { node { key } } }
  }
`;

const bundleFiles = () => ({
  ...validBundleFiles(),
  ...Object.fromEntries(LABELS.map((value) => [
    `taxonomy/labels/${getLabelStandardId(value)}.json`,
    itemFile('taxonomy.labels', getLabelStandardId(value), { value, color: '#336699' }),
  ])),
});

const upload = async () => {
  const result = await queryAsAdminWithSuccess({ query: UPLOAD_MUTATION, variables: { file: createUploadFromBuffer(await buildZip(bundleFiles()), 'bundle.zip') } });
  return result.data?.configPresetImportUpload.id as string;
};
const start = async (fileId: string, restart?: boolean) => {
  return (await queryAsAdminWithSuccess({ query: START_MUTATION, variables: { file_id: fileId, restart } })).data?.configPresetImportPreviewStart;
};
const readRun = async (fileId: string) => (await queryAsAdminWithSuccess({ query: RUN_QUERY, variables: { file_id: fileId } })).data?.configPresetImportRun;
const readResult = async (fileId: string, runId: string) => {
  return (await queryAsAdminWithSuccess({ query: RESULT_QUERY, variables: { file_id: fileId, run_id: runId } })).data?.configPresetImportPreviewResult;
};
const items = (fileId: string) => queryAsAdmin({ query: ITEMS_QUERY, variables: { file_id: fileId, first: 5 } });
const waitForRun = async (fileId: string, status: string) => {
  await vi.waitFor(async () => expect((await readRun(fileId))?.status).toBe(status), { timeout: 20_000, interval: 100 });
  return readRun(fileId);
};

// The labels are read ahead in prepare: holding it holds the preview
const labelsImporter = () => CONFIG_PRESET_FAMILIES.find((family) => family.id === 'labels')!.importer!;
let heldPrepare: MockInstance | undefined;
const holdPreview = () => {
  let release!: () => void;
  const released = new Promise<void>((resolve) => {
    release = resolve;
  });
  const prepare = labelsImporter().prepare!;
  heldPrepare = vi.spyOn(labelsImporter(), 'prepare').mockImplementation(async (...args) => {
    await released;
    return prepare(...args);
  });
  return release;
};

let storageReads: MockInstance<(command: unknown) => Promise<unknown>>;
const zipReads = () => {
  const count = storageReads.mock.calls.filter(([command]) => command instanceof GetObjectCommand && `${command.input.Key}`.startsWith('config_preset/import/')).length;
  storageReads.mockClear();
  return count;
};

describe('Config preset import: the preview computed in the background', () => {
  beforeAll(() => {
    storageReads = vi.spyOn(S3Client.prototype, 'send') as unknown as typeof storageReads;
  });

  afterEach(() => {
    heldPrepare?.mockRestore();
    heldPrepare = undefined;
  });

  afterAll(async () => {
    storageReads.mockRestore();
    await queryAsAdmin({ query: gql`mutation ConfigPresetPreviewRunClear { configPresetImportSessionClear(delete_file: true) }` });
    await setPlatformBootstrapStatus(testContext, ADMIN_USER, 'pending');
  }, 60_000);

  it('answers a small preview as done at once, with its result', async () => {
    const fileId = await upload();
    const run = await start(fileId);
    expect(run).toMatchObject({ kind: 'PREVIEW', file_id: fileId, status: 'DONE', percent: 100, error_reason: null });
    const result = await readResult(fileId, run.run_id);
    expect(result).toMatchObject({ ignored: [] });
    expect(result.types.map(({ key }: { key: string }) => key)).toEqual(expect.arrayContaining(['platform', 'branding', 'messages', 'labels']));
    expect(result.types.find((type: { key: string }) => type.key === 'labels').itemsPageInfo).toEqual({ globalCount: COUNT, hasNextPage: true });
  });

  it('answers the preview that is done instead of computing it again, unless restarted', async () => {
    const fileId = await upload();
    const first = await start(fileId);
    expect((await start(fileId)).run_id).toBe(first.run_id);
    const restarted = await start(fileId, true);
    expect(restarted.run_id).not.toBe(first.run_id);
    // The result of the run that was replaced is not served any more
    expect(await readResult(fileId, first.run_id)).toBeNull();
    expect(await readResult(fileId, restarted.run_id)).not.toBeNull();
  });

  it('answers a slow preview as running, shows its progress, then its result', async () => {
    const fileId = await upload();
    const release = holdPreview();
    const run = await start(fileId);
    expect(run.status).toBe('RUNNING');
    expect(await readResult(fileId, run.run_id)).toBeNull();
    // A page asked meanwhile is refused with a reason the wizard follows the run on
    expect((await items(fileId)).errors?.[0].extensions?.data).toMatchObject({ reason: 'preview_running', run_id: run.run_id });
    await vi.waitFor(async () => expect((await readRun(fileId))?.percent).toBeGreaterThan(0), { timeout: 5000, interval: 100 });
    release();
    const done = await waitForRun(fileId, 'DONE');
    expect(done.run_id).toBe(run.run_id);
    expect((await readResult(fileId, run.run_id)).types.length).toBeGreaterThan(0);
  });

  it('serves the pages from the result of the run on a node that did not compute it, without reading the zip', async () => {
    const fileId = await upload();
    await start(fileId);
    // As another node: nothing in memory
    __resetConfigPresetImportCacheForTests();
    zipReads();
    const page = await items(fileId);
    expect(page.errors).toBeUndefined();
    expect(page.data?.configPresetImportItems.pageInfo.globalCount).toBe(COUNT);
    expect(zipReads()).toBe(0);
  });

  it('fails the preview of a file that is gone, with its reason, and reads no run once another zip is uploaded', async () => {
    const fileId = await upload();
    await start(fileId);
    await upload();
    expect(await readRun(fileId)).toBeNull();
    const failed = await start(fileId);
    expect(failed).toMatchObject({ status: 'FAILED', error_reason: 'file_missing' });
    // A page answers the failure of the preview, without computing it again
    expect((await items(fileId)).errors?.[0].extensions?.data).toMatchObject({ reason: 'file_missing' });
    expect((await readRun(fileId))?.run_id).toBe(failed.run_id);
  });
});
