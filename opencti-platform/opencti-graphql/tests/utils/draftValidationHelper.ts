import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { expect, vi } from 'vitest';
import { ADMIN_API_TOKEN, ADMIN_USER, API_URI, PYTHON_PATH, testContext } from './testQuery';
import * as rabbitmq from '../../src/database/rabbitmq';
import { validateDraftWorkspace } from '../../src/modules/draftWorkspace/draftWorkspace-domain';
import { execChildPython } from '../../src/python/pythonBridge';

/**
 * Validates a draft, then imports its bundle in the live data: no worker runs in the tests to do it.
 */
export const validateDraftAndImport = async (draftId: string) => {
  const pushSpy = vi.spyOn(rabbitmq, 'pushBundleToWorker').mockResolvedValue(undefined);
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'draft-validation-'));
  try {
    await validateDraftWorkspace(testContext, ADMIN_USER, draftId);
    const { content } = pushSpy.mock.calls[0][3] as { content: string };
    const bundlePath = path.join(directory, 'bundle.json');
    fs.writeFileSync(bundlePath, Buffer.from(content, 'base64'));
    // local_importer.py reads a path relative to the root of opencti-graphql
    const importOpts = [API_URI, ADMIN_API_TOKEN, path.relative(process.cwd(), bundlePath)];
    const execution = await execChildPython(testContext, ADMIN_USER, PYTHON_PATH, 'local_importer.py', importOpts);
    expect(execution.status).toEqual('success');
  } finally {
    pushSpy.mockRestore();
    fs.rmSync(directory, { recursive: true, force: true });
  }
};
