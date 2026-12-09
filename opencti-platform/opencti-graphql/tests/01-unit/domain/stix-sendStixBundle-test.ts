import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../src/database/middleware-loader', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../src/database/middleware-loader')>()),
  storeLoadById: vi.fn(),
}));
vi.mock('../../../src/domain/work', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../src/domain/work')>()),
  createWork: vi.fn(),
}));
vi.mock('../../../src/database/rabbitmq', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../src/database/rabbitmq')>()),
  pushBundleToWorker: vi.fn(),
}));

import { sendStixBundle } from '../../../src/domain/stix';
import { storeLoadById } from '../../../src/database/middleware-loader';
import { createWork } from '../../../src/domain/work';
import { pushBundleToWorker } from '../../../src/database/rabbitmq';
import { DatabaseError } from '../../../src/config/errors';

const context = {} as any;
const user = { internal_id: 'user-id' } as any;
const bundle = JSON.stringify({ type: 'bundle', id: 'bundle--1', objects: [{ id: 'report--1', type: 'report' }] });

describe('sendStixBundle', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(storeLoadById).mockResolvedValue({ internal_id: 'connector-id', name: 'connector' } as any);
    vi.mocked(createWork).mockResolvedValue({ id: 'work-id' } as any);
    vi.mocked(pushBundleToWorker).mockResolvedValue(true as any);
  });

  it('pushes a valid bundle to the worker', async () => {
    await expect(sendStixBundle(context, user, 'connector-id', bundle, undefined)).resolves.toBe(true);
    expect(pushBundleToWorker).toHaveBeenCalledTimes(1);
  });

  it('answers a bad input for a bundle that is not JSON', async () => {
    await expect(sendStixBundle(context, user, 'connector-id', '{ not json', undefined)).rejects.toMatchObject({
      message: 'Invalid bundle',
      extensions: { code: 'BAD_USER_INPUT_ERROR', data: { http_status: 400 } },
    });
    expect(pushBundleToWorker).not.toHaveBeenCalled();
  });

  it('answers a bad input for JSON that is not a bundle with objects', async () => {
    for (const invalid of ['null', '{"type":"report"}', '{"type":"bundle","objects":[]}', '{"type":"bundle","objects":"x"}']) {
      await expect(sendStixBundle(context, user, 'connector-id', invalid, undefined)).rejects.toMatchObject({
        message: 'Invalid stix bundle',
        extensions: { code: 'BAD_USER_INPUT_ERROR' },
      });
    }
    expect(pushBundleToWorker).not.toHaveBeenCalled();
  });

  it('keeps the error of a failure after the bundle was accepted', async () => {
    vi.mocked(pushBundleToWorker).mockRejectedValue(DatabaseError('Fail to push the bundle'));
    await expect(sendStixBundle(context, user, 'connector-id', bundle, undefined)).rejects.toMatchObject({
      message: 'Fail to push the bundle',
      extensions: { code: 'DATABASE_ERROR' },
    });
  });
});
