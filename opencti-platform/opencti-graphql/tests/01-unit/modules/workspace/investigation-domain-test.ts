import { describe, expect, it, vi } from 'vitest';
import { toStixReportBundle } from '../../../../src/modules/workspace/investigation-domain';
import type { BasicStoreEntityWorkspace } from '../../../../src/modules/workspace/workspace-types';
import * as middleware from '../../../../src/database/middleware';
import { ADMIN_USER, testContext } from '../../../utils/testQuery';

describe('toStixReportBundle', () => {
  it('should give the report the dates of the investigation', async () => {
    vi.spyOn(middleware, 'storeLoadByIdsWithRefs').mockResolvedValue([]);
    const workspace = {
      type: 'investigation',
      name: 'An investigation',
      created_at: new Date('2026-01-01T00:00:00.000Z'),
      updated_at: new Date('2026-02-01T00:00:00.000Z'),
    } as BasicStoreEntityWorkspace;

    const bundle = JSON.parse(await toStixReportBundle(testContext, ADMIN_USER, workspace));

    expect(bundle.objects).toEqual([expect.objectContaining({
      type: 'report',
      created: '2026-01-01T00:00:00.000Z',
      modified: '2026-02-01T00:00:00.000Z',
      published: '2026-01-01T00:00:00.000Z',
    })]);
  });
});
