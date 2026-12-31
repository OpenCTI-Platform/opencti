import { beforeEach, describe, expect, it, vi } from 'vitest';
import { logApp } from '../../../../src/config/conf';
import { getEntitiesListFromCache } from '../../../../src/database/cache';
import { stixLoadByIds } from '../../../../src/database/middleware';
import { fullRelationsList } from '../../../../src/database/middleware-loader';
import { PLAYBOOK_COMPONENTS } from '../../../../src/modules/playbook/playbook-components';
import { STIX_EXT_OCTI } from '../../../../src/types/stix-2-1-extensions';

vi.mock('../../../../src/database/cache', async (importOriginal) => ({
  ...await importOriginal<typeof import('../../../../src/database/cache')>(),
  getEntitiesListFromCache: vi.fn(),
}));

vi.mock('../../../../src/database/middleware', async (importOriginal) => ({
  ...await importOriginal<typeof import('../../../../src/database/middleware')>(),
  stixLoadByIds: vi.fn(async () => []),
}));

vi.mock('../../../../src/database/middleware-loader', async (importOriginal) => ({
  ...await importOriginal<typeof import('../../../../src/database/middleware-loader')>(),
  fullRelationsList: vi.fn(),
}));

const LARGE_LOAD = '[OPENCTI-MODULE] Playbook step is loading a large number of elements';

const relationsOf = (count: number) => Array.from({ length: count }, (_, i) => (
  { id: `relation-${i}`, fromId: 'element-id', toId: `neighbor-${i}` }
));

// Serves the relations page by page, as the engine does for a list with a callback
const servePages = (pages: ReturnType<typeof relationsOf>[], onPage: (index: number) => void = () => {}) => {
  vi.mocked(fullRelationsList).mockImplementation((async (_context: unknown, _user: unknown, _type: unknown, args: { callback: (page: unknown[]) => Promise<unknown> }) => {
    for (let index = 0; index < pages.length; index += 1) {
      onPage(index);
      await args.callback(pages[index]);
    }
    return [];
  }) as never);
};

const resolveNeighbors = () => PLAYBOOK_COMPONENTS.PLAYBOOK_RULE_COMPONENT.executor({
  playbookId: 'playbook-id',
  executionId: 'execution-id',
  dataInstanceId: 'data-id',
  playbookNode: { id: 'step-id', name: 'My step', configuration: { rule: 'resolve_neighbors', inferences: false } },
  bundle: { id: 'bundle--1', type: 'bundle', objects: [{ id: 'data-id', extensions: { [STIX_EXT_OCTI]: { id: 'element-id', type: 'Malware' } } }] },
} as never);

const expectedLog = (count: number) => ({
  manager: 'PLAYBOOK_MANAGER',
  playbookId: 'playbook-id',
  playbook_name: 'My playbook',
  executionId: 'execution-id',
  stepId: 'step-id',
  step_name: 'My step',
  elements_count: count,
});

describe('Playbook rule component volume', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(getEntitiesListFromCache).mockResolvedValue([{ id: 'playbook-id', name: 'My playbook' }] as never);
  });

  it('warns once, during the listing of the relations, when it passes the threshold', async () => {
    const warn = vi.spyOn(logApp, 'warn');
    const warnedBeforePage: number[] = [];
    servePages([relationsOf(10000), relationsOf(1), relationsOf(5)], () => warnedBeforePage.push(warn.mock.calls.length));

    await resolveNeighbors();

    expect(warnedBeforePage).toEqual([0, 0, 1]);
    expect(warn).toHaveBeenCalledExactlyOnceWith(LARGE_LOAD, expectedLog(10001));
  });

  it('warns before loading neighbors when only their number passes the threshold', async () => {
    const warn = vi.spyOn(logApp, 'warn');
    servePages([relationsOf(5001)]);

    await resolveNeighbors();

    expect(warn).toHaveBeenCalledExactlyOnceWith(LARGE_LOAD, expectedLog(10002));
    expect(warn.mock.invocationCallOrder[0]).toBeLessThan(vi.mocked(stixLoadByIds).mock.invocationCallOrder[0]);
  });

  it('loads the same elements and stays silent for a usual number of neighbors', async () => {
    const warn = vi.spyOn(logApp, 'warn');
    servePages([relationsOf(1), relationsOf(1)]);

    await resolveNeighbors();

    expect(stixLoadByIds).toHaveBeenCalledWith(expect.anything(), expect.anything(), ['relation-0', 'neighbor-0']);
    expect(warn).not.toHaveBeenCalled();
  });

  it('warns before loading the many elements of a report for the seen dates rule', async () => {
    const warn = vi.spyOn(logApp, 'warn');
    const objectRefs = Array.from({ length: 10001 }, (_, i) => `malware--${i}`);

    await PLAYBOOK_COMPONENTS.PLAYBOOK_RULE_COMPONENT.executor({
      playbookId: 'playbook-id',
      executionId: 'execution-id',
      dataInstanceId: 'data-id',
      playbookNode: { id: 'step-id', name: 'My step', configuration: { rule: 'seen_dates', inferences: false } },
      bundle: { id: 'bundle--1', type: 'bundle', objects: [{ id: 'data-id', published: '2026-01-01T00:00:00.000Z', object_refs: objectRefs, extensions: { [STIX_EXT_OCTI]: { id: 'element-id', type: 'Report' } } }] },
    } as never);

    expect(warn).toHaveBeenCalledExactlyOnceWith(LARGE_LOAD, expectedLog(10001));
    expect(warn.mock.invocationCallOrder[0]).toBeLessThan(vi.mocked(stixLoadByIds).mock.invocationCallOrder[0]);
  });
});
