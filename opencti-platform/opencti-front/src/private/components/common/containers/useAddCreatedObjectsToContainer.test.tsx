import React, { useImperativeHandle, forwardRef } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, screen } from '@testing-library/react';
import testRender, { createMockUserContext, testRenderHook } from '../../../../utils/tests/test-render';
import { KNOWLEDGE_KNUPDATE_KNBYPASSREFERENCE } from '../../../../utils/hooks/capabilities';
import { MESSAGING$ } from '../../../../relay/environment';
import type { ContainerObjectMutationArgs, CreatedObject } from './useContainerObjects';
import { CONTAINER_REQUESTS_CONCURRENCY, CREATED_OBJECTS_BATCH_DELAY_MS, useAddCreatedObjectsToContainer } from './useAddCreatedObjectsToContainer';

const { addObjectToContainer, removeObjectFromContainer } = vi.hoisted(() => ({
  addObjectToContainer: vi.fn<(args: ContainerObjectMutationArgs) => Promise<void>>(),
  removeObjectFromContainer: vi.fn<(args: ContainerObjectMutationArgs) => Promise<void>>(),
}));

vi.mock('./useContainerObjects', () => ({
  useContainerObjects: () => ({ addObjectToContainer, removeObjectFromContainer }),
}));

// The objects of the container the server knows, whatever the panel loaded
// `failing`: the server cannot be asked
const { serverMemberIds } = vi.hoisted(() => ({ serverMemberIds: { current: [] as string[], failing: false } }));

vi.mock('../../../../relay/environment', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../relay/environment')>()),
  fetchQuery: () => ({
    toPromise: () => (serverMemberIds.failing ? Promise.reject(new Error('Network error')) : Promise.resolve({
      container: { objects: { edges: serverMemberIds.current.map((id) => ({ node: { id } })) } },
    })),
  }),
}));

const observable = (id: string): CreatedObject => ({ id, entity_type: 'IPv4-Addr', parent_types: ['Stix-Cyber-Observable'] });

const baseArgs = () => ({
  containerId: 'c1',
  containerType: 'Report',
  isInContainer: vi.fn(() => false),
  onAdded: vi.fn(),
  onRemoved: vi.fn(),
});

type Args = Parameters<typeof useAddCreatedObjectsToContainer>[0];

const renderAddHook = (args: Args) => testRenderHook(() => useAddCreatedObjectsToContainer(args)).hook;
type AddHook = ReturnType<typeof renderAddHook>;

// Lets the batch timer fire and the promises it starts settle
const flushBatch = async () => {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(CREATED_OBJECTS_BATCH_DELAY_MS);
  });
};

// "Update without references" needs this capability
const canSkipReferences = createMockUserContext({ me: { capabilities: [{ name: KNOWLEDGE_KNUPDATE_KNBYPASSREFERENCE }] } });

type ReferencesHandle = {
  onCreated: (o: CreatedObject) => void;
  onBulkStart: () => void;
  bulkCreation: () => ReturnType<typeof useAddCreatedObjectsToContainer>['bulkCreation'];
};
const ReferencesHarness = forwardRef<ReferencesHandle, { args: Args }>(({ args }, ref) => {
  const { onCreated, referencesDialog, bulkCreation } = useAddCreatedObjectsToContainer(args);
  useImperativeHandle(ref, () => ({ onCreated, onBulkStart: () => bulkCreation?.onBulkStart(), bulkCreation: () => bulkCreation }));
  return <>{referencesDialog}</>;
});
ReferencesHarness.displayName = 'ReferencesHarness';

describe('useAddCreatedObjectsToContainer', () => {
  let notifySuccess: ReturnType<typeof vi.spyOn>;
  let notifyError: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    vi.useFakeTimers();
    serverMemberIds.current = [];
    serverMemberIds.failing = false;
    vi.mocked(addObjectToContainer).mockReset().mockResolvedValue(undefined);
    vi.mocked(removeObjectFromContainer).mockReset().mockResolvedValue(undefined);
    notifySuccess = vi.spyOn(MESSAGING$, 'notifySuccess').mockImplementation(() => {});
    notifyError = vi.spyOn(MESSAGING$, 'notifyError').mockImplementation(() => {});
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('adds one created object and confirms with an undo action', async () => {
    const args = baseArgs();
    const hook = renderAddHook(args);

    act(() => hook.result.current.onCreated(observable('o1')));
    await flushBatch();

    expect(addObjectToContainer).toHaveBeenCalledWith(expect.objectContaining({ containerId: 'c1', objectId: 'o1' }));
    expect(args.onAdded).toHaveBeenCalledWith(observable('o1'));
    expect(notifySuccess).toHaveBeenCalledOnce();
    const [text, options] = notifySuccess.mock.calls[0];
    expect(text).toContain('created and added to the');
    expect(options.action.label).toBe('Undo');
  });

  it('confirms a bulk creation in its result dialog instead of a message', async () => {
    const hook = renderAddHook(baseArgs());

    act(() => hook.result.current.bulkCreation?.onBulkStart());
    expect(hook.result.current.bulkCreation?.progress?.inProgress).toBe(true);
    act(() => {
      hook.result.current.onCreated(observable('o1'));
      hook.result.current.onCreated(observable('o2'));
      hook.result.current.bulkCreation?.onBulkCompleted();
    });
    await flushBatch();

    expect(addObjectToContainer).toHaveBeenCalledTimes(2);
    expect(notifySuccess).not.toHaveBeenCalled();
    expect(hook.result.current.bulkCreation?.progress).toEqual({ done: 2, total: 2, inProgress: false });
    expect(hook.result.current.bulkCreation?.resultMessage).toContain('2 observables added to the');

    act(() => hook.result.current.bulkCreation?.onBulkEnd());
    expect(hook.result.current.bulkCreation?.progress).toBeNull();
    expect(hook.result.current.bulkCreation?.resultMessage).toBeNull();
  });

  describe('requests on the container, limited to a few at once', () => {
    // Each request takes a while: the most running at the same time is recorded
    const trackConcurrency = () => {
      const tracked = { running: 0, max: 0 };
      const slowRequest = () => {
        tracked.running += 1;
        tracked.max = Math.max(tracked.max, tracked.running);
        return new Promise<void>((resolve) => {
          setTimeout(() => {
            tracked.running -= 1;
            resolve();
          }, 10);
        });
      };
      return { tracked, slowRequest };
    };

    const bulkOf = async (hook: AddHook, count: number) => {
      act(() => hook.result.current.bulkCreation?.onBulkStart());
      act(() => {
        Array.from({ length: count }, (_, i) => hook.result.current.onCreated(observable(`o${i}`)));
        hook.result.current.bulkCreation?.onBulkCompleted();
      });
      await act(async () => {
        await vi.runAllTimersAsync();
      });
    };

    it('adds the objects of a large bulk a few at a time, and adds them all', async () => {
      const { tracked, slowRequest } = trackConcurrency();
      vi.mocked(addObjectToContainer).mockImplementation(slowRequest);
      const hook = renderAddHook(baseArgs());

      await bulkOf(hook, 12);

      expect(tracked.max).toBe(CONTAINER_REQUESTS_CONCURRENCY);
      expect(addObjectToContainer).toHaveBeenCalledTimes(12);
      expect(hook.result.current.bulkCreation?.progress).toEqual({ done: 12, total: 12, inProgress: false });
    });

    it('removes the objects of a large bulk a few at a time on undo', async () => {
      const { tracked, slowRequest } = trackConcurrency();
      vi.mocked(removeObjectFromContainer).mockImplementation(slowRequest);
      const hook = renderAddHook(baseArgs());
      await bulkOf(hook, 12);

      act(() => hook.result.current.bulkCreation?.onUndo?.());
      await act(async () => {
        await vi.runAllTimersAsync();
      });

      expect(tracked.max).toBe(CONTAINER_REQUESTS_CONCURRENCY);
      expect(removeObjectFromContainer).toHaveBeenCalledTimes(12);
    });
  });

  it('counts the objects added after a bulk creation, even a single one', async () => {
    // The other creations of the bulk failed: one object only is added
    const hook = renderAddHook(baseArgs());

    act(() => hook.result.current.bulkCreation?.onBulkStart());
    act(() => {
      hook.result.current.onCreated(observable('o1'));
      hook.result.current.bulkCreation?.onBulkCompleted();
    });
    await flushBatch();

    expect(hook.result.current.bulkCreation?.resultMessage).toContain('1 observables added to the');
  });

  it('adds the objects of a bulk creation together, once all are created', async () => {
    const hook = renderAddHook(baseArgs());

    act(() => hook.result.current.bulkCreation?.onBulkStart());
    act(() => hook.result.current.onCreated(observable('o1')));
    // Long after the first one, other creations may still come: nothing is added yet
    await act(async () => {
      await vi.advanceTimersByTimeAsync(CREATED_OBJECTS_BATCH_DELAY_MS * 3);
    });
    expect(addObjectToContainer).not.toHaveBeenCalled();
    expect(hook.result.current.bulkCreation?.progress).toEqual({ done: 0, total: 0, inProgress: true });

    act(() => {
      hook.result.current.onCreated(observable('o2'));
      hook.result.current.bulkCreation?.onBulkCompleted();
    });
    await act(async () => {
      await vi.runAllTimersAsync();
    });

    expect(addObjectToContainer).toHaveBeenCalledTimes(2);
    expect(hook.result.current.bulkCreation?.progress).toEqual({ done: 2, total: 2, inProgress: false });
    expect(hook.result.current.bulkCreation?.resultMessage).toContain('2 observables added to the');
  });

  it('shows the message when the bulk result dialog is closed before the objects are added', async () => {
    const hook = renderAddHook(baseArgs());

    act(() => hook.result.current.bulkCreation?.onBulkStart());
    act(() => {
      hook.result.current.onCreated(observable('o1'));
      hook.result.current.onCreated(observable('o2'));
    });
    act(() => hook.result.current.bulkCreation?.onBulkEnd());
    await flushBatch();

    expect(notifySuccess).toHaveBeenCalledOnce();
    expect(notifySuccess.mock.calls[0][1].action.label).toBe('Undo');
  });

  it('adds the objects held by a bulk creation when the panel is gone before it ends', async () => {
    const hook = renderAddHook(baseArgs());

    act(() => hook.result.current.bulkCreation?.onBulkStart());
    act(() => hook.result.current.onCreated(observable('o1')));
    // The panel is gone (e.g. navigation) before the form could end the bulk creation
    const { onCreated } = hook.result.current;
    hook.unmount();
    await flushBatch();

    expect(vi.mocked(addObjectToContainer).mock.calls.map(([call]) => call.objectId)).toEqual(['o1']);
    expect(notifySuccess).toHaveBeenCalledOnce();
    expect(notifySuccess.mock.calls[0][1].action.label).toBe('Undo');

    // A creation of that bulk still answering afterwards is added too
    act(() => onCreated(observable('o2')));
    await flushBatch();
    expect(vi.mocked(addObjectToContainer).mock.calls.map(([call]) => call.objectId)).toEqual(['o1', 'o2']);
  });

  it('gives no bulk feedback when nothing is added automatically', () => {
    const hook = renderAddHook({ ...baseArgs(), disabled: true });

    expect(hook.result.current.bulkCreation).toBeUndefined();
  });

  it('batches creations arriving within the delay', async () => {
    const hook = renderAddHook(baseArgs());

    act(() => hook.result.current.onCreated(observable('o1')));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(400);
    });
    act(() => hook.result.current.onCreated(observable('o2')));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(400);
    });
    act(() => hook.result.current.onCreated(observable('o3')));
    await flushBatch();

    expect(addObjectToContainer).toHaveBeenCalledTimes(3);
    expect(notifySuccess).toHaveBeenCalledOnce();
    expect(notifySuccess.mock.calls[0][0]).toContain('3 observables added to the');
  });

  it('skips objects already in the container', async () => {
    const args = { ...baseArgs(), isInContainer: vi.fn((id: string) => id === 'o1') };
    const hook = renderAddHook(args);

    act(() => hook.result.current.onCreated(observable('o1')));
    await flushBatch();

    expect(addObjectToContainer).not.toHaveBeenCalled();
    expect(notifySuccess).toHaveBeenCalledOnce();
    const [text, options] = notifySuccess.mock.calls[0];
    expect(text).toContain('Already in the');
    expect(options).toBeUndefined();
  });

  it('undo removes only the objects added by the batch', async () => {
    const args = { ...baseArgs(), isInContainer: vi.fn((id: string) => id === 'o1') };
    const hook = renderAddHook(args);

    act(() => {
      hook.result.current.onCreated(observable('o1'));
      hook.result.current.onCreated(observable('o2'));
    });
    await flushBatch();
    const { action } = notifySuccess.mock.calls[0][1];
    await act(async () => {
      action.onClick();
      await vi.runAllTimersAsync();
    });

    expect(removeObjectFromContainer).toHaveBeenCalledOnce();
    expect(removeObjectFromContainer).toHaveBeenCalledWith(expect.objectContaining({ objectId: 'o2' }));
    expect(args.onRemoved).toHaveBeenCalledWith(observable('o2'));
    expect(notifySuccess.mock.calls[1][0]).toContain('Removed from the');
  });

  // An object it returns may have been in the container already (upsert): Undo would remove it
  it('adds the objects without offering Undo when the server cannot say which are in the container', async () => {
    serverMemberIds.failing = true;
    const hook = renderAddHook(baseArgs());

    act(() => hook.result.current.onCreated(observable('o1')));
    await flushBatch();

    expect(addObjectToContainer).toHaveBeenCalledOnce();
    const [text, options] = notifySuccess.mock.calls[0];
    expect(text).toContain('created and added to the');
    expect(options).toBeUndefined();
  });

  it('neither adds nor undoes an object already in the container but not loaded by the panel', async () => {
    // The panel loads only the first objects of the container: it does not know o1
    serverMemberIds.current = ['o1'];
    const args = baseArgs();
    const hook = renderAddHook(args);

    act(() => {
      hook.result.current.onCreated(observable('o1'));
      hook.result.current.onCreated(observable('o2'));
    });
    await flushBatch();

    expect(addObjectToContainer).toHaveBeenCalledOnce();
    expect(addObjectToContainer).toHaveBeenCalledWith(expect.objectContaining({ objectId: 'o2' }));
    const { action } = notifySuccess.mock.calls[0][1];
    await act(async () => {
      action.onClick();
      await vi.runAllTimersAsync();
    });
    expect(removeObjectFromContainer).toHaveBeenCalledOnce();
    expect(removeObjectFromContainer).toHaveBeenCalledWith(expect.objectContaining({ objectId: 'o2' }));
  });

  it('adds the indicator created with an observable, and only that one', async () => {
    const indicator: CreatedObject = { id: 'i1', entity_type: 'Indicator', parent_types: ['Stix-Domain-Object'] };
    const hook = renderAddHook(baseArgs());

    act(() => hook.result.current.onCreated(observable('o1'), { indicator }));
    await flushBatch();

    expect(addObjectToContainer).toHaveBeenCalledTimes(2);
    expect(addObjectToContainer).toHaveBeenCalledWith(expect.objectContaining({ objectId: 'o1' }));
    expect(addObjectToContainer).toHaveBeenCalledWith(expect.objectContaining({ objectId: 'i1' }));
    expect(notifySuccess.mock.calls[0][0]).toContain('2 objects added to the');
  });

  it('gives the types of each object added, so that the container list keeps only its own types', async () => {
    const indicator: CreatedObject = { id: 'i1', entity_type: 'Indicator', parent_types: ['Stix-Domain-Object'] };
    const hook = renderAddHook(baseArgs());

    act(() => hook.result.current.onCreated(observable('o1'), { indicator }));
    await flushBatch();

    expect(addObjectToContainer).toHaveBeenCalledWith(expect.objectContaining({ objectId: 'o1', objectTypes: ['IPv4-Addr', 'Stix-Cyber-Observable'] }));
    expect(addObjectToContainer).toHaveBeenCalledWith(expect.objectContaining({ objectId: 'i1', objectTypes: ['Indicator', 'Stix-Domain-Object'] }));
  });

  it('reports an add failure and keeps the others', async () => {
    vi.mocked(addObjectToContainer).mockImplementation(({ objectId }) => (objectId === 'o2' ? Promise.reject(new Error('denied')) : Promise.resolve()));
    const args = baseArgs();
    const hook = renderAddHook(args);

    act(() => {
      hook.result.current.onCreated(observable('o1'));
      hook.result.current.onCreated(observable('o2'));
    });
    await flushBatch();

    expect(notifyError).toHaveBeenCalledOnce();
    expect(notifyError.mock.calls[0][0]).toContain('could not be added to the');
    expect(args.onAdded).toHaveBeenCalledOnce();
    expect(args.onAdded).toHaveBeenCalledWith(observable('o1'));
  });

  it('does nothing when disabled', async () => {
    const hook = renderAddHook({ ...baseArgs(), disabled: true });

    act(() => hook.result.current.onCreated(observable('o1')));
    await flushBatch();

    expect(addObjectToContainer).not.toHaveBeenCalled();
    expect(notifySuccess).not.toHaveBeenCalled();
  });

  it('uses the resolved object for onAdded when resolveObject is given', async () => {
    const full = { ...observable('o1'), representative: { main: '10.1.1.1' } };
    const args = { ...baseArgs(), resolveObject: vi.fn(() => Promise.resolve(full)) };
    const hook = renderAddHook(args);

    act(() => hook.result.current.onCreated(observable('o1')));
    await flushBatch();

    expect(args.resolveObject).toHaveBeenCalledWith('o1');
    expect(args.onAdded).toHaveBeenCalledWith(full);
  });

  it('asks references once for the batch when references are enforced', async () => {
    const handle = React.createRef<ReferencesHandle>();
    testRender(<ReferencesHarness ref={handle} args={{ ...baseArgs(), enableReferences: true }} />, { userContext: canSkipReferences });

    act(() => {
      handle.current?.onCreated(observable('o1'));
      handle.current?.onCreated(observable('o2'));
    });
    await flushBatch();
    expect(addObjectToContainer).not.toHaveBeenCalled();
    expect(screen.getAllByText('Reference modification')).toHaveLength(1);

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Update without references' }));
      // Not runAllTimers: the references dialog keeps a recurring timer
      await vi.advanceTimersByTimeAsync(CREATED_OBJECTS_BATCH_DELAY_MS);
    });

    expect(addObjectToContainer).toHaveBeenCalledTimes(2);
    const [first, second] = vi.mocked(addObjectToContainer).mock.calls.map(([call]) => call);
    expect(first.commitMessage).toBe(second.commitMessage);
    expect(first.references).toEqual(second.references);
  });

  it('warns instead of waiting for references when the panel is gone before the objects are added', async () => {
    const notifyWarning = vi.spyOn(MESSAGING$, 'notifyWarning').mockImplementation(() => {});
    const handle = React.createRef<ReferencesHandle>();
    const { unmount } = testRender(<ReferencesHarness ref={handle} args={{ ...baseArgs(), enableReferences: true }} />, { userContext: canSkipReferences });

    act(() => handle.current?.onCreated(observable('o1')));
    unmount();
    await flushBatch();

    expect(addObjectToContainer).not.toHaveBeenCalled();
    expect(notifyWarning).toHaveBeenCalledOnce();
    expect(notifyWarning.mock.calls[0][0]).toContain('created but not added to the');
  });

  it('warns when the panel is gone during a bulk creation when references are enforced', async () => {
    const notifyWarning = vi.spyOn(MESSAGING$, 'notifyWarning').mockImplementation(() => {});
    const handle = React.createRef<ReferencesHandle>();
    const { unmount } = testRender(<ReferencesHarness ref={handle} args={{ ...baseArgs(), enableReferences: true }} />, { userContext: canSkipReferences });

    act(() => handle.current?.onBulkStart());
    act(() => handle.current?.onCreated(observable('o1')));
    unmount();
    await flushBatch();

    expect(addObjectToContainer).not.toHaveBeenCalled();
    expect(notifyWarning).toHaveBeenCalledOnce();
    expect(notifyWarning.mock.calls[0][0]).toContain('created but not added to the');
  });

  it('warns when the panel is gone while the references dialog is open', async () => {
    const notifyWarning = vi.spyOn(MESSAGING$, 'notifyWarning').mockImplementation(() => {});
    const handle = React.createRef<ReferencesHandle>();
    const { unmount } = testRender(<ReferencesHarness ref={handle} args={{ ...baseArgs(), enableReferences: true }} />, { userContext: canSkipReferences });

    act(() => handle.current?.onCreated(observable('o1')));
    await flushBatch();
    expect(screen.getByText('Reference modification')).toBeInTheDocument();
    unmount();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
    });

    expect(addObjectToContainer).not.toHaveBeenCalled();
    expect(notifyWarning).toHaveBeenCalledOnce();
    expect(notifyWarning.mock.calls[0][0]).toContain('created but not added to the');
  });

  it('asks references once for batches waiting at the same time', async () => {
    const handle = React.createRef<ReferencesHandle>();
    testRender(<ReferencesHarness ref={handle} args={{ ...baseArgs(), enableReferences: true }} />, { userContext: canSkipReferences });

    act(() => handle.current?.onCreated(observable('o1')));
    await flushBatch();
    // A second batch while the dialog is still open
    act(() => handle.current?.onCreated(observable('o2')));
    await flushBatch();
    expect(screen.getAllByText('Reference modification')).toHaveLength(1);

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Update without references' }));
      // Not runAllTimers: the references dialog keeps a recurring timer
      await vi.advanceTimersByTimeAsync(CREATED_OBJECTS_BATCH_DELAY_MS);
    });

    expect(addObjectToContainer).toHaveBeenCalledTimes(2);
    expect(vi.mocked(addObjectToContainer).mock.calls.map(([call]) => call.objectId)).toEqual(['o1', 'o2']);
  });

  // Its add message replaces the success message of their creation, once each
  it('confirms the creation of the objects created from the panel only', () => {
    const hook = renderAddHook(baseArgs());

    act(() => hook.result.current.onCreated(observable('o1')));

    expect(hook.result.current.confirmsCreation('o1')).toBe(true);
    expect(hook.result.current.confirmsCreation('o1')).toBe(false);
    expect(hook.result.current.confirmsCreation('other')).toBe(false);
  });

  it('confirms no creation in content mapping, where nothing is added', () => {
    const hook = renderAddHook({ ...baseArgs(), disabled: true });

    act(() => hook.result.current.onCreated(observable('o1')));

    expect(hook.result.current.confirmsCreation('o1')).toBe(false);
  });

  describe('undo after a bulk creation', () => {
    // A bulk creation of the given objects, until they are added to the container
    const runBulk = async (hook: AddHook, ids: string[]) => {
      act(() => hook.result.current.bulkCreation?.onBulkStart());
      act(() => {
        ids.forEach((id) => hook.result.current.onCreated(observable(id)));
        hook.result.current.bulkCreation?.onBulkCompleted();
      });
      await flushBatch();
    };
    const clickUndo = async (hook: AddHook) => {
      await act(async () => {
        hook.result.current.bulkCreation?.onUndo?.();
        await vi.runAllTimersAsync();
      });
    };
    const removedIds = () => vi.mocked(removeObjectFromContainer).mock.calls.map(([call]) => call.objectId);

    it('offers no undo of a bulk creation when the server cannot say which objects are in the container', async () => {
      serverMemberIds.failing = true;
      const hook = renderAddHook(baseArgs());
      await runBulk(hook, ['o1', 'o2']);

      expect(hook.result.current.bulkCreation?.resultMessage).toContain('2 observables added to the');
      expect(hook.result.current.bulkCreation?.onUndo).toBeNull();
    });

    it('undoes the objects of a bulk creation from its result line', async () => {
      const args = baseArgs();
      const hook = renderAddHook(args);
      await runBulk(hook, ['o1', 'o2']);
      expect(hook.result.current.bulkCreation?.onUndo).toBeInstanceOf(Function);

      await clickUndo(hook);

      expect(removedIds()).toEqual(['o1', 'o2']);
      expect(args.onRemoved).toHaveBeenCalledTimes(2);
      // The result dialog says it, instead of a message: the objects were added, then removed
      expect(notifySuccess).not.toHaveBeenCalled();
      expect(hook.result.current.bulkCreation?.resultMessage).toContain('2 observables added to the');
      // Counted as the add
      expect(hook.result.current.bulkCreation?.undoMessage).toBe('2 observables removed from the Report');
      expect(hook.result.current.bulkCreation?.onUndo).toBeNull();
      expect(hook.result.current.bulkCreation?.undoInProgress).toBe(false);
      expect(hook.result.current.bulkCreation?.undoProgress).toEqual({ done: 2, total: 2, inProgress: false });
    });

    it('counts the removals of the undo as they are done', async () => {
      const hook = renderAddHook(baseArgs());
      await runBulk(hook, ['o1', 'o2']);
      expect(hook.result.current.bulkCreation?.undoProgress).toBeNull();
      const pending: (() => void)[] = [];
      vi.mocked(removeObjectFromContainer).mockImplementation(() => new Promise<void>((resolve) => {
        pending.push(resolve);
      }));

      await act(async () => {
        hook.result.current.bulkCreation?.onUndo?.();
      });
      expect(hook.result.current.bulkCreation?.undoProgress).toEqual({ done: 0, total: 2, inProgress: true });

      await act(async () => {
        pending[0]();
      });
      expect(hook.result.current.bulkCreation?.undoProgress).toEqual({ done: 1, total: 2, inProgress: true });

      await act(async () => {
        pending[1]();
      });
      expect(hook.result.current.bulkCreation?.undoProgress).toEqual({ done: 2, total: 2, inProgress: false });

      // The next bulk starts without it
      act(() => hook.result.current.bulkCreation?.onBulkStart());
      expect(hook.result.current.bulkCreation?.undoProgress).toBeNull();
    });

    it('offers no undo while the objects are being added or when nothing was added', async () => {
      const hook = renderAddHook(baseArgs());
      act(() => hook.result.current.bulkCreation?.onBulkStart());
      expect(hook.result.current.bulkCreation?.onUndo).toBeNull();
      act(() => hook.result.current.bulkCreation?.onBulkEnd());

      serverMemberIds.current = ['o1'];
      await runBulk(hook, ['o1']);

      expect(hook.result.current.bulkCreation?.resultMessage).toContain('Already in the');
      expect(hook.result.current.bulkCreation?.onUndo).toBeNull();
      expect(hook.result.current.bulkCreation?.undoMessage).toBeNull();
    });

    it('removes the objects once when undo is clicked twice', async () => {
      const hook = renderAddHook(baseArgs());
      await runBulk(hook, ['o1', 'o2']);

      await act(async () => {
        const onUndo = hook.result.current.bulkCreation?.onUndo;
        onUndo?.();
        onUndo?.();
        await vi.runAllTimersAsync();
      });

      expect(removedIds()).toEqual(['o1', 'o2']);
    });

    it('keeps the undo when the references are cancelled', async () => {
      const handle = React.createRef<ReferencesHandle>();
      testRender(<ReferencesHarness ref={handle} args={{ ...baseArgs(), enableReferences: true }} />, { userContext: canSkipReferences });
      act(() => handle.current?.onBulkStart());
      act(() => {
        handle.current?.onCreated(observable('o1'));
        handle.current?.bulkCreation()?.onBulkCompleted();
      });
      await flushBatch();
      await act(async () => {
        fireEvent.click(screen.getByRole('button', { name: 'Update without references' }));
        // Not runAllTimers: the references dialog keeps a recurring timer
        await vi.advanceTimersByTimeAsync(CREATED_OBJECTS_BATCH_DELAY_MS);
      });
      expect(addObjectToContainer).toHaveBeenCalledOnce();

      act(() => handle.current?.bulkCreation()?.onUndo?.());
      // The references dialog has no cancel button: it is closed
      await act(async () => {
        fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Escape' });
        await vi.advanceTimersByTimeAsync(CREATED_OBJECTS_BATCH_DELAY_MS);
      });

      expect(removeObjectFromContainer).not.toHaveBeenCalled();
      expect(handle.current?.bulkCreation()?.onUndo).toBeInstanceOf(Function);
    });

    it('undoes again only the objects still added after a partial failure', async () => {
      vi.mocked(removeObjectFromContainer)
        .mockImplementationOnce(() => Promise.resolve())
        .mockImplementationOnce(() => Promise.reject(new Error('denied')));
      const hook = renderAddHook(baseArgs());
      await runBulk(hook, ['o1', 'o2']);

      await clickUndo(hook);

      expect(hook.result.current.bulkCreation?.resultMessage).toContain('2 observables added to the');
      expect(hook.result.current.bulkCreation?.undoMessage).toBeNull();
      expect(hook.result.current.bulkCreation?.onUndo).toBeInstanceOf(Function);

      vi.mocked(removeObjectFromContainer).mockClear();
      await clickUndo(hook);

      expect(removedIds()).toEqual(['o2']);
      // All the objects removed, over both undos
      expect(hook.result.current.bulkCreation?.undoMessage).toBe('2 observables removed from the Report');
    });

    it('confirms with a message, and does not touch the next bulk, when the dialog is closed during undo', async () => {
      let release = () => {};
      vi.mocked(removeObjectFromContainer).mockImplementation(() => new Promise<void>((resolve) => {
        release = resolve;
      }));
      const hook = renderAddHook(baseArgs());
      await runBulk(hook, ['o1']);

      act(() => hook.result.current.bulkCreation?.onUndo?.());
      expect(hook.result.current.bulkCreation?.undoInProgress).toBe(true);
      act(() => hook.result.current.bulkCreation?.onBulkEnd());
      await act(async () => {
        release();
        await vi.runAllTimersAsync();
      });

      expect(hook.result.current.bulkCreation?.resultMessage).toBeNull();
      expect(hook.result.current.bulkCreation?.undoMessage).toBeNull();
      expect(hook.result.current.bulkCreation?.onUndo).toBeNull();
      expect(hook.result.current.bulkCreation?.undoInProgress).toBe(false);
      expect(notifySuccess).toHaveBeenCalledOnce();
      expect(notifySuccess.mock.calls[0][0]).toContain('Removed from the');
    });
  });
});
