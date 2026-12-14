import { describe, expect, it, vi } from 'vitest';
import React from 'react';
import { act } from '@testing-library/react';
import { MutationParameters } from 'relay-runtime';
import { UseMutationConfig } from 'react-relay';
import testRender, { testRenderHook } from '../tests/test-render';
import useBulkCommit from './useBulkCommit';
import { CreationFeedbackContext } from './useCreationFeedback';

interface FakeMutation extends MutationParameters {
  variables: { value: string };
  response: { xAdd: { id: string } };
}

describe('useBulkCommit', () => {
  it('passes each step response to onStepCompleted', () => {
    const commit = (config: UseMutationConfig<FakeMutation>) => {
      config.onCompleted?.({ xAdd: { id: config.variables.value === 'one' ? 'a' : 'b' } }, null);
    };
    const { hook } = testRenderHook(() => useBulkCommit<FakeMutation>({ commit }));
    const onStepCompleted = vi.fn();

    act(() => {
      hook.result.current.bulkCommit({ variables: [{ value: 'one' }, { value: 'two' }], onStepCompleted });
    });

    expect(onStepCompleted).toHaveBeenNthCalledWith(1, { value: 'one' }, { xAdd: { id: 'a' } });
    expect(onStepCompleted).toHaveBeenNthCalledWith(2, { value: 'two' }, { xAdd: { id: 'b' } });
  });

  it('tells the surrounding view when a bulk creation starts, completes and ends', () => {
    const commit = (config: UseMutationConfig<FakeMutation>) => {
      config.onCompleted?.({ xAdd: { id: config.variables.value } }, null);
    };
    const bulkCreation = {
      onBulkStart: vi.fn(),
      onBulkCompleted: vi.fn(),
      onBulkEnd: vi.fn(),
      containerType: 'Report',
      progress: null,
      resultMessage: null,
      undoMessage: null,
      onUndo: null,
      undoInProgress: false,
      undoProgress: null,
    };
    let bulk: ReturnType<typeof useBulkCommit<FakeMutation>> | undefined;
    const Harness = () => {
      bulk = useBulkCommit<FakeMutation>({ commit });
      return null;
    };
    testRender(
      <CreationFeedbackContext.Provider value={{ bulkCreation }}>
        <Harness />
      </CreationFeedbackContext.Provider>,
    );

    // A single object is not a bulk creation
    act(() => bulk?.bulkCommit({ variables: [{ value: 'one' }] }));
    expect(bulkCreation.onBulkStart).not.toHaveBeenCalled();
    expect(bulkCreation.onBulkCompleted).not.toHaveBeenCalled();

    act(() => bulk?.bulkCommit({ variables: [{ value: 'one' }, { value: 'two' }] }));
    expect(bulkCreation.onBulkStart).toHaveBeenCalledOnce();
    expect(bulkCreation.onBulkCompleted).toHaveBeenCalledOnce();

    act(() => bulk?.resetBulk());
    expect(bulkCreation.onBulkEnd).toHaveBeenCalledOnce();
  });
});
