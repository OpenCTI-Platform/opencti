import { describe, expect, it, vi } from 'vitest';
import React from 'react';
import { act, fireEvent, screen } from '@testing-library/react';
import { MutationParameters } from 'relay-runtime';
import { UseMutationConfig } from 'react-relay';
import testRender from '../utils/tests/test-render';
import useBulkCommit from '../utils/hooks/useBulkCommit';
import { BulkCreationFeedback, CreationFeedbackContext } from '../utils/hooks/useCreationFeedback';
import BulkResult, { BulkResultState } from './BulkResult';

interface FakeMutation extends MutationParameters {
  variables: { value: string };
  response: { xAdd: { id: string } };
}

const feedback = (overrides: Partial<BulkCreationFeedback>): BulkCreationFeedback => ({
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
  ...overrides,
});

// Two objects created
const created: BulkResultState<{ value: string }> = { count: 2, currentCount: 2, inError: [], type: 'entities' };

const renderResult = (bulkCreation?: BulkCreationFeedback, state = created) => testRender(
  <CreationFeedbackContext.Provider value={{ bulkCreation }}>
    <BulkResult {...state} variablesToString={(v) => v.value} />
  </CreationFeedbackContext.Provider>,
);

describe('BulkResult', () => {
  it('shows the extra results once all the objects are created', () => {
    const { rerender } = testRender(
      <BulkResult {...created} currentCount={1} variablesToString={(v) => v.value} extraResults={['2 indicators created']} />,
    );
    expect(screen.queryByText('2 indicators created')).toBeNull();

    rerender(<BulkResult {...created} variablesToString={(v) => v.value} extraResults={['2 indicators created']} />);
    expect(screen.getByText('2 indicators created')).toBeDefined();
  });

  it('shows the add to the container in progress, then its result', () => {
    const { rerender } = renderResult(feedback({ progress: { done: 1, total: 2, inProgress: true }, resultMessage: '2 entities added to the Report' }));

    expect(screen.getByText('Entities added to the Report')).toBeDefined();
    expect(screen.getByText('1/2')).toBeDefined();
    expect(screen.queryByText('2 entities added to the Report')).toBeNull();

    rerender(
      <CreationFeedbackContext.Provider value={{ bulkCreation: feedback({ progress: { done: 2, total: 2, inProgress: false }, resultMessage: '2 entities added to the Report' }) }}>
        <BulkResult {...created} variablesToString={(v) => v.value} />
      </CreationFeedbackContext.Provider>,
    );

    expect(screen.queryByText('Entities added to the Report')).toBeNull();
    expect(screen.getByText('2/2')).toBeDefined();
    expect(screen.getByText('2 entities added to the Report')).toBeDefined();
  });

  // The form re-renders at each step of the add or of the undo: what the user is on must stay
  it('keeps its elements across the renders of the form that uses the hook', () => {
    const commit = (config: UseMutationConfig<FakeMutation>) => config.onCompleted?.({ xAdd: { id: config.variables.value } }, null);
    let bulkCommit: ReturnType<typeof useBulkCommit<FakeMutation>>['bulkCommit'] | undefined;
    const Form = () => {
      const bulk = useBulkCommit<FakeMutation>({ commit });
      bulkCommit = bulk.bulkCommit;
      return <BulkResult {...bulk.bulkResultProps} variablesToString={(v) => v.value} />;
    };
    const added = { progress: { done: 2, total: 2, inProgress: false }, resultMessage: '2 entities added to the Report', onUndo: vi.fn() };
    const { rerender } = testRender(
      <CreationFeedbackContext.Provider value={{ bulkCreation: feedback(added) }}>
        <Form />
      </CreationFeedbackContext.Provider>,
    );
    act(() => bulkCommit?.({ variables: [{ value: 'one' }, { value: 'two' }] }));
    const undo = screen.getByRole('button', { name: 'Undo' });

    rerender(
      <CreationFeedbackContext.Provider value={{ bulkCreation: feedback({ ...added, undoInProgress: true }) }}>
        <Form />
      </CreationFeedbackContext.Provider>,
    );

    expect(screen.getByRole('button', { name: 'Undo' })).toBe(undo);
    expect(undo).toBeDisabled();
  });

  describe('undo of the objects added to the container', () => {
    const renderUndo = (undo: Pick<BulkCreationFeedback, 'onUndo' | 'undoInProgress'> & Partial<Pick<BulkCreationFeedback, 'undoMessage' | 'undoProgress'>>) => renderResult(
      feedback({ progress: { done: 2, total: 2, inProgress: false }, resultMessage: '2 entities added to the Report', ...undo }),
    );

    it('undoes the objects added from the result line', () => {
      const onUndo = vi.fn();
      renderUndo({ onUndo, undoInProgress: false });

      fireEvent.click(screen.getByRole('button', { name: 'Undo' }));

      expect(onUndo).toHaveBeenCalledOnce();
    });

    it('disables the undo while it runs', () => {
      renderUndo({ onUndo: vi.fn(), undoInProgress: true });

      expect(screen.getByRole('button', { name: 'Undo' })).toBeDisabled();
    });

    it('keeps the added line and adds the removed one once undone', () => {
      renderUndo({ onUndo: null, undoInProgress: false, undoMessage: '2 entities removed from the Report' });

      expect(screen.getByText('2 entities added to the Report')).toBeDefined();
      expect(screen.getByText('2 entities removed from the Report')).toBeDefined();
    });

    it('shows the removal in progress under the added line', () => {
      renderUndo({ onUndo: vi.fn(), undoInProgress: true, undoProgress: { done: 1, total: 3, inProgress: true } });

      expect(screen.getByText('Entities removed from the Report')).toBeDefined();
      expect(screen.getByRole('progressbar', { name: 'Entities removed from the Report' })).toBeDefined();
      expect(screen.getByText('1/3')).toBeDefined();
    });

    it('keeps the full removal bar, without its label, once undone', () => {
      renderUndo({
        onUndo: null,
        undoInProgress: false,
        undoProgress: { done: 3, total: 3, inProgress: false },
        undoMessage: '3 entities removed from the Report',
      });

      expect(screen.queryByText('Entities removed from the Report')).toBeNull();
      expect(screen.getByText('3/3')).toBeDefined();
      expect(screen.getByText('3 entities removed from the Report')).toBeDefined();
    });

    it('shows no removal bar before undo', () => {
      renderUndo({ onUndo: vi.fn(), undoInProgress: false });

      expect(screen.queryByRole('progressbar', { name: 'Entities removed from the Report' })).toBeNull();
    });

    it('offers no undo when there is nothing to undo', () => {
      renderUndo({ onUndo: null, undoInProgress: false });

      expect(screen.getByText('2 entities added to the Report')).toBeDefined();
      expect(screen.queryByRole('button', { name: 'Undo' })).toBeNull();
    });
  });
});
