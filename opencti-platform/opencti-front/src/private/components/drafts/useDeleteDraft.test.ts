import { describe, it, expect, beforeEach, vi } from 'vitest';
import { renderHook } from '@testing-library/react';
import { MESSAGING$ } from '../../../relay/environment';
import useDraftContext from '../../../utils/hooks/useDraftContext';
import useApiMutation from '../../../utils/hooks/useApiMutation';
import useSwitchDraft from './useSwitchDraft';
import useDeleteDraft from './useDeleteDraft';

const navigate = vi.fn();
vi.mock('react-router', () => ({ useNavigate: () => navigate }));
vi.mock('react-relay', () => ({ graphql: vi.fn() }));
vi.mock('../../../components/i18n', () => ({ useFormatter: () => ({ t_i18n: (s: string) => s }) }));
vi.mock('../../../relay/environment', () => ({ MESSAGING$: { notifyError: vi.fn() } }));
vi.mock('../../../utils/hooks/useDraftContext', () => ({ default: vi.fn() }));
vi.mock('../../../utils/hooks/useApiMutation', () => ({ default: vi.fn() }));
vi.mock('./useSwitchDraft', () => ({ default: vi.fn() }));

const DRAFT = { id: 'draft-1' };
const DRAFT_LIST_PATH = '/dashboard/data/import/draft';

type Callbacks = {
  onCompleted?: (response?: unknown, errors?: { message: string }[] | null) => void;
  onError?: (e: Error) => void;
  updater?: (store: { delete: (id: string) => void }) => void;
};

describe('useDeleteDraft', () => {
  const exitDraft = vi.fn();
  const commitDeletion = vi.fn();
  const exitCallbacks = () => exitDraft.mock.calls[0][0] as Callbacks;
  const deletionCallbacks = () => commitDeletion.mock.calls[0][0] as Callbacks;

  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(useDraftContext).mockReturnValue({
      id: DRAFT.id,
      name: 'Draft',
      draft_status: 'open',
      processingCount: 0,
      currentUserAccessRight: 'admin',
    });
    vi.mocked(useSwitchDraft).mockReturnValue({ exitDraft, enterDraft: vi.fn() });
    vi.mocked(useApiMutation).mockReturnValue([commitDeletion, false] as unknown as ReturnType<typeof useApiMutation>);
  });

  describe('when the user is in a draft', () => {
    it('exits the draft before deleting it, then goes to the draft list', () => {
      const onCompleted = vi.fn();
      const { result } = renderHook(() => useDeleteDraft());
      result.current(DRAFT, { onCompleted });

      // The backend refuses deletion while in a draft context: nothing is deleted before exit completes.
      expect(exitDraft).toHaveBeenCalledTimes(1);
      expect(commitDeletion).not.toHaveBeenCalled();

      exitCallbacks().onCompleted?.({}, null);
      expect(commitDeletion).toHaveBeenCalledTimes(1);
      expect(commitDeletion.mock.calls[0][0].variables).toEqual({ id: DRAFT.id });
      expect(navigate).not.toHaveBeenCalled();

      deletionCallbacks().onCompleted?.();
      expect(navigate).toHaveBeenCalledWith(DRAFT_LIST_PATH);
      expect(onCompleted).toHaveBeenCalledTimes(1);
    });

    it('does not delete when exiting the draft fails', () => {
      const onError = vi.fn();
      const { result } = renderHook(() => useDeleteDraft());
      result.current(DRAFT, { onError });

      exitCallbacks().onError?.(new Error('exit failed'));
      expect(commitDeletion).not.toHaveBeenCalled();
      expect(navigate).not.toHaveBeenCalled();
      expect(onError).toHaveBeenCalledTimes(1);
    });

    // Relay calls onCompleted with payload errors: the user may still be in the draft.
    it('does not delete when the exit completes with errors', () => {
      const onError = vi.fn();
      const { result } = renderHook(() => useDeleteDraft());
      result.current(DRAFT, { onError });

      exitCallbacks().onCompleted?.({}, [{ message: 'exit refused' }]);
      expect(commitDeletion).not.toHaveBeenCalled();
      expect(navigate).not.toHaveBeenCalled();
      expect(MESSAGING$.notifyError).toHaveBeenCalledWith('exit refused');
      expect(onError).toHaveBeenCalledTimes(1);
    });

    it('goes to the draft list and reports the error when deletion fails after exit', () => {
      const onError = vi.fn();
      const { result } = renderHook(() => useDeleteDraft());
      result.current(DRAFT, { onError });

      exitCallbacks().onCompleted?.({}, null);
      deletionCallbacks().onError?.(new Error('delete failed'));
      expect(onError).toHaveBeenCalledTimes(1);
      expect(navigate).toHaveBeenCalledWith(DRAFT_LIST_PATH);
    });

    // The global draft list hides drafts created from an entity.
    it.each(['onCompleted', 'onError'] as const)('goes to the entity of a draft created from an entity on %s', (callback) => {
      const { result } = renderHook(() => useDeleteDraft());
      result.current({ id: DRAFT.id, entityId: 'entity-1' });

      exitCallbacks().onCompleted?.({}, null);
      if (callback === 'onCompleted') deletionCallbacks().onCompleted?.();
      else deletionCallbacks().onError?.(new Error('delete failed'));
      expect(navigate).toHaveBeenCalledWith('/dashboard/id/entity-1');
    });
  });

  describe('when the user is not in a draft', () => {
    beforeEach(() => {
      vi.mocked(useDraftContext).mockReturnValue(null);
    });

    it('deletes the draft directly, then goes to the draft list', () => {
      const { result } = renderHook(() => useDeleteDraft());
      result.current(DRAFT);

      expect(exitDraft).not.toHaveBeenCalled();
      expect(commitDeletion).toHaveBeenCalledTimes(1);
      expect(commitDeletion.mock.calls[0][0].variables).toEqual({ id: DRAFT.id });

      deletionCallbacks().onCompleted?.();
      expect(navigate).toHaveBeenCalledWith(DRAFT_LIST_PATH);
    });

    it('removes the deleted draft from the store', () => {
      const { result } = renderHook(() => useDeleteDraft());
      result.current(DRAFT);

      const store = { delete: vi.fn() };
      deletionCallbacks().updater?.(store);
      expect(store.delete).toHaveBeenCalledWith(DRAFT.id);
    });

    it('stays on the page when deletion fails', () => {
      const onError = vi.fn();
      const { result } = renderHook(() => useDeleteDraft());
      result.current(DRAFT, { onError });

      deletionCallbacks().onError?.(new Error('delete failed'));
      expect(navigate).not.toHaveBeenCalled();
      expect(onError).toHaveBeenCalledTimes(1);
    });
  });
});
