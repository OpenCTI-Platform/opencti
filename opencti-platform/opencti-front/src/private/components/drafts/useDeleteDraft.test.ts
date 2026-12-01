import { describe, it, expect, beforeEach, vi } from 'vitest';
import { renderHook } from '@testing-library/react';
import useDraftContext from '../../../utils/hooks/useDraftContext';
import useApiMutation from '../../../utils/hooks/useApiMutation';
import useSwitchDraft from './useSwitchDraft';
import useDeleteDraft from './useDeleteDraft';

const navigate = vi.fn();
vi.mock('react-router', () => ({ useNavigate: () => navigate }));
vi.mock('react-relay', () => ({ graphql: vi.fn() }));
vi.mock('../../../components/i18n', () => ({ useFormatter: () => ({ t_i18n: (s: string) => s }) }));
vi.mock('../../../utils/hooks/useDraftContext', () => ({ default: vi.fn() }));
vi.mock('../../../utils/hooks/useApiMutation', () => ({ default: vi.fn() }));
vi.mock('./useSwitchDraft', () => ({ default: vi.fn() }));

const DRAFT_ID = 'draft-1';
const DRAFT_LIST_PATH = '/dashboard/data/import/draft';

type Callbacks = { onCompleted?: () => void; onError?: (e: Error) => void };

describe('useDeleteDraft', () => {
  const exitDraft = vi.fn();
  const commitDeletion = vi.fn();

  const inDraft = () => vi.mocked(useDraftContext).mockReturnValue({
    id: DRAFT_ID,
    name: 'Draft',
    draft_status: 'open',
    processingCount: 0,
    currentUserAccessRight: 'admin',
  });

  beforeEach(() => {
    vi.clearAllMocks();
    inDraft();
    vi.mocked(useSwitchDraft).mockReturnValue({ exitDraft, enterDraft: vi.fn() });
    vi.mocked(useApiMutation).mockReturnValue([commitDeletion, false] as unknown as ReturnType<typeof useApiMutation>);
  });

  describe('when the user is in a draft', () => {
    it('exits the draft before deleting it, then goes to the draft list', () => {
      const onCompleted = vi.fn();
      const { result } = renderHook(() => useDeleteDraft());
      result.current(DRAFT_ID, { onCompleted });

      // The backend refuses deletion while in a draft context: nothing is deleted before exit completes.
      expect(exitDraft).toHaveBeenCalledTimes(1);
      expect(commitDeletion).not.toHaveBeenCalled();

      (exitDraft.mock.calls[0][0] as Callbacks).onCompleted?.();
      expect(commitDeletion).toHaveBeenCalledTimes(1);
      expect(commitDeletion.mock.calls[0][0].variables).toEqual({ id: DRAFT_ID });
      expect(navigate).not.toHaveBeenCalled();

      (commitDeletion.mock.calls[0][0] as Callbacks).onCompleted?.();
      expect(navigate).toHaveBeenCalledWith(DRAFT_LIST_PATH);
      expect(onCompleted).toHaveBeenCalledTimes(1);
    });

    it('does not delete when exiting the draft fails', () => {
      const onError = vi.fn();
      const { result } = renderHook(() => useDeleteDraft());
      result.current(DRAFT_ID, { onError });

      (exitDraft.mock.calls[0][0] as Callbacks).onError?.(new Error('exit failed'));
      expect(commitDeletion).not.toHaveBeenCalled();
      expect(navigate).not.toHaveBeenCalled();
      expect(onError).toHaveBeenCalledTimes(1);
    });

    it('goes to the draft list and reports the error when deletion fails after exit', () => {
      const onError = vi.fn();
      const { result } = renderHook(() => useDeleteDraft());
      result.current(DRAFT_ID, { onError });

      (exitDraft.mock.calls[0][0] as Callbacks).onCompleted?.();
      (commitDeletion.mock.calls[0][0] as Callbacks).onError?.(new Error('delete failed'));
      expect(onError).toHaveBeenCalledTimes(1);
      expect(navigate).toHaveBeenCalledWith(DRAFT_LIST_PATH);
    });
  });

  describe('when the user is not in a draft', () => {
    beforeEach(() => {
      vi.mocked(useDraftContext).mockReturnValue(null);
    });

    it('deletes the draft directly, then goes to the draft list', () => {
      const { result } = renderHook(() => useDeleteDraft());
      result.current(DRAFT_ID);

      expect(exitDraft).not.toHaveBeenCalled();
      expect(commitDeletion).toHaveBeenCalledTimes(1);
      expect(commitDeletion.mock.calls[0][0].variables).toEqual({ id: DRAFT_ID });

      (commitDeletion.mock.calls[0][0] as Callbacks).onCompleted?.();
      expect(navigate).toHaveBeenCalledWith(DRAFT_LIST_PATH);
    });

    it('stays on the page when deletion fails', () => {
      const onError = vi.fn();
      const { result } = renderHook(() => useDeleteDraft());
      result.current(DRAFT_ID, { onError });

      (commitDeletion.mock.calls[0][0] as Callbacks).onError?.(new Error('delete failed'));
      expect(navigate).not.toHaveBeenCalled();
      expect(onError).toHaveBeenCalledTimes(1);
    });
  });
});
