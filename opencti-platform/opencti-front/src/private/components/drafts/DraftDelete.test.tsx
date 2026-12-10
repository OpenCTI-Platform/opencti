import { describe, it, expect, beforeEach, vi } from 'vitest';
import { act, fireEvent, render, screen } from '@testing-library/react';
import useAuth from '../../../utils/hooks/useAuth';
import { BYPASS, KNOWLEDGE_KNUPDATE_KNDELETE } from '../../../utils/hooks/useGranted';
import DraftDelete from './DraftDelete';

vi.mock('../../../utils/hooks/useAuth', () => ({ default: vi.fn() }));
const deleteDraft = vi.fn();
vi.mock('./useDeleteDraft', () => ({ default: () => deleteDraft }));
vi.mock('../../../components/i18n', () => ({ useFormatter: () => ({ t_i18n: (s: string) => s }) }));
vi.mock('../../../components/DeleteDialog', () => ({
  default: ({ deletion, submitDelete, warning }: {
    deletion: { displayDelete: boolean };
    submitDelete: (e: unknown) => void;
    warning?: { message: string };
  }) => (
    deletion.displayDelete ? (
      <>
        {warning && <p>{warning.message}</p>}
        <button onClick={submitDelete}>Confirm</button>
      </>
    ) : null
  ),
}));
vi.mock('@common/button/Button', () => ({
  default: ({ children, onClick }: { children: string; onClick: () => void }) => <button onClick={onClick}>{children}</button>,
}));

const DRAFT_ID = 'draft-1';
const OTHER_DRAFT_WARNING = 'You are working in another draft: it will be exited before this draft is deleted.';

const caps = (...names: string[]) => names.map((name) => ({ name }));

const mockMe = (me: { capabilities: string[]; capabilitiesInDraft?: string[]; draftId?: string }) => {
  vi.mocked(useAuth).mockReturnValue({
    me: {
      id: 'user-1',
      capabilities: caps(...me.capabilities),
      capabilitiesInDraft: caps(...(me.capabilitiesInDraft ?? [])),
      draftContext: me.draftId ? { id: me.draftId } : null,
    },
  } as unknown as ReturnType<typeof useAuth>);
};

const renderDelete = (currentUserAccessRight = 'admin') => render(
  <DraftDelete draftId={DRAFT_ID} entityId="entity-1" currentUserAccessRight={currentUserAccessRight} />,
);

const confirmDelete = () => {
  fireEvent.click(screen.getByText('Delete'));
  fireEvent.click(screen.getByText('Confirm'));
};

describe('DraftDelete', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('is shown when the user can delete knowledge and edit the draft', () => {
    mockMe({ capabilities: [KNOWLEDGE_KNUPDATE_KNDELETE], draftId: DRAFT_ID });
    renderDelete();
    expect(screen.queryByText('Delete')).not.toBeNull();
  });

  it('is shown for a bypass user', () => {
    mockMe({ capabilities: [BYPASS], draftId: DRAFT_ID });
    renderDelete();
    expect(screen.queryByText('Delete')).not.toBeNull();
  });

  it('is hidden when the user can only view the draft', () => {
    mockMe({ capabilities: [KNOWLEDGE_KNUPDATE_KNDELETE], draftId: DRAFT_ID });
    renderDelete('view');
    expect(screen.queryByText('Delete')).toBeNull();
  });

  // Deletion happens after exiting the draft, where draft-only capabilities no longer apply.
  it('is hidden when the delete capability is only granted in draft', () => {
    mockMe({ capabilities: [], capabilitiesInDraft: [KNOWLEDGE_KNUPDATE_KNDELETE], draftId: DRAFT_ID });
    renderDelete();
    expect(screen.queryByText('Delete')).toBeNull();
  });

  // Exiting this draft replaces its pages with a loader, which unmounts the dialog.
  it('closes the dialog at once when deleting the draft the user is in', () => {
    mockMe({ capabilities: [KNOWLEDGE_KNUPDATE_KNDELETE], draftId: DRAFT_ID });
    renderDelete();

    expect(screen.queryByText(OTHER_DRAFT_WARNING)).toBeNull();
    confirmDelete();
    expect(deleteDraft).toHaveBeenCalledWith({ id: DRAFT_ID, entityId: 'entity-1' });
    expect(deleteDraft.mock.calls[0][1]).toBeUndefined();
    expect(screen.queryByText('Confirm')).toBeNull();
  });

  it('warns that deleting a draft exits the other draft the user is in', () => {
    mockMe({ capabilities: [KNOWLEDGE_KNUPDATE_KNDELETE], draftId: 'draft-2' });
    renderDelete();

    fireEvent.click(screen.getByText('Delete'));
    expect(screen.queryByText(OTHER_DRAFT_WARNING)).not.toBeNull();
  });

  it.each(['onCompleted', 'onError'] as const)('keeps the dialog open until the deletion ends, then closes it on %s', (callback) => {
    mockMe({ capabilities: [KNOWLEDGE_KNUPDATE_KNDELETE] });
    renderDelete();

    confirmDelete();
    expect(deleteDraft).toHaveBeenCalledTimes(1);
    expect(deleteDraft.mock.calls[0][0]).toEqual({ id: DRAFT_ID, entityId: 'entity-1' });
    expect(screen.queryByText('Confirm')).not.toBeNull();

    act(() => deleteDraft.mock.calls[0][1][callback]());
    expect(screen.queryByText('Confirm')).toBeNull();
  });
});
