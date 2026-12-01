import { describe, it, expect, beforeEach, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import useAuth from '../../../utils/hooks/useAuth';
import { BYPASS, KNOWLEDGE_KNUPDATE_KNDELETE } from '../../../utils/hooks/useGranted';
import DraftDelete from './DraftDelete';

vi.mock('../../../utils/hooks/useAuth', () => ({ default: vi.fn() }));
vi.mock('./useDeleteDraft', () => ({ default: () => vi.fn() }));
vi.mock('../../../components/i18n', () => ({ useFormatter: () => ({ t_i18n: (s: string) => s }) }));
vi.mock('../../../components/DeleteDialog', () => ({ default: () => null }));
vi.mock('@common/button/Button', () => ({ default: ({ children }: { children: string }) => <button>{children}</button> }));

const caps = (...names: string[]) => names.map((name) => ({ name }));

const mockMe = (me: { capabilities: string[]; capabilitiesInDraft?: string[]; inDraft: boolean }) => {
  vi.mocked(useAuth).mockReturnValue({
    me: {
      id: 'user-1',
      capabilities: caps(...me.capabilities),
      capabilitiesInDraft: caps(...(me.capabilitiesInDraft ?? [])),
      draftContext: me.inDraft ? { id: 'draft-1' } : null,
    },
  } as unknown as ReturnType<typeof useAuth>);
};

const renderDelete = (currentUserAccessRight = 'admin') => render(
  <DraftDelete draftId="draft-1" currentUserAccessRight={currentUserAccessRight} />,
);

describe('DraftDelete', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('is shown when the user can delete knowledge and edit the draft', () => {
    mockMe({ capabilities: [KNOWLEDGE_KNUPDATE_KNDELETE], inDraft: true });
    renderDelete();
    expect(screen.queryByText('Delete')).not.toBeNull();
  });

  it('is shown for a bypass user', () => {
    mockMe({ capabilities: [BYPASS], inDraft: true });
    renderDelete();
    expect(screen.queryByText('Delete')).not.toBeNull();
  });

  it('is hidden when the user can only view the draft', () => {
    mockMe({ capabilities: [KNOWLEDGE_KNUPDATE_KNDELETE], inDraft: true });
    renderDelete('view');
    expect(screen.queryByText('Delete')).toBeNull();
  });

  // Deletion happens after exiting the draft, where draft-only capabilities no longer apply.
  it('is hidden when the delete capability is only granted in draft', () => {
    mockMe({ capabilities: [], capabilitiesInDraft: [KNOWLEDGE_KNUPDATE_KNDELETE], inDraft: true });
    renderDelete();
    expect(screen.queryByText('Delete')).toBeNull();
  });
});
