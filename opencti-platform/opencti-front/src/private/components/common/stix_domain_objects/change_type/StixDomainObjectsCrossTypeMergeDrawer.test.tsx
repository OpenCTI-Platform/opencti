import React from 'react';
import { screen, waitFor } from '@testing-library/react';
import { commitLocalUpdate } from 'relay-runtime';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import testRender from '../../../../../utils/tests/test-render';
import { environment, MESSAGING$ } from '../../../../../relay/environment';
import StixDomainObjectsCrossTypeMergeDrawer, { MERGE_PREVIEW_TIMEOUT } from './StixDomainObjectsCrossTypeMergeDrawer';

type Variables = Record<string, unknown>;

const mocks = vi.hoisted(() => ({
  navigate: vi.fn(),
  commit: vi.fn(),
  readTask: vi.fn(),
  readPreview: vi.fn(),
}));

vi.mock('react-relay', async (importOriginal) => ({
  ...(await importOriginal<typeof import('react-relay')>()),
  graphql: (query: TemplateStringsArray) => query,
}));

vi.mock('react-router', async (importOriginal) => ({
  ...(await importOriginal<typeof import('react-router')>()),
  useNavigate: () => mocks.navigate,
}));

vi.mock('../../../../../utils/hooks/useApiMutation', () => ({
  default: () => [mocks.commit, false],
}));

vi.mock('../../../../../relay/environment', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../relay/environment')>()),
  fetchQuery: (_query: unknown, variables: Variables) => ({
    toPromise: () => ('survivorId' in variables ? mocks.readPreview(variables) : mocks.readTask(variables)),
  }),
}));

const tool = {
  id: 'tool-1',
  entity_type: 'Tool',
  name: 'Mimikatz',
  description: 'Credential dumping tool',
  createdBy: { name: 'MITRE ATT&CK' },
};

const malware = {
  id: 'malware-1',
  entity_type: 'Malware',
  name: 'Mimikatz (malware)',
  description: 'Imported by feed',
  createdBy: { name: 'ACME feed' },
};

const makePreview = (overrides: Record<string, unknown> = {}) => ({
  sourceId: 'malware-1',
  sourceType: 'Malware',
  targetType: 'Tool',
  survivorId: 'tool-1',
  hasHiddenContent: false,
  fields: [
    { name: 'name', label: 'Name', kind: 'attribute', status: 'kept', value: 'Mimikatz', sourceValue: 'Mimikatz (malware)', survivorValue: 'Mimikatz' },
    { name: 'malware_types', label: 'Malware types', kind: 'attribute', status: 'note', value: null, sourceValue: 'trojan', survivorValue: null },
  ],
  relationsSummary: { kept: 2, changed: 1, relatedTo: 0, removed: 1 },
  relationGroups: [
    { action: 'changed', relationshipType: 'exploits', newRelationshipType: 'targets', otherType: 'Vulnerability', otherId: null, side: 'from', count: 1, combined: 0 },
    { action: 'removed', relationshipType: 'related-to', newRelationshipType: null, otherType: 'Tool', otherId: 'tool-1', side: 'from', count: 1, combined: 0 },
  ],
  content: [{ entityType: 'Report', count: 3 }],
  ...overrides,
});

const task = (overrides: Record<string, unknown> = {}) => ({
  backgroundTask: { id: 'task-1', completed: true, task_processed_number: 4, task_expected_number: 4, work: { errors: [] }, ...overrides },
});

const refusal = (data: Record<string, unknown>, message = 'Refused', code = 'FUNCTIONAL_ERROR') => ({
  res: { errors: [{ message, extensions: { code, data } }] },
});

describe('RFC-OCTI-0013/TST-005 StixDomainObjectsCrossTypeMergeDrawer', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.useRealTimers();
    mocks.readPreview.mockResolvedValue({ stixDomainObjectsMergePreview: makePreview() });
  });

  it('walks through survivor choice (step 1), review (step 2) and task completion', async () => {
    const onClose = vi.fn();
    const onCompleted = vi.fn();
    const notifySuccess = vi.spyOn(MESSAGING$, 'notifySuccess').mockImplementation(() => {});
    commitLocalUpdate(environment, (store) => {
      store.create('malware-1', 'Malware');
    });
    mocks.commit.mockImplementation(({ onCompleted: done }) => done({ stixDomainObjectEdit: { changeType: { id: 'task-1' } } }));
    mocks.readTask.mockResolvedValue(task());

    const { user } = testRender(
      <StixDomainObjectsCrossTypeMergeDrawer open onClose={onClose} onCompleted={onCompleted} entities={[tool, malware]} />,
    );

    // Step 1: survivor choice and info banner
    expect(screen.getByText('Different types')).toBeInTheDocument();
    expect(screen.getByText(/Later imports of the Malware will go to this Tool/)).toBeInTheDocument();

    // Advance to step 2
    await user.click(screen.getByRole('button', { name: 'Review changes' }));
    await waitFor(() => expect(mocks.readPreview).toHaveBeenCalledWith({ survivorId: 'tool-1', sourceId: 'malware-1' }));

    // Summary tiles & preview details
    expect(await screen.findByText('3 items')).toBeInTheDocument();
    expect(screen.getByText('1 kept · 1 to note')).toBeInTheDocument();
    expect(screen.queryByText(/will get a higher marking/)).not.toBeInTheDocument();

    // Confirm merge
    const mergeButton = screen.getByRole('button', { name: 'Merge' });
    expect(mergeButton).toBeEnabled();
    await user.click(mergeButton);

    expect(mocks.commit).toHaveBeenCalledWith(
      expect.objectContaining({
        variables: { id: 'malware-1', newType: 'Tool', mergeInto: 'tool-1' },
      }),
    );
    await waitFor(() => expect(mocks.navigate).toHaveBeenCalledWith('/dashboard/arsenal/tools/tool-1'));
    expect(onCompleted).toHaveBeenCalledTimes(1);
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(notifySuccess).toHaveBeenCalled();
    expect(environment.getStore().getSource().get('malware-1')).toBeNull();
  });

  it('lets the user switch the survivor in step 1 before reviewing changes', async () => {
    const { user } = testRender(
      <StixDomainObjectsCrossTypeMergeDrawer open onClose={vi.fn()} entities={[tool, malware]} />,
    );

    await user.click(screen.getByRole('radio', { name: 'Malware Mimikatz (malware)' }));
    await user.click(screen.getByRole('button', { name: 'Review changes' }));

    await waitFor(() => expect(mocks.readPreview).toHaveBeenCalledWith({ survivorId: 'malware-1', sourceId: 'tool-1' }));
  });

  it('shows the marking warning when the survivor gets a higher marking (AC-053)', async () => {
    mocks.readPreview.mockResolvedValue({
      stixDomainObjectsMergePreview: makePreview({
        fields: [
          { name: 'objectMarking', label: 'Markings', kind: 'ref', status: 'merged', survivorValue: 'TLP:CLEAR', sourceValue: 'TLP:AMBER', value: 'TLP:AMBER' },
        ],
      }),
    });

    testRender(
      <StixDomainObjectsCrossTypeMergeDrawer open onClose={vi.fn()} entities={[tool, malware]} initialSurvivorId="tool-1" initialStep={2} />,
    );

    expect(
      await screen.findByText('The kept entity will get a higher marking (TLP:AMBER). Users who can see it today may lose access to it.'),
    ).toBeInTheDocument();
  });

  it('shows blocked states (confidence, restricted) and keeps Merge disabled (AC-027)', async () => {
    mocks.readPreview.mockRejectedValueOnce(refusal({ doc_code: 'INSUFFICIENT_CONFIDENCE_LEVEL' }));
    const { unmount } = testRender(
      <StixDomainObjectsCrossTypeMergeDrawer open onClose={vi.fn()} entities={[tool, malware]} initialStep={2} />,
    );
    expect(
      await screen.findByText('Your confidence level is too low to update it. Contact someone with a higher confidence level.'),
    ).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Merge' })).toBeDisabled();
    unmount();

    mocks.readPreview.mockRejectedValueOnce(refusal({ doc_code: 'RESTRICTED_ELEMENT' }));
    testRender(
      <StixDomainObjectsCrossTypeMergeDrawer open onClose={vi.fn()} entities={[tool, malware]} initialStep={2} />,
    );
    expect(await screen.findByText('Cannot access all entities for merging')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Merge' })).toBeDisabled();
  });

  it('offers a retry on preview failure and gives up after 30 seconds', async () => {
    mocks.readPreview.mockRejectedValueOnce(new Error('Network error'));
    const { user, unmount } = testRender(
      <StixDomainObjectsCrossTypeMergeDrawer open onClose={vi.fn()} entities={[tool, malware]} initialStep={2} />,
    );

    expect(await screen.findByText('The relations could not be loaded')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Merge' })).toBeDisabled();
    await user.click(screen.getByRole('button', { name: 'Retry' }));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Merge' })).toBeEnabled());
    unmount();

    vi.useFakeTimers({ shouldAdvanceTime: true });
    mocks.readPreview.mockReturnValue(new Promise(() => {}));
    testRender(
      <StixDomainObjectsCrossTypeMergeDrawer open onClose={vi.fn()} entities={[tool, malware]} initialStep={2} />,
    );
    vi.advanceTimersByTime(MERGE_PREVIEW_TIMEOUT);
    expect(await screen.findByText('The relations could not be loaded')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Merge' })).toBeDisabled();
  });

  it('surfaces task work errors and follows resumed tasks (AC-035)', async () => {
    mocks.commit.mockImplementation(({ onCompleted: done }) => done({ stixDomainObjectEdit: { changeType: { id: 'task-1' } } }));
    mocks.readTask.mockResolvedValueOnce(task({ work: { errors: [{ message: 'Lock timeout' }] } }));

    const { user } = testRender(
      <StixDomainObjectsCrossTypeMergeDrawer open onClose={vi.fn()} entities={[tool, malware]} initialStep={2} />,
    );
    const mergeButton = await screen.findByRole('button', { name: 'Merge' });
    await waitFor(() => expect(mergeButton).toBeEnabled());
    await user.click(mergeButton);

    expect(await screen.findByText('The merge failed')).toBeInTheDocument();
    expect(screen.getByText('Lock timeout')).toBeInTheDocument();
    expect(mocks.navigate).not.toHaveBeenCalled();
  });

  it('says the merge is done when only the inference rules failed, and opens the survivor', async () => {
    mocks.commit.mockImplementation(({ onCompleted: done }) => done({ stixDomainObjectEdit: { changeType: { id: 'task-1' } } }));
    // The error is listed on the survivor: the absorbed entity is gone
    mocks.readTask.mockResolvedValueOnce(task({ work: { errors: [{ message: 'Rule insert failed', source: 'tool-1' }] } }));
    const onCompleted = vi.fn();
    const { user } = testRender(
      <StixDomainObjectsCrossTypeMergeDrawer open onClose={vi.fn()} onCompleted={onCompleted} entities={[tool, malware]} initialStep={2} />,
    );
    await waitFor(() => expect(screen.getByRole('button', { name: 'Merge' })).toBeEnabled());
    await user.click(screen.getByRole('button', { name: 'Merge' }));

    expect(await screen.findByText('The merge is done, but some inferences could not be created')).toBeInTheDocument();
    expect(screen.queryByText('The merge failed')).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Open it' }));
    expect(mocks.navigate).toHaveBeenCalledWith('/dashboard/arsenal/tools/tool-1');
    expect(onCompleted).toHaveBeenCalled();
  });

  it('clears the selection when closed while the merge runs, and keeps it when the merge failed', async () => {
    mocks.commit.mockImplementation(({ onCompleted: done }) => done({ stixDomainObjectEdit: { changeType: { id: 'task-1' } } }));
    const mergeThenClose = async (shown: string) => {
      const onClose = vi.fn();
      const onCompleted = vi.fn();
      const { user, unmount } = testRender(
        <StixDomainObjectsCrossTypeMergeDrawer open onClose={onClose} onCompleted={onCompleted} entities={[tool, malware]} initialStep={2} />,
      );
      await waitFor(() => expect(screen.getByRole('button', { name: 'Merge' })).toBeEnabled());
      await user.click(screen.getByRole('button', { name: 'Merge' }));
      await screen.findByText(shown);
      const closeButtons = screen.getAllByRole('button', { name: 'Close' });
      await user.click(closeButtons[closeButtons.length - 1]);
      expect(onClose).toHaveBeenCalledTimes(1);
      unmount();
      return onCompleted;
    };

    mocks.readTask.mockResolvedValue(task({ completed: false }));
    expect(await mergeThenClose('The merge runs in the background. You can close this panel: it goes on.')).toHaveBeenCalledTimes(1);

    mocks.readTask.mockResolvedValue(task({ work: { errors: [{ message: 'Lock timeout', source: 'malware-1' }] } }));
    expect(await mergeThenClose('The merge failed')).not.toHaveBeenCalled();
  });
});
