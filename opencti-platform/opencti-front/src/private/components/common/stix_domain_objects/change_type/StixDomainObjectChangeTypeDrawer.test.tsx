import React from 'react';
import { screen, waitFor } from '@testing-library/react';
import { commitLocalUpdate } from 'relay-runtime';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import testRender from '../../../../../utils/tests/test-render';
import { environment, MESSAGING$ } from '../../../../../relay/environment';
import StixDomainObjectChangeTypeDrawer, { PREVIEW_TIMEOUT } from './StixDomainObjectChangeTypeDrawer';

type Variables = Record<string, unknown>;

const mocks = vi.hoisted(() => ({
  navigate: vi.fn(),
  commit: vi.fn(),
  // Answers a read of the background task
  readTask: vi.fn(),
  // Answers the preview
  readPreview: vi.fn(),
  // Answers the types the entity can change into
  readTargets: vi.fn(),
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

const preview = {
  sourceType: 'Malware',
  targetType: 'Tool',
  hasHiddenContent: false,
  fields: [{ name: 'name', label: 'Name', kind: 'attribute', status: 'kept', value: 'Emotet', sourceValue: null, survivorValue: null }],
  relationsSummary: { kept: 0, changed: 0, relatedTo: 0, removed: 0 },
  relationGroups: [],
  content: [],
};

// The preview carries the new type in its variables, a read of the task only the task's id
vi.mock('../../../../../relay/environment', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../relay/environment')>()),
  fetchQuery: (_query: unknown, variables: Variables) => ({
    toPromise: () => {
      if ('entityType' in variables) return mocks.readTargets(variables);
      if ('survivorId' in variables) return mocks.readPreview(variables);
      return 'newType' in variables ? mocks.readPreview(variables) : mocks.readTask(variables);
    },
  }),
}));

const entity = { id: 'malware-1', entity_type: 'Malware', name: 'Emotet' };

const task = (overrides: Record<string, unknown>) => ({
  backgroundTask: { id: 'task-1', completed: true, task_processed_number: 2, task_expected_number: 2, work: { errors: [] }, ...overrides },
});

// Opens the drawer and confirms the change: the mutation answers with the task that runs it
const confirmChange = async (onClose = vi.fn()) => {
  mocks.commit.mockImplementation(({ onCompleted }) => onCompleted({ stixDomainObjectEdit: { changeType: { id: 'task-1' } } }));
  const rendered = testRender(<StixDomainObjectChangeTypeDrawer open onClose={onClose} entity={entity} />);
  const button = await screen.findByRole('button', { name: 'Change type' });
  await waitFor(() => expect(button).toBeEnabled());
  await rendered.user.click(button);
  return rendered;
};

// A refusal of the platform, as Relay gives it
const refusal = (data: Record<string, unknown>, code = 'FUNCTIONAL_ERROR') => ({ res: { errors: [{ message: 'Refused', extensions: { code, data } }] } });

const openDrawer = async () => {
  const rendered = testRender(<StixDomainObjectChangeTypeDrawer open onClose={vi.fn()} entity={entity} />);
  await waitFor(() => expect(mocks.readPreview).toHaveBeenCalled());
  return rendered;
};

describe('RFC-OCTI-0013/TST-005 StixDomainObjectChangeTypeDrawer', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.useRealTimers();
    mocks.readPreview.mockResolvedValue({ stixDomainObjectChangeTypePreview: preview });
    mocks.readTargets.mockResolvedValue({ stixDomainObjectChangeTypeTargets: ['Tool'] });
  });

  it('offers a retry when the types the entity can change into fail to load, and stays in the drawer', async () => {
    mocks.readTargets.mockRejectedValueOnce(new Error('Network error'));
    const { user } = testRender(<StixDomainObjectChangeTypeDrawer open onClose={vi.fn()} entity={entity} />);

    expect(await screen.findByText('The types this entity can change into could not be loaded')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Retry' }));
    await waitFor(() => expect(mocks.readPreview).toHaveBeenCalled());
    expect(mocks.readTargets).toHaveBeenCalledTimes(2);
  });

  it('follows the task that resumes a change stopped by a transient error, then opens the entity', async () => {
    const resumedTaskId = '5d4c3b2a-1f0e-4d9c-8b7a-6f5e4d3c2b1a';
    mocks.readTask
      // The resuming task is named on the task, whatever the error says
      .mockResolvedValueOnce(task({ task_resumed_by: resumedTaskId, work: { errors: [{ message: 'Lock timeout' }] } }))
      .mockResolvedValueOnce(task({ id: resumedTaskId }));
    await confirmChange();

    await waitFor(() => expect(mocks.navigate).toHaveBeenCalledWith('/dashboard/arsenal/tools/malware-1'), { timeout: 5000 });
    expect(mocks.readTask).toHaveBeenLastCalledWith({ id: resumedTaskId });
    expect(screen.queryByText('The change of type failed')).not.toBeInTheDocument();
  });

  it('offers to open the existing entity of the new type, and keeps the change disabled (AC-013)', async () => {
    mocks.readPreview.mockRejectedValue(refusal({ doc_code: 'CHANGE_TYPE_TARGET_EXISTS', existing_id: 'tool-1', existing_name: 'Emotet' }));
    const { user } = await openDrawer();

    expect(await screen.findByText('A Tool named Emotet already exists')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Change type' })).toBeDisabled();
    await user.click(screen.getByRole('button', { name: 'Open it' }));
    expect(mocks.navigate).toHaveBeenCalledWith('/dashboard/arsenal/tools/tool-1');
  });

  it('switches to the cross-type merge drawer at step 2 when clicking Merge into it instead (AC-013)', async () => {
    mocks.readPreview
      .mockRejectedValueOnce(refusal({ doc_code: 'CHANGE_TYPE_TARGET_EXISTS', existing_id: 'tool-1', existing_name: 'Emotet' }))
      .mockResolvedValueOnce({ stixDomainObjectsMergePreview: { ...preview, sourceId: 'malware-1', survivorId: 'tool-1' } });
    const { user } = await openDrawer();

    await user.click(await screen.findByRole('button', { name: 'Merge into it instead' }));

    await waitFor(() => expect(mocks.readPreview).toHaveBeenCalledWith({ survivorId: 'tool-1', sourceId: 'malware-1' }));
    expect(await screen.findByRole('button', { name: 'Merge' })).toBeEnabled();

    // Back returns to the change of type, which has no survivor to choose
    await user.click(screen.getByRole('button', { name: 'Back' }));
    expect(await screen.findByRole('button', { name: 'Change type' })).toBeInTheDocument();
    expect(screen.queryByText('Choose the entity to keep')).not.toBeInTheDocument();
  });

  it('refuses without naming a hidden entity of the new type (AC-014)', async () => {
    mocks.readPreview.mockRejectedValue(refusal({ doc_code: 'RESTRICTED_ELEMENT' }));
    await openDrawer();

    expect(await screen.findByText('A restricted entity of this type already exists')).toBeInTheDocument();
    expect(screen.queryByText(/Emotet already exists/)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Change type' })).toBeDisabled();
  });

  it('says why when the user\'s confidence is too low or a workflow transition is running (AC-027, AC-012)', async () => {
    mocks.readPreview.mockRejectedValue(refusal({ doc_code: 'INSUFFICIENT_CONFIDENCE_LEVEL' }));
    const { unmount } = await openDrawer();
    expect(await screen.findByText('Your confidence level is too low to update it. Contact someone with a higher confidence level.')).toBeInTheDocument();
    unmount();

    mocks.readPreview.mockRejectedValue(refusal({ doc_code: 'CHANGE_TYPE_WORKFLOW_PENDING' }));
    await openDrawer();
    expect(await screen.findByText('You can\'t change the type of this entity.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Change type' })).toBeDisabled();
  });

  it('offers a retry when the preview fails, and keeps the change disabled until it answers', async () => {
    mocks.readPreview.mockRejectedValueOnce(new Error('Network error'));
    const { user } = await openDrawer();

    expect(await screen.findByText('The relations could not be loaded')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Change type' })).toBeDisabled();
    await user.click(screen.getByRole('button', { name: 'Retry' }));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Change type' })).toBeEnabled());
    expect(mocks.readPreview).toHaveBeenCalledTimes(2);
  });

  it('gives up a preview that takes longer than 30 seconds', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    mocks.readPreview.mockReturnValue(new Promise(() => {}));
    await openDrawer();

    vi.advanceTimersByTime(PREVIEW_TIMEOUT);

    expect(await screen.findByText('The relations could not be loaded')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Change type' })).toBeDisabled();
  });

  it('shows the relations processed out of those expected while the task runs (AC-035)', async () => {
    mocks.readTask.mockResolvedValue(task({ completed: false, task_processed_number: 1, task_expected_number: 4 }));
    await confirmChange();

    expect(await screen.findByText('1 / 4')).toBeInTheDocument();
    // As every background task launched from the UI: a link to the page of the tasks
    expect(screen.getByRole('link', { name: 'the dedicated page' })).toHaveAttribute('href', '/dashboard/data/processing/tasks');
    expect(mocks.navigate).not.toHaveBeenCalled();
  });

  it('evicts the old Relay store record and opens the entity under its new type once the task completes without error', async () => {
    const notifySuccess = vi.spyOn(MESSAGING$, 'notifySuccess');
    commitLocalUpdate(environment, (store) => {
      store.create(entity.id, 'Malware');
    });
    expect(environment.getStore().getSource().get(entity.id)).toBeDefined();
    mocks.readTask.mockResolvedValue(task({}));
    const onClose = vi.fn();
    await confirmChange(onClose);

    await waitFor(() => expect(mocks.navigate).toHaveBeenCalledWith('/dashboard/arsenal/tools/malware-1'));
    expect(environment.getStore().getSource().get(entity.id)).toBeNull();
    expect(onClose).toHaveBeenCalled();
    expect(notifySuccess).toHaveBeenCalled();
  });

  it('shows the failure the task manager listed on the work, and stays on the entity', async () => {
    const notifySuccess = vi.spyOn(MESSAGING$, 'notifySuccess');
    mocks.readTask.mockResolvedValue(task({ errors: [], work: { errors: [{ message: 'Lock timeout' }] } }));
    await confirmChange();

    expect(await screen.findByText('The change of type failed')).toBeInTheDocument();
    expect(screen.getByText('Lock timeout')).toBeInTheDocument();
    expect(mocks.navigate).not.toHaveBeenCalled();
    expect(notifySuccess).not.toHaveBeenCalled();
  });

  it('says the progress can no longer be followed when the task is gone', async () => {
    mocks.readTask.mockResolvedValue({ backgroundTask: null });
    await confirmChange();

    expect(await screen.findByText('The progress of the change of type can\'t be followed here')).toBeInTheDocument();
    expect(mocks.navigate).not.toHaveBeenCalled();
  });

  it('neither reads the task again nor opens the entity once the drawer is closed', async () => {
    let answer: (value: unknown) => void = () => {};
    mocks.readTask.mockReturnValue(new Promise((resolve) => {
      answer = resolve;
    }));
    const { rerender } = await confirmChange();
    await waitFor(() => expect(mocks.readTask).toHaveBeenCalledTimes(1));

    // The drawer closes while the read is in flight, then the task completes
    rerender(<StixDomainObjectChangeTypeDrawer open={false} onClose={vi.fn()} entity={entity} />);
    answer(task({}));
    await new Promise((resolve) => setTimeout(resolve, 0));

    expect(mocks.navigate).not.toHaveBeenCalled();
    expect(mocks.readTask).toHaveBeenCalledTimes(1);
  });

  it('ignores mutation completion if the drawer closed while submitting', async () => {
    let complete: (response: unknown) => void = () => {};
    mocks.commit.mockImplementation(({ onCompleted }) => {
      complete = onCompleted;
    });
    const rendered = testRender(<StixDomainObjectChangeTypeDrawer open onClose={vi.fn()} entity={entity} />);
    const button = await screen.findByRole('button', { name: 'Change type' });
    await waitFor(() => expect(button).toBeEnabled());
    await rendered.user.click(button);

    rendered.rerender(<StixDomainObjectChangeTypeDrawer open={false} onClose={vi.fn()} entity={entity} />);
    complete({ stixDomainObjectEdit: { changeType: { id: 'task-1' } } });

    expect(mocks.readTask).not.toHaveBeenCalled();
  });
});
