import React from 'react';
import { screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import testRender from '../../../../../utils/tests/test-render';
import { MESSAGING$ } from '../../../../../relay/environment';
import StixDomainObjectChangeTypeDrawer from './StixDomainObjectChangeTypeDrawer';

type Variables = Record<string, unknown>;

const mocks = vi.hoisted(() => ({
  navigate: vi.fn(),
  commit: vi.fn(),
  // Answers a read of the background task
  readTask: vi.fn(),
}));

vi.mock('react-relay', async (importOriginal) => ({
  ...(await importOriginal<typeof import('react-relay')>()),
  graphql: (query: TemplateStringsArray) => query,
  useLazyLoadQuery: () => ({ stixDomainObjectChangeTypeTargets: ['Tool'] }),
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
    toPromise: () => ('newType' in variables
      ? Promise.resolve({ stixDomainObjectChangeTypePreview: preview })
      : mocks.readTask(variables)),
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

describe('StixDomainObjectChangeTypeDrawer', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('opens the entity under its new type once the task completes without error', async () => {
    const notifySuccess = vi.spyOn(MESSAGING$, 'notifySuccess');
    mocks.readTask.mockResolvedValue(task({}));
    const onClose = vi.fn();
    await confirmChange(onClose);

    await waitFor(() => expect(mocks.navigate).toHaveBeenCalledWith('/dashboard/arsenal/tools/malware-1'));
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
});
