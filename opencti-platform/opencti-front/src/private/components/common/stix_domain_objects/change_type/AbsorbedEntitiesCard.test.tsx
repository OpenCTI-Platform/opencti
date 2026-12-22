import React from 'react';
import { act, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import testRender from '../../../../../utils/tests/test-render';
import AbsorbedEntitiesCard from './AbsorbedEntitiesCard';
import CreationRedirectWarning, { REDIRECT_LOOKUP_DELAY } from './CreationRedirectWarning';
import { withAbsorbedEntities } from './absorbedEntitiesLayout';

const mocks = vi.hoisted(() => ({
  flagOn: true,
  canMerge: true,
  draft: null as unknown,
  stopping: false,
  commit: vi.fn(),
  read: vi.fn(),
}));

vi.mock('react-relay', async (importOriginal) => ({
  ...(await importOriginal<typeof import('react-relay')>()),
  graphql: (query: TemplateStringsArray) => query,
}));
vi.mock('../../../../../utils/hooks/useHelper', () => ({
  default: () => ({ isFeatureEnable: (id: string) => id === 'CROSS_TYPE_MERGE' && mocks.flagOn }),
}));
vi.mock('../../../../../utils/hooks/useGranted', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../utils/hooks/useGranted')>()),
  default: () => mocks.canMerge,
}));
vi.mock('../../../../../utils/hooks/useDraftContext', () => ({ default: () => mocks.draft }));
vi.mock('../../../../../utils/hooks/useApiMutation', () => ({ default: () => [mocks.commit, mocks.stopping] }));
vi.mock('../../../../../relay/environment', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../relay/environment')>()),
  fetchQuery: (_query: unknown, variables: Record<string, unknown>) => ({ toPromise: () => mocks.read(variables) }),
}));

const entity = { id: 'tool-1', entity_type: 'Tool', name: 'Mimikatz' };
const absorbed = (name: string) => ({
  id: `malware--${name}`, entity_type: 'Malware', name, merged_at: '2026-12-22T10:00:00.000Z', merged_by: { id: 'admin', name: 'admin' },
});
const answer = (...names: string[]) => ({ stixDomainObject: { id: entity.id, absorbedEntities: names.map(absorbed) } });

beforeEach(() => {
  vi.clearAllMocks();
  Object.assign(mocks, { flagOn: true, canMerge: true, draft: null, stopping: false });
});

describe('RFC-OCTI-0013/TST-005 AbsorbedEntitiesCard', () => {
  const openDialog = async () => {
    mocks.read.mockResolvedValue(answer('Mimikatz', 'mimi'));
    const rendered = testRender(<AbsorbedEntitiesCard entity={entity} />);
    await rendered.user.click(await screen.findByRole('button', { name: 'Stop redirecting Malware mimi' }));
    expect(await screen.findByText('Stop redirecting Malware mimi?')).toBeInTheDocument();
    return rendered;
  };

  it('lists what the entity absorbed', async () => {
    mocks.read.mockResolvedValue(answer('Mimikatz', 'mimi'));
    testRender(<AbsorbedEntitiesCard entity={entity} />);
    expect(await screen.findByRole('table', { name: 'Absorbed entities' })).toBeInTheDocument();
    expect(screen.getByText('mimi')).toBeInTheDocument();
    expect(screen.getAllByText('admin')).toHaveLength(2);
    expect(mocks.read).toHaveBeenCalledWith({ id: entity.id });
  });

  it.each([
    ['nothing was absorbed', () => mocks.read.mockResolvedValue(answer())],
    ['the list cannot be loaded', () => mocks.read.mockRejectedValue(new Error('Network error'))],
  ])('is hidden when %s', async (_, prepare) => {
    prepare();
    testRender(<AbsorbedEntitiesCard entity={entity} />);
    await waitFor(() => expect(mocks.read).toHaveBeenCalled());
    expect(screen.queryByText('Absorbed entities')).not.toBeInTheDocument();
  });

  it('asks nothing when the feature is disabled', () => {
    mocks.flagOn = false;
    testRender(<AbsorbedEntitiesCard entity={entity} />);
    expect(mocks.read).not.toHaveBeenCalled();
  });

  it.each([
    ['without the merge permission', { canMerge: false }],
    ['in a draft', { draft: { id: 'draft-1' } }],
  ])('has no stop action %s', async (_, state) => {
    Object.assign(mocks, state);
    mocks.read.mockResolvedValue(answer('mimi'));
    testRender(<AbsorbedEntitiesCard entity={entity} />);
    expect(await screen.findByText('mimi')).toBeInTheDocument();
    expect(screen.queryByRole('button')).not.toBeInTheDocument();
  });

  it('stops the redirect once confirmed, and removes the line', async () => {
    mocks.commit.mockImplementation(({ onCompleted }) => onCompleted({}));
    const { user } = await openDialog();
    expect(screen.getByText('Nothing moves back')).toBeInTheDocument();
    expect(mocks.commit).not.toHaveBeenCalled();
    await user.click(screen.getByRole('button', { name: 'Stop redirect' }));
    expect(mocks.commit.mock.calls[0][0].variables).toEqual({ id: entity.id, absorbedId: 'malware--mimi' });
    await waitFor(() => expect(screen.queryByText('mimi')).not.toBeInTheDocument());
    expect(screen.getByText('Mimikatz')).toBeInTheDocument();
  });

  it('shows the error in the dialog and keeps the line when it fails (AC-054)', async () => {
    mocks.commit.mockImplementation(({ onError }) => onError({ res: { errors: [{ message: 'Execution timeout', extensions: { code: 'LOCK_ERROR', data: {} } }] } }));
    const { user } = await openDialog();
    await user.click(screen.getByRole('button', { name: 'Stop redirect' }));
    expect(await screen.findByText('The redirect could not be stopped')).toBeInTheDocument();
    expect(screen.getByText('Another operation is running on this entity. Try again in a moment.')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(await screen.findByText('mimi')).toBeInTheDocument();
  });
});

describe('RFC-OCTI-0013/TST-005 CreationRedirectWarning', () => {
  const target = { stixCoreObjectRedirectTarget: { id: 'tool-1', entity_type: 'Tool', representative: { main: 'Mimikatz' } } };
  const wait = () => act(() => new Promise((resolve) => {
    setTimeout(resolve, REDIRECT_LOOKUP_DELAY + 100);
  }));

  it('names the entity the creation will update', async () => {
    mocks.read.mockResolvedValue(target);
    testRender(<CreationRedirectWarning entityType="Malware" name="mimi" />);
    expect(await screen.findByText('This Malware is now Tool Mimikatz', {}, { timeout: 2000 })).toBeInTheDocument();
    expect(mocks.read).toHaveBeenCalledWith({ entityType: 'Malware', input: '{"name":"mimi"}' });
  });

  it.each([
    ['nothing is redirected, or the survivor is hidden', () => mocks.read.mockResolvedValue({ stixCoreObjectRedirectTarget: null })],
    ['the lookup fails', () => mocks.read.mockRejectedValue(new Error('Network error'))],
    ['the lookup has not answered', () => mocks.read.mockReturnValue(new Promise(() => {}))],
  ])('says nothing when %s', async (_, prepare) => {
    prepare();
    testRender(<CreationRedirectWarning entityType="Malware" name="mimi" />);
    await wait();
    expect(mocks.read).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole('status')).not.toBeInTheDocument();
  });

  it.each([
    ['the feature is disabled', { flagOn: false }, 'mimi'],
    ['several entities are created at once', {}, 'mimi\nkatz'],
    ['there is no name yet', {}, ''],
  ])('looks for nothing when %s', async (_, state, name) => {
    Object.assign(mocks, state);
    testRender(<CreationRedirectWarning entityType="Malware" name={name} />);
    await wait();
    expect(mocks.read).not.toHaveBeenCalled();
  });
});

describe('withAbsorbedEntities', () => {
  const keys = (...layout: string[]) => withAbsorbedEntities(layout.map((key) => ({ key, width: 6 }))).map(({ key }) => key);
  it('puts the card below the details and the basic information, in any order', () => {
    expect(keys('details', 'basicInformation', 'notes')).toEqual(['details', 'basicInformation', 'absorbedEntities', 'notes']);
    expect(keys('basicInformation', 'notes', 'details')).toEqual(['basicInformation', 'notes', 'details', 'absorbedEntities']);
  });
});
