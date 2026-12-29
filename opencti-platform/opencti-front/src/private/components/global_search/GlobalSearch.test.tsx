import React from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, screen, waitFor } from '@testing-library/react';
import testRender from '../../../utils/tests/test-render';
import GlobalSearch from './GlobalSearch';
import { recordVisit } from './visitHistory';

const ai = { enterprise: true, enabled: true, fullyActive: true, agents: false };
const apt28 = { id: 'apt28', entity_type: 'Intrusion-Set', representative: { main: 'APT28' } };
const mockNavigate = vi.fn();
vi.mock('react-router', async (importOriginal) => ({
  ...(await importOriginal<typeof import('react-router')>()),
  useNavigate: () => mockNavigate,
}));
vi.mock('../../../relay/environment', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../relay/environment')>()),
  fetchQuery: (_: unknown, variables: { search?: string; filters?: unknown }) => ({
    subscribe: ({ next }: { next: (data: unknown) => void }) => {
      next({ stixCoreObjects: { edges: variables.search === 'apt' || variables.filters ? [{ node: apt28 }] : [] } });
      return { unsubscribe: () => undefined };
    },
    toPromise: () => Promise.resolve({ stixCoreRelationships: { edges: [] } }),
  }),
}));
vi.mock('../../../utils/hooks/useEnterpriseEdition', () => ({ default: () => ai.enterprise }));
vi.mock('../../../utils/hooks/useAI', () => ({ default: () => ({ enabled: ai.enabled, configured: true, fullyActive: ai.fullyActive }) }));
vi.mock('../../../utils/hooks/useAppData', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../utils/hooks/useAppData')>()),
  useComputeLink: () => ({ id }: { id: string }) => `/dashboard/id/${id}`,
}));
vi.mock('../chatbox/ChatbotContext', () => ({ useChatbot: () => ({ xtmOneConfigured: ai.agents }) }));
vi.mock('../../../utils/ai/agentApi', () => ({ fetchAgentsForIntent: () => Promise.resolve([{ slug: 'nlq-agent' }]) }));
vi.mock('../nav/useNavSearch', () => ({ default: () => [] }));

const setup = () => {
  const onAskAI = vi.fn();
  const { user } = testRender(<GlobalSearch keyword="" onAskAI={onAskAI} asking={false} style={{}} />);
  return { onAskAI, user };
};
const open = () => fireEvent.keyDown(document.body, { key: 'k', ctrlKey: true });

describe('GlobalSearch', () => {
  beforeEach(() => {
    mockNavigate.mockClear();
    localStorage.clear();
    Object.assign(ai, { enterprise: true, enabled: true, fullyActive: true, agents: false });
  });

  it('opens and closes with Ctrl K, and with the search shortcut', () => {
    setup();
    expect(screen.queryByRole('combobox')).not.toBeInTheDocument();
    open();
    expect(screen.getByRole('combobox')).toHaveFocus();
    open();
    expect(screen.queryByRole('combobox')).not.toBeInTheDocument();
    fireEvent.keyDown(document.body, { key: '/' });
    expect(screen.getByRole('combobox')).toHaveFocus();
  });

  it('searches on Enter', async () => {
    const { user } = setup();
    open();
    await user.type(screen.getByRole('combobox'), 'apt{Enter}');
    expect(mockNavigate).toHaveBeenCalledWith('/dashboard/search/knowledge/apt');
    expect(screen.queryByRole('combobox')).not.toBeInTheDocument();
  });

  it('suggests the matching entities and opens the chosen one', async () => {
    const { user } = setup();
    open();
    await user.type(screen.getByRole('combobox'), 'apt');
    await user.click(await screen.findByRole('option', { name: /APT28/ }));
    expect(mockNavigate).toHaveBeenCalledWith('/dashboard/id/apt28');
  });

  it('opens the navigation history', async () => {
    const { user } = setup();
    await user.click(screen.getByRole('button', { name: /Navigation history/ }));
    expect(screen.getByRole('region', { name: 'Navigation history' })).toBeInTheDocument();
    await user.keyboard('{Escape}');
    expect(screen.queryByRole('region', { name: 'Navigation history' })).not.toBeInTheDocument();
  });

  it('names the visited entities from the platform, and leaves out those it does not return', async () => {
    const { user } = setup();
    act(() => {
      recordVisit({ path: '/dashboard/id/apt28', entityId: 'apt28' });
      recordVisit({ path: '/dashboard/id/deleted', entityId: 'deleted' });
    });
    expect(JSON.stringify(localStorage)).not.toContain('APT28');
    await user.click(screen.getByRole('button', { name: /Navigation history/ }));
    expect(await screen.findByRole('button', { name: /APT28/ })).toBeInTheDocument();
    expect(screen.queryByText('No longer available')).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Path' }));
    expect(screen.getByText('No longer available')).toBeInTheDocument();
  });

  describe('AI search', () => {
    it('comes second, after the plain search that Enter runs', async () => {
      const { onAskAI, user } = setup();
      open();
      await user.type(screen.getByRole('combobox'), 'who targets energy');
      const options = screen.getAllByRole('option');
      expect(options[0]).toHaveTextContent('Search "who targets energy"');
      expect(options[0]).toHaveAttribute('aria-selected', 'true');
      expect(options[1]).toHaveTextContent('Ask AI: "who targets energy"');
      await user.click(options[1]);
      await waitFor(() => expect(onAskAI).toHaveBeenCalledWith('who targets energy', undefined));
    });

    it('goes through the agent when the platform uses agents', async () => {
      ai.agents = true;
      const { onAskAI, user } = setup();
      open();
      await user.type(screen.getByRole('combobox'), 'energy');
      await user.click(screen.getByRole('option', { name: /Ask AI/ }));
      await waitFor(() => expect(onAskAI).toHaveBeenCalledWith('energy', 'nlq-agent'));
    });

    it.each([{ enterprise: false }, { enabled: false }, { agents: true, fullyActive: false }])('is not offered with %o', async (setting) => {
      Object.assign(ai, setting);
      const { user } = setup();
      open();
      await user.type(screen.getByRole('combobox'), 'energy');
      expect(screen.queryByRole('option', { name: /Ask AI/ })).not.toBeInTheDocument();
    });
  });
});
