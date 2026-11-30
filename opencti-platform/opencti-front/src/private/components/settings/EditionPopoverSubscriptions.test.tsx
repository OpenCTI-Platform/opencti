import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import testRender, { createMockUserContext } from '../../../utils/tests/test-render';
import LabelPopover from './labels/LabelPopover';
import KillChainPhasePopover from './kill_chain_phases/KillChainPhasePopover';
import MarkingDefinitionPopover from './marking_definitions/MarkingDefinitionPopover';

// The Labels, Kill chain phases and Marking definitions lists render one of
// these popovers per row, through the DataTable `actions` prop. Rendering the
// full pages needs their preloaded paginated queries; the leak and its fix are
// in the popovers, so they are rendered here as the rows would render them.

const ROWS = 5;

const subscriptions: { name: string; id: unknown; dispose: ReturnType<typeof vi.fn> }[] = [];
const queries: { id: unknown }[] = [];

vi.mock('../../../relay/environment', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../relay/environment')>()),
  requestSubscription: ({ subscription, variables }: { subscription: { params?: { name?: string } }; variables: { id: unknown } }) => {
    const dispose = vi.fn();
    subscriptions.push({ name: subscription.params?.name ?? '', id: variables.id, dispose });
    return { dispose };
  },
  QueryRenderer: ({ variables, render }: { variables: { id: unknown }; render: (data: { props: null }) => unknown }) => {
    queries.push({ id: variables.id });
    return render({ props: null });
  },
}));

const userContext = createMockUserContext({
  bannerSettings: { bannerHeightNumber: 0 },
  settings: { platform_protected_sensitive_config: { enabled: false } },
});

const labels = Array.from({ length: ROWS }, (_, i) => ({ id: `label-${i}`, value: `label ${i}`, color: '#ff0000', editContext: [] }));
const killChainPhases = Array.from({ length: ROWS }, (_, i) => ({
  id: `kill-chain-phase-${i}`,
  kill_chain_name: 'mitre-attack',
  phase_name: `phase ${i}`,
  x_opencti_order: i,
  editContext: [],
}));
const markingDefinitions = Array.from({ length: ROWS }, (_, i) => ({ id: `marking-${i}`, standard_id: `marking-definition--${i}` }));

const openUpdate = async (user: ReturnType<typeof testRender>['user'], row: number) => {
  await user.click(screen.getAllByRole('button', { name: 'Open menu' })[row]);
  await user.click(await screen.findByRole('menuitem', { name: 'Update' }));
};

describe('Edition popovers of the settings lists', () => {
  beforeEach(() => {
    subscriptions.length = 0;
    queries.length = 0;
  });

  it('opens no subscription for a page of labels with every drawer closed', () => {
    testRender(<>{labels.map((label) => <LabelPopover key={label.id} label={label} paginationOptions={{}} />)}</>, { userContext });
    expect(screen.getAllByRole('button', { name: 'Open menu' })).toHaveLength(ROWS);
    expect(subscriptions).toHaveLength(0);
  });

  it('opens no subscription for a page of kill chain phases with every drawer closed', () => {
    testRender(
      <>{killChainPhases.map((phase) => <KillChainPhasePopover key={phase.id} killChainPhase={phase} paginationOptions={{}} />)}</>,
      { userContext },
    );
    expect(screen.getAllByRole('button', { name: 'Open menu' })).toHaveLength(ROWS);
    expect(subscriptions).toHaveLength(0);
  });

  it('opens no subscription and no query for a page of marking definitions with every drawer closed', () => {
    testRender(
      <>{markingDefinitions.map((marking) => <MarkingDefinitionPopover key={marking.id} markingDefinition={marking} paginationOptions={{}} />)}</>,
      { userContext },
    );
    expect(screen.getAllByRole('button', { name: 'Open menu' })).toHaveLength(ROWS);
    expect(subscriptions).toHaveLength(0);
    expect(queries).toHaveLength(0);
  });

  it('subscribes to the label whose drawer is open, and disposes the subscription when it closes', async () => {
    const { user } = testRender(<>{labels.map((label) => <LabelPopover key={label.id} label={label} paginationOptions={{}} />)}</>, { userContext });
    await openUpdate(user, 2);
    const drawer = await screen.findByRole('dialog', { name: 'Update a label' });
    expect(subscriptions).toEqual([expect.objectContaining({ name: 'LabelEditionSubscription', id: 'label-2' })]);

    await user.click(within(drawer).getByRole('button', { name: 'Close' }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Update a label' })).not.toBeInTheDocument());
    expect(subscriptions[0].dispose).toHaveBeenCalledTimes(1);
    expect(subscriptions).toHaveLength(1);
  });

  it('subscribes to the kill chain phase whose drawer is open, and disposes the subscription when it closes', async () => {
    const { user } = testRender(
      <>{killChainPhases.map((phase) => <KillChainPhasePopover key={phase.id} killChainPhase={phase} paginationOptions={{}} />)}</>,
      { userContext },
    );
    await openUpdate(user, 0);
    const drawer = await screen.findByRole('dialog', { name: 'Update a kill chain phase' });
    expect(subscriptions).toEqual([expect.objectContaining({ name: 'KillChainPhaseEditionSubscription', id: 'kill-chain-phase-0' })]);

    await user.click(within(drawer).getByRole('button', { name: 'Close' }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Update a kill chain phase' })).not.toBeInTheDocument());
    expect(subscriptions[0].dispose).toHaveBeenCalledTimes(1);
  });

  it('loads the marking definition only once its drawer is opened', async () => {
    const { user } = testRender(
      <>{markingDefinitions.map((marking) => <MarkingDefinitionPopover key={marking.id} markingDefinition={marking} paginationOptions={{}} />)}</>,
      { userContext },
    );
    await openUpdate(user, 1);
    expect(queries).toEqual([{ id: 'marking-1' }]);
  });

  it('still opens the delete confirmation with the edition unmounted', async () => {
    const { user } = testRender(<LabelPopover label={labels[0]} paginationOptions={{}} />, { userContext });
    await user.click(screen.getByRole('button', { name: 'Open menu' }));
    await user.click(await screen.findByRole('menuitem', { name: 'Delete' }));
    expect(await screen.findByText('Do you want to delete this label?')).toBeInTheDocument();
    expect(subscriptions).toHaveLength(0);
  });
});
