import type { ReactNode } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { act, screen, waitFor, within } from '@testing-library/react';
import { QueryRenderer as RelayQueryRenderer } from 'react-relay';
import type { GraphQLTaggedNode } from 'relay-runtime';
import { type createMockEnvironment, MockPayloadGenerator } from 'relay-test-utils';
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
const mutations: { id: unknown; input: Record<string, unknown> }[] = [];
// The app's QueryRenderer reads the global environment. A test that needs the query data sets this to the
// mock environment of its render: the query then goes through Relay, and the test resolves it.
let queryEnvironment: ReturnType<typeof createMockEnvironment> | null = null;

type QueryRendererProps = {
  query: GraphQLTaggedNode;
  variables: { id: unknown };
  render: (data: { props: unknown }) => ReactNode;
};

vi.mock('../../../relay/environment', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../relay/environment')>()),
  requestSubscription: ({ subscription, variables }: { subscription: { params?: { name?: string } }; variables: { id: unknown } }) => {
    const dispose = vi.fn();
    subscriptions.push({ name: subscription.params?.name ?? '', id: variables.id, dispose });
    return { dispose };
  },
  commitMutation: ({ variables }: { variables: { id: unknown; input: Record<string, unknown> } }) => {
    mutations.push(variables);
  },
  QueryRenderer: ({ query, variables, render }: QueryRendererProps) => {
    queries.push({ id: variables.id });
    if (!queryEnvironment) return render({ props: null });
    return (
      <RelayQueryRenderer environment={queryEnvironment} query={query} variables={variables} render={({ props }) => render({ props })} />
    );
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
    mutations.length = 0;
    queryEnvironment = null;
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

  it('submits the field being edited when the drawer is closed with Escape', async () => {
    const { user } = testRender(<LabelPopover label={labels[0]} paginationOptions={{}} />, { userContext });
    await openUpdate(user, 0);
    const drawer = await screen.findByRole('dialog', { name: 'Update a label' });
    const value = within(drawer).getByRole('textbox', { name: 'Value' });
    await user.clear(value);
    await user.type(value, 'renamed');
    await user.keyboard('{Escape}');
    // The edition stays mounted until the drawer has closed: the field loses the focus first, and submits
    await waitFor(() => expect(mutations).toContainEqual({ id: 'label-0', input: { key: 'value', value: 'renamed' } }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Update a label' })).not.toBeInTheDocument());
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

  it('subscribes to the marking definition once its drawer has loaded it, and disposes the subscription when it closes', async () => {
    const { user, relayEnv } = testRender(
      <>{markingDefinitions.map((marking) => <MarkingDefinitionPopover key={marking.id} markingDefinition={marking} paginationOptions={{}} />)}</>,
      { userContext },
    );
    queryEnvironment = relayEnv;
    await openUpdate(user, 3);
    // Nothing subscribes while the marking is loading
    expect(subscriptions).toHaveLength(0);
    act(() => {
      relayEnv.mock.resolveMostRecentOperation((operation) => MockPayloadGenerator.generate(operation, {
        MarkingDefinition: () => ({ id: 'marking-3', definition_type: 'TLP', definition: 'TLP:AMBER', x_opencti_color: '#ffc000', x_opencti_order: 3 }),
      }));
    });
    const drawer = await screen.findByRole('dialog', { name: 'Update a marking definition' });
    expect(subscriptions).toEqual([expect.objectContaining({ name: 'MarkingDefinitionEditionSubscription', id: 'marking-3' })]);

    await user.click(within(drawer).getByRole('button', { name: 'Close' }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Update a marking definition' })).not.toBeInTheDocument());
    expect(subscriptions[0].dispose).toHaveBeenCalledTimes(1);
    expect(subscriptions).toHaveLength(1);
  });

  it('still opens the delete confirmation with the edition unmounted', async () => {
    const { user } = testRender(<LabelPopover label={labels[0]} paginationOptions={{}} />, { userContext });
    await user.click(screen.getByRole('button', { name: 'Open menu' }));
    await user.click(await screen.findByRole('menuitem', { name: 'Delete' }));
    expect(await screen.findByText('Do you want to delete this label?')).toBeInTheDocument();
    expect(subscriptions).toHaveLength(0);
  });
});
