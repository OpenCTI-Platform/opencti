import React from 'react';
import { act, fireEvent, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import testRender, { createMockUserContext } from '../../../../utils/tests/test-render';
import BlockedTransitionDialog from './BlockedTransitionDialog';
import { blockingConditionKeys, parseBlockingConditions } from './blockedTransitionConditions';
import { registerEntityEditionOpener } from '../../../../components/entityEditionOpener';
import type { FilterGroup } from '../../../../utils/filters/filtersHelpers-types';
import { logger } from '../../../../utils/logging/logger';

const LONG_VALUE = 'A very long description value that must wrap fully';

const filter = (key: string | string[], values: string[]) => ({ key, values, operator: 'eq', mode: 'or' });

const conditions = {
  mode: 'and',
  filters: [filter(['objectAssignee'], ['@me']), filter('description', [LONG_VALUE])],
  filterGroups: [],
};

type RelayEnv = ReturnType<typeof testRender>['relayEnv'];

// Answers a pending query by name, whatever order the dialog issues its queries in.
const resolveQuery = async (relayEnv: RelayEnv, name: string, data: object) => {
  const operation = relayEnv.mock.getAllOperations().find((o) => o.request.node.params.name === name);
  if (!operation) throw new Error(`No pending ${name}`);
  await act(async () => relayEnv.mock.resolve(operation, { data }));
};

const representative = (value: string | null, id = value) => ({ representativeId: id, value, entity_type: null, color: null });

const resolveConditions = async (relayEnv: RelayEnv, representatives: ReturnType<typeof representative>[]) => {
  await resolveQuery(relayEnv, 'FilterValuesContentQuery', { filtersRepresentatives: representatives });
  // Filter values then load the vocabulary categories; none apply here.
  if (relayEnv.mock.getAllOperations().some((o) => o.request.node.params.name === 'useVocabularyCategoryQuery')) {
    await resolveQuery(relayEnv, 'useVocabularyCategoryQuery', { vocabularyCategories: [] });
  }
};

const renderDialog = (overrides: Partial<React.ComponentProps<typeof BlockedTransitionDialog>> = {}) => {
  const onClose = vi.fn();
  const result = testRender(
    <BlockedTransitionDialog
      open
      onClose={onClose}
      event="answer"
      entityType="Report"
      toStatusName="C"
      blockingConditions={JSON.stringify(conditions)}
      {...overrides}
    />,
    {
      userContext: createMockUserContext({
        schema: { scrs: [], sdos: [], scos: [], smos: [], filterKeysSchema: new Map([['Report', new Map()]]) },
      }),
    },
  );
  return { ...result, onClose };
};

describe('blocked transition condition helpers', () => {
  it('returns null for invalid conditions', () => {
    expect(parseBlockingConditions('not json')).toBeNull();
    expect(parseBlockingConditions(null)).toBeNull();
    expect(parseBlockingConditions('')).toBeNull();
  });

  it('lists unique keys, top level first, then nested groups', () => {
    const group = {
      mode: 'and',
      filters: [filter('objectAssignee', ['x']), filter('description', ['y']), filter('objectAssignee', ['z'])],
      filterGroups: [{ mode: 'or', filters: [filter('objectLabel', ['l'])], filterGroups: [] }],
    } as FilterGroup;
    expect(blockingConditionKeys(group)).toEqual(['objectAssignee', 'description', 'objectLabel']);
  });

  it('reads keys sent by the backend as arrays', () => {
    expect(blockingConditionKeys(conditions as unknown as FilterGroup)).toEqual(['objectAssignee', 'description']);
  });

  it('gives a filter without values an empty list and drops a filter without key', () => {
    const parsed = parseBlockingConditions(JSON.stringify({
      mode: 'and',
      filters: [{ key: 'objectAssignee', operator: 'nil' }, { values: ['x'] }],
      filterGroups: [{ mode: 'or', filters: [{ key: ['name'] }] }],
    }));
    expect(parsed?.filters).toEqual([expect.objectContaining({ key: 'objectAssignee', operator: 'nil', values: [] })]);
    expect(parsed?.filters).toHaveLength(1);
    expect(parsed?.filterGroups[0].filters).toEqual([expect.objectContaining({ key: 'name', values: [] })]);
  });

  it('turns the array keys of a filter group nested in values into string keys', () => {
    const parsed = parseBlockingConditions(JSON.stringify({
      mode: 'and',
      filters: [{ key: ['dynamicFrom'], values: [{ mode: 'and', filters: [{ key: ['name'], values: ['x'] }], filterGroups: [] }] }],
      filterGroups: [],
    }));
    const nested = parsed?.filters[0].values[0] as FilterGroup;
    expect(nested.filters[0].key).toBe('name');
  });

  it('treats a group without any condition as no conditions', () => {
    expect(parseBlockingConditions('{}')).toBeNull();
    expect(parseBlockingConditions(JSON.stringify({ mode: 'and', filters: [{ values: ['x'] }], filterGroups: [{ filters: [] }] }))).toBeNull();
  });

  it('gives a group without mode the default and mode', () => {
    const parsed = parseBlockingConditions(JSON.stringify({ filters: [filter('name', ['x'])], filterGroups: [{ filters: [filter('name', ['y'])] }] }));
    expect(parsed?.mode).toBe('and');
    expect(parsed?.filterGroups[0].mode).toBe('and');
  });

  it('returns no keys without conditions', () => {
    expect(blockingConditionKeys(null)).toEqual([]);
  });
});

describe('BlockedTransitionDialog', () => {
  it('shows title, description and the full long value', async () => {
    const { relayEnv } = renderDialog();
    expect(screen.getByText('“answer” is not available yet')).toBeInTheDocument();
    expect(screen.getByText('Moving to C depends on the conditions below.')).toBeInTheDocument();
    // Answer the filter representatives query the way the backend does: a text
    // value is its own representative.
    await resolveConditions(relayEnv, [representative(LONG_VALUE)]);
    expect(await screen.findByText(LONG_VALUE, { exact: false })).toBeInTheDocument();
    expect(screen.getByTestId('workflow-blocked-dialog')).toHaveTextContent(LONG_VALUE);
  });

  it('shows a nested group as one row joined by the group mode', async () => {
    const nested = {
      mode: 'and',
      filters: [filter('description', [LONG_VALUE])],
      filterGroups: [{ mode: 'or', filters: [filter('name', ['alpha']), filter('name', ['beta'])], filterGroups: [] }],
    };
    const { relayEnv } = renderDialog({ blockingConditions: JSON.stringify(nested) });
    await resolveConditions(relayEnv, [LONG_VALUE, 'alpha', 'beta'].map((v) => representative(v)));
    await screen.findByText('alpha', { exact: false });
    const rows = screen.getAllByTestId('workflow-blocked-dialog-condition');
    expect(rows).toHaveLength(2);
    expect(rows[1].textContent).toMatch(/alpha.*OR.*beta/);
  });

  it('keeps the logic of a group nested inside a nested group', async () => {
    // description AND (alpha OR (beta AND gamma)): flattening the inner group
    // would show "alpha OR beta OR gamma", a different condition.
    const deep = {
      mode: 'and',
      filters: [filter('description', [LONG_VALUE])],
      filterGroups: [{
        mode: 'or',
        filters: [filter('name', ['alpha'])],
        filterGroups: [{ mode: 'and', filters: [filter('name', ['beta']), filter('name', ['gamma'])], filterGroups: [] }],
      }],
    };
    const { relayEnv } = renderDialog({ blockingConditions: JSON.stringify(deep) });
    await resolveConditions(relayEnv, [LONG_VALUE, 'alpha', 'beta', 'gamma'].map((v) => representative(v)));
    await screen.findByText('gamma', { exact: false });
    const rows = screen.getAllByTestId('workflow-blocked-dialog-condition');
    expect(rows).toHaveLength(2);
    expect(rows[1].textContent).toMatch(/alpha.*OR.*\(.*beta.*AND.*gamma.*\)/);
  });

  it('shows a condition with no values without crashing', async () => {
    const noValues = { mode: 'and', filters: [{ key: 'description', operator: 'nil', mode: 'or' }], filterGroups: [] };
    const { relayEnv } = renderDialog({ blockingConditions: JSON.stringify(noValues) });
    await resolveConditions(relayEnv, []);
    expect(await screen.findAllByTestId('workflow-blocked-dialog-condition')).toHaveLength(1);
  });

  it('shows a long field name in full', async () => {
    const longKey = 'x_opencti_a_very_long_custom_field_name';
    const condition = { mode: 'and', filters: [{ key: longKey, operator: 'nil', mode: 'or' }], filterGroups: [] };
    const { relayEnv } = renderDialog({ blockingConditions: JSON.stringify(condition) });
    await resolveConditions(relayEnv, []);
    const [row] = await screen.findAllByTestId('workflow-blocked-dialog-condition');
    expect(row).toHaveTextContent(longKey);
  });

  it('Escape calls onClose', () => {
    const { onClose } = renderDialog();
    fireEvent.keyDown(screen.getByTestId('workflow-blocked-dialog'), { key: 'Escape' });
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('Close calls onClose', () => {
    const { onClose } = renderDialog();
    const close = screen.getByTestId('workflow-blocked-dialog-close');
    expect(close).toHaveTextContent('Close');
    fireEvent.click(close);
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('hides Edit when no opener is registered', () => {
    renderDialog({ allowEntityEdition: true });
    expect(screen.queryByTestId('workflow-blocked-dialog-edit')).toBeNull();
  });

  it('hides Edit unless entity edition is allowed, even with an opener registered', () => {
    const off = registerEntityEditionOpener(vi.fn());
    renderDialog();
    expect(screen.queryByTestId('workflow-blocked-dialog-edit')).toBeNull();
    off();
  });

  it('Edit closes and calls the registered opener', () => {
    const open = vi.fn();
    const off = registerEntityEditionOpener(open);
    const { onClose } = renderDialog({ allowEntityEdition: true });
    const edit = screen.getByTestId('workflow-blocked-dialog-edit');
    expect(edit).toHaveTextContent('Edit Report');
    fireEvent.click(edit);
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(open).toHaveBeenCalledTimes(1);
    off();
  });

  it('leaves focus in the edition drawer after Edit', async () => {
    // Like the real drawer: it mounts on open and takes focus.
    const DrawerField = () => {
      const field = React.useRef<HTMLInputElement>(null);
      React.useEffect(() => field.current?.focus(), []);
      return <input ref={field} data-testid="drawer-field" />;
    };
    const Harness = () => {
      const [open, setOpen] = React.useState(true);
      const [drawerOpen, setDrawerOpen] = React.useState(false);
      const opener = React.useRef<HTMLButtonElement>(null);
      React.useEffect(() => registerEntityEditionOpener(() => setDrawerOpen(true)), []);
      return (
        <>
          <button ref={opener} type="button">opener</button>
          {drawerOpen && <DrawerField />}
          <BlockedTransitionDialog
            open={open}
            onClose={() => setOpen(false)}
            event="answer"
            entityType="Report"
            toStatusName="C"
            blockingConditions={null}
            returnFocusTo={opener}
            allowEntityEdition
          />
        </>
      );
    };
    testRender(<Harness />);
    fireEvent.click(await screen.findByTestId('workflow-blocked-dialog-edit'));
    await waitFor(() => expect(screen.queryByTestId('workflow-blocked-dialog')).toBeNull());
    // Radix restores focus in a timeout after unmount.
    await act(async () => new Promise((resolve) => setTimeout(resolve, 10)));
    expect(screen.getByTestId('drawer-field')).toHaveFocus();
  });

  it('keeps Close usable when the conditions cannot be loaded, and logs why', async () => {
    const logError = vi.spyOn(logger, 'error').mockImplementation(() => {});
    try {
      const { relayEnv } = renderDialog();
      await act(async () => relayEnv.mock.rejectMostRecentOperation(new Error('bad filter key')));
      expect(await screen.findByText('The conditions could not be loaded.')).toBeInTheDocument();
      expect(screen.getByTestId('workflow-blocked-dialog-close')).toBeInTheDocument();
      expect(logError).toHaveBeenCalledWith('React component tree crashed', expect.objectContaining({ eventName: 'opencti.frontend.component_crashed' }));
    } finally {
      logError.mockRestore();
    }
  });

  it('does not log a network failure of the conditions query', async () => {
    const logError = vi.spyOn(logger, 'error').mockImplementation(() => {});
    try {
      const { relayEnv } = renderDialog();
      await act(async () => relayEnv.mock.rejectMostRecentOperation(Object.assign(new Error('offline'), { res: {} })));
      expect(await screen.findByText('The conditions could not be loaded.')).toBeInTheDocument();
      expect(logError).not.toHaveBeenCalled();
    } finally {
      logError.mockRestore();
    }
  });

  it('shows a value the user cannot resolve as deleted, never as an empty chip', async () => {
    // The backend returns value null for a restricted or deleted entity alike.
    const restricted = { mode: 'and', filters: [filter('objectAssignee', ['hidden-user'])], filterGroups: [] };
    const { relayEnv } = renderDialog({ blockingConditions: JSON.stringify(restricted) });
    await resolveConditions(relayEnv, [representative(null, 'hidden-user')]);
    const [row] = await screen.findAllByTestId('workflow-blocked-dialog-condition');
    expect(row).toHaveTextContent(/= deleted/);
  });

  it('describes the conditions without a status name when the status is unknown', () => {
    renderDialog({ toStatusName: undefined });
    expect(screen.getByText('This transition depends on the conditions below.')).toBeInTheDocument();
  });

  it.each([
    ['invalid', 'not json'],
    ['null', null],
    ['an empty group', '{}'],
    ['a group of empty groups', JSON.stringify({ mode: 'and', filters: [], filterGroups: [{ mode: 'or', filters: [], filterGroups: [] }] })],
  ])('promises no list when the conditions are %s', (_case, blockingConditions) => {
    renderDialog({ blockingConditions });
    expect(screen.getByText('“answer” is not available yet')).toBeInTheDocument();
    expect(screen.getByText('This transition depends on conditions that are not met yet.')).toBeInTheDocument();
    expect(screen.queryByText(/conditions below/)).toBeNull();
    expect(screen.queryByText('The conditions could not be loaded.')).toBeNull();
    expect(screen.queryAllByTestId('workflow-blocked-dialog-condition')).toHaveLength(0);
  });
});

describe('BlockedTransitionDialog focus on close', () => {
  const dialogProps = {
    event: 'answer',
    entityType: 'Report',
    toStatusName: 'C',
    blockingConditions: null,
  };

  it('returns focus to the opener once it is enabled again', async () => {
    let finishRefresh = () => {};
    const Harness = () => {
      const [open, setOpen] = React.useState(true);
      const [refreshing, setRefreshing] = React.useState(false);
      const opener = React.useRef<HTMLButtonElement>(null);
      finishRefresh = () => setRefreshing(false);
      return (
        <>
          <button ref={opener} type="button" disabled={refreshing}>opener</button>
          <BlockedTransitionDialog
            {...dialogProps}
            open={open}
            onClose={() => {
              setRefreshing(true);
              setOpen(false);
            }}
            returnFocusTo={opener}
          />
        </>
      );
    };
    testRender(<Harness />);
    fireEvent.click(screen.getByTestId('workflow-blocked-dialog-close'));
    await waitFor(() => expect(screen.queryByTestId('workflow-blocked-dialog')).toBeNull());
    await act(async () => new Promise((resolve) => setTimeout(resolve, 10)));
    act(() => finishRefresh());
    await waitFor(() => expect(screen.getByRole('button', { name: 'opener' })).toHaveFocus());
  });

  it('focuses the first enabled control of the fallback area when the opener is gone', async () => {
    const Harness = () => {
      const [open, setOpen] = React.useState(true);
      const opener = React.useRef<HTMLButtonElement>(null);
      const area = React.useRef<HTMLDivElement>(null);
      return (
        <>
          <div ref={area}>
            {open && <button ref={opener} type="button">opener</button>}
            <button type="button" disabled>busy</button>
            <button type="button">approve</button>
          </div>
          <BlockedTransitionDialog
            {...dialogProps}
            open={open}
            onClose={() => setOpen(false)}
            returnFocusTo={opener}
            focusFallback={area}
          />
        </>
      );
    };
    testRender(<Harness />);
    fireEvent.click(screen.getByTestId('workflow-blocked-dialog-close'));
    await waitFor(() => expect(screen.queryByTestId('workflow-blocked-dialog')).toBeNull());
    await act(async () => new Promise((resolve) => setTimeout(resolve, 10)));
    expect(screen.getByRole('button', { name: 'approve' })).toHaveFocus();
  });
});
