import React from 'react';
import { act, fireEvent, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import testRender, { createMockUserContext } from '../../../../utils/tests/test-render';
import BlockedTransitionDialog from './BlockedTransitionDialog';
import { blockingConditionKeys, parseBlockingConditions } from './blockedTransitionConditions';
import { registerEntityEditionOpener } from '../../../../components/entityEditionOpener';
import type { FilterGroup } from '../../../../utils/filters/filtersHelpers-types';

const LONG_VALUE = 'A very long description value that must wrap fully';

const filter = (key: string | string[], values: string[]) => ({ key, values, operator: 'eq', mode: 'or' });

const conditions = {
  mode: 'and',
  filters: [filter(['objectAssignee'], ['@me']), filter('description', [LONG_VALUE])],
  filterGroups: [],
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
    expect(parsed?.filters).toEqual([{ key: 'objectAssignee', operator: 'nil', values: [] }]);
    expect(parsed?.filterGroups[0].filters).toEqual([{ key: 'name', values: [] }]);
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
    await act(async () => relayEnv.mock.resolveMostRecentOperation({
      data: {
        filtersRepresentatives: [
          { representativeId: LONG_VALUE, value: LONG_VALUE, entity_type: null, color: null },
        ],
      },
    }));
    // Filter values then load the vocabulary categories; none apply here.
    await act(async () => relayEnv.mock.resolveMostRecentOperation({ data: { vocabularyCategories: [] } }));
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
    await act(async () => relayEnv.mock.resolveMostRecentOperation({
      data: {
        filtersRepresentatives: [LONG_VALUE, 'alpha', 'beta'].map((v) => (
          { representativeId: v, value: v, entity_type: null, color: null }
        )),
      },
    }));
    await act(async () => relayEnv.mock.resolveMostRecentOperation({ data: { vocabularyCategories: [] } }));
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
    await act(async () => relayEnv.mock.resolveMostRecentOperation({
      data: {
        filtersRepresentatives: [LONG_VALUE, 'alpha', 'beta', 'gamma'].map((v) => (
          { representativeId: v, value: v, entity_type: null, color: null }
        )),
      },
    }));
    await act(async () => relayEnv.mock.resolveMostRecentOperation({ data: { vocabularyCategories: [] } }));
    await screen.findByText('gamma', { exact: false });
    const rows = screen.getAllByTestId('workflow-blocked-dialog-condition');
    expect(rows).toHaveLength(2);
    expect(rows[1].textContent).toMatch(/alpha.*OR.*\(.*beta.*AND.*gamma.*\)/);
  });

  it('shows a condition with no values without crashing', async () => {
    const noValues = { mode: 'and', filters: [{ key: 'description', operator: 'nil', mode: 'or' }], filterGroups: [] };
    const { relayEnv } = renderDialog({ blockingConditions: JSON.stringify(noValues) });
    await act(async () => relayEnv.mock.resolveMostRecentOperation({ data: { filtersRepresentatives: [] } }));
    expect(await screen.findAllByTestId('workflow-blocked-dialog-condition')).toHaveLength(1);
  });

  it('shows a long field name in full', async () => {
    const longKey = 'x_opencti_a_very_long_custom_field_name';
    const condition = { mode: 'and', filters: [{ key: longKey, operator: 'nil', mode: 'or' }], filterGroups: [] };
    const { relayEnv } = renderDialog({ blockingConditions: JSON.stringify(condition) });
    await act(async () => relayEnv.mock.resolveMostRecentOperation({ data: { filtersRepresentatives: [] } }));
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

  it('opens with invalid blockingConditions without crashing', () => {
    renderDialog({ blockingConditions: 'not json' });
    expect(screen.getByText('“answer” is not available yet')).toBeInTheDocument();
    expect(screen.queryAllByTestId('workflow-blocked-dialog-condition')).toHaveLength(0);
  });
});
