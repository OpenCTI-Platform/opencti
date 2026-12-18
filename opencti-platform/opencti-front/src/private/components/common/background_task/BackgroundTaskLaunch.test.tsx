import React, { ComponentProps } from 'react';
import { fireEvent, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import testRender from '../../../../utils/tests/test-render';
import BackgroundTaskLaunch from './BackgroundTaskLaunch';

const mocks = vi.hoisted(() => ({
  taskAdd: vi.fn(),
  membersCount: vi.fn(),
}));

// The number of selected relationships that are members of the container
vi.mock('./useContainerMembersCount', () => ({
  default: (filters: unknown, search?: string) => (filters ? mocks.membersCount(search) : null),
}));

// Both the task on selected elements and the task on all the elements matching the search use this mutation.
vi.mock('../../../../utils/hooks/useApiMutation', () => ({
  default: () => [mocks.taskAdd],
}));

// Renders the filters of a select-all task, which needs the filter keys of the schema
vi.mock('../../../../components/TasksFilterValueContainer', () => ({ default: () => null }));

const enrichWithHygiene = {
  type: 'ENRICHMENT' as const,
  context: { values: [{ id: 'connector-1', value: 'Hygiene' }], options: { investigationId: 'investigation-1' } },
};

type LauncherProps = ComponentProps<typeof BackgroundTaskLaunch>;

const launcher = (props: Partial<LauncherProps> = {}) => (
  <BackgroundTaskLaunch
    display
    processing={false}
    onClose={() => {}}
    onLaunch={() => {}}
    onCompleted={() => {}}
    selectedElements={{ 'ip-1': { id: 'ip-1', name: '8.8.8.8' } }}
    numberOfSelectedElements={1}
    taskScope="KNOWLEDGE"
    actions={[enrichWithHygiene]}
    {...props}
  />
);

const sentInput = () => {
  expect(mocks.taskAdd).toHaveBeenCalledTimes(1);
  return mocks.taskAdd.mock.calls[0][0].variables.input;
};

const confirmationDialog = () => screen.queryByTestId('background-task-popup');

describe('BackgroundTaskLaunch', () => {
  afterEach(() => {
    mocks.taskAdd.mockReset();
    mocks.membersCount.mockReset();
  });

  it('shows the name of a value given as { id, value }, and sends only its id', () => {
    testRender(launcher());

    expect(screen.getByText('Hygiene')).toBeInTheDocument();
    expect(screen.queryByText('connector-1')).not.toBeInTheDocument();
    expect(mocks.taskAdd).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole('button', { name: 'Launch' }));

    expect(sentInput()).toMatchObject({
      ids: ['ip-1'],
      actions: [{
        type: 'ENRICHMENT',
        context: { values: ['connector-1'], options: { investigationId: 'investigation-1' } },
      }],
    });
  });

  describe('when a confirmation is asked only above the limit', () => {
    it('sends nothing while it is not displayed', () => {
      const onLaunch = vi.fn();
      testRender(launcher({ confirmOnlyAboveLimit: true, display: false, onLaunch }));

      expect(confirmationDialog()).not.toBeInTheDocument();
      expect(mocks.taskAdd).not.toHaveBeenCalled();
      expect(onLaunch).not.toHaveBeenCalled();
    });

    it('launches a task on a few elements as soon as it is displayed, without the dialog', () => {
      mocks.taskAdd.mockImplementation((args) => args.onCompleted({}, null));
      const onLaunch = vi.fn();
      const onCompleted = vi.fn();
      testRender(launcher({ confirmOnlyAboveLimit: true, onLaunch, onCompleted }));

      expect(confirmationDialog()).not.toBeInTheDocument();
      expect(sentInput()).toMatchObject({
        ids: ['ip-1'],
        actions: [{ type: 'ENRICHMENT', context: { values: ['connector-1'] } }],
      });
      expect(onLaunch).toHaveBeenCalledTimes(1);
      expect(onCompleted).toHaveBeenCalledTimes(1);
    });

    it('launches without the dialog up to 1000 elements included', () => {
      testRender(launcher({ confirmOnlyAboveLimit: true, numberOfSelectedElements: 1000 }));

      expect(confirmationDialog()).not.toBeInTheDocument();
      expect(mocks.taskAdd).toHaveBeenCalledTimes(1);
    });

    it('sends the task once, without showing the dialog, even when the selection changes while it is sent', () => {
      const view = testRender(launcher({ confirmOnlyAboveLimit: true }));
      view.rerender(launcher({ confirmOnlyAboveLimit: true, processing: true, numberOfSelectedElements: 0 }));
      expect(confirmationDialog()).not.toBeInTheDocument();
      view.rerender(launcher({ confirmOnlyAboveLimit: true, processing: true, numberOfSelectedElements: 2 }));

      expect(confirmationDialog()).not.toBeInTheDocument();
      expect(mocks.taskAdd).toHaveBeenCalledTimes(1);
    });

    it('does not send the task again after a confirmation, when the selection drops below the limit while it is sent', () => {
      const view = testRender(launcher({ confirmOnlyAboveLimit: true, selectAll: true, numberOfSelectedElements: 1001 }));
      fireEvent.click(screen.getByRole('button', { name: 'Launch' }));
      view.rerender(launcher({ confirmOnlyAboveLimit: true, selectAll: true, numberOfSelectedElements: 1000, processing: true }));

      expect(mocks.taskAdd).toHaveBeenCalledTimes(1);
    });

    it('waits for the click it asked for, even when the selection drops below the limit, and decides again at the next display', () => {
      const view = testRender(launcher({ confirmOnlyAboveLimit: true, selectAll: true, numberOfSelectedElements: 1001 }));
      view.rerender(launcher({ confirmOnlyAboveLimit: true, selectAll: true, numberOfSelectedElements: 1000 }));

      expect(confirmationDialog()).toBeInTheDocument();
      expect(mocks.taskAdd).not.toHaveBeenCalled();

      view.rerender(launcher({ confirmOnlyAboveLimit: true, selectAll: true, numberOfSelectedElements: 1000, display: false }));
      view.rerender(launcher({ confirmOnlyAboveLimit: true, selectAll: true, numberOfSelectedElements: 1000 }));

      expect(mocks.taskAdd).toHaveBeenCalledTimes(1);
    });

    it('launches the task on all the elements matching the search without the dialog', () => {
      testRender(launcher({
        confirmOnlyAboveLimit: true,
        selectAll: true,
        search: '8.8',
        numberOfSelectedElements: 42,
        excludedIds: ['ip-2'],
      }));

      expect(confirmationDialog()).not.toBeInTheDocument();
      expect(sentInput()).toMatchObject({
        search: '8.8',
        excluded_ids: ['ip-2'],
        actions: [{ type: 'ENRICHMENT', context: { values: ['connector-1'] } }],
      });
    });

    it('asks for a confirmation above 1000 elements, and launches nothing before it', () => {
      testRender(launcher({
        confirmOnlyAboveLimit: true,
        selectAll: true,
        search: '8.8',
        numberOfSelectedElements: 1001,
      }));

      expect(confirmationDialog()).toBeInTheDocument();
      expect(screen.getByText(/more than 1000 entities/)).toBeInTheDocument();
      expect(mocks.taskAdd).not.toHaveBeenCalled();

      fireEvent.click(screen.getByRole('button', { name: 'Launch' }));

      expect(sentInput()).toMatchObject({ search: '8.8' });
    });

    it('shows the dialog rather than launching a task on no element', () => {
      testRender(launcher({ confirmOnlyAboveLimit: true, selectAll: true, numberOfSelectedElements: 0 }));

      expect(confirmationDialog()).toBeInTheDocument();
      expect(mocks.taskAdd).not.toHaveBeenCalled();
    });
  });

  it('sends only the id of a value given as { id, value } for all the elements matching a search', () => {
    testRender(launcher({ selectAll: true, search: '8.8' }));

    expect(screen.getByText('Hygiene')).toBeInTheDocument();
    expect(screen.queryByText('connector-1')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Launch' }));

    expect(sentInput()).toMatchObject({
      search: '8.8',
      actions: [{ type: 'ENRICHMENT', context: { values: ['connector-1'], options: { investigationId: 'investigation-1' } } }],
    });
  });

  describe('removal from a container restricted to its members', () => {
    const removeFromContainer = { type: 'REMOVE' as const, context: { field: 'container-object', values: [{ id: 'container-1' }] } };
    const relationships = {
      selectedElements: { 'rel-1': { id: 'rel-1' }, 'rel-2': { id: 'rel-2' } },
      numberOfSelectedElements: 2,
      entityTypes: ['stix-core-relationship'],
      containerId: 'container-1',
      restrictRemoveToContainerMembers: true,
      actions: [removeFromContainer],
    };
    const topLevelKeys = (input: { filters: string }) => JSON.parse(input.filters).filters.map((f: { key: string[] }) => f.key[0]);

    it('sends a query task on the members among the selected ids, with the entity type at the top level', () => {
      mocks.membersCount.mockReturnValue(2);
      testRender(launcher(relationships));
      fireEvent.click(screen.getByRole('button', { name: 'Launch' }));

      const input = sentInput();
      expect(input.ids).toBeUndefined();
      expect(topLevelKeys(input)).toEqual(['entity_type', 'objects', 'ids']);
      expect(JSON.parse(input.filters).filterGroups).toEqual([]);
    });

    it('does not apply the list filters to a hand-picked selection', () => {
      mocks.membersCount.mockReturnValue(2);
      const filters = { mode: 'and' as const, filters: [{ key: 'entity_type', values: ['stix-core-relationship'], operator: 'eq' as const, mode: 'or' as const }], filterGroups: [] };
      testRender(launcher({ ...relationships, filters }));
      fireEvent.click(screen.getByRole('button', { name: 'Launch' }));

      expect(JSON.parse(sentInput().filters).filterGroups).toEqual([]);
    });

    it('keeps the list filters and the exclusions when everything is selected', () => {
      mocks.membersCount.mockReturnValue(3);
      const filters = { mode: 'and' as const, filters: [{ key: 'entity_type', values: ['stix-core-relationship'], operator: 'eq' as const, mode: 'or' as const }], filterGroups: [] };
      testRender(launcher({ ...relationships, selectAll: true, numberOfSelectedElements: 3, filters, excludedIds: ['rel-9'] }));
      fireEvent.click(screen.getByRole('button', { name: 'Launch' }));

      const input = sentInput();
      expect(topLevelKeys(input)).toEqual(['entity_type', 'objects']);
      expect(JSON.parse(input.filters).filterGroups).toHaveLength(1);
      expect(input.excluded_ids).toEqual(['rel-9']);
    });

    it('counts the members within the search when everything is selected', () => {
      mocks.membersCount.mockReturnValue(1);
      testRender(launcher({ ...relationships, selectAll: true, search: 'malware' }));

      expect(mocks.membersCount).toHaveBeenCalledWith('malware');
    });

    it('does not use the search for a hand-picked selection', () => {
      mocks.membersCount.mockReturnValue(2);
      testRender(launcher({ ...relationships, search: 'malware' }));

      expect(mocks.membersCount).toHaveBeenCalledWith(undefined);
    });

    it('tells how many selected relationships are only linked to the container', () => {
      mocks.membersCount.mockReturnValue(1);
      testRender(launcher(relationships));

      expect(screen.getByText(/only linked to the container, not part of it/)).toBeInTheDocument();
      expect(screen.getByRole('button', { name: 'Launch' })).toBeEnabled();
    });

    it('cannot be launched when none of the selected relationships is a member', () => {
      mocks.membersCount.mockReturnValue(0);
      testRender(launcher(relationships));

      expect(screen.getByRole('button', { name: 'Launch' })).toBeDisabled();
    });

    it('does not restrict a task that combines the removal with another action', () => {
      mocks.membersCount.mockReturnValue(2);
      testRender(launcher({ ...relationships, actions: [removeFromContainer, enrichWithHygiene] }));
      fireEvent.click(screen.getByRole('button', { name: 'Launch' }));

      expect(sentInput().ids).toEqual(['rel-1', 'rel-2']);
    });

    it('keeps the task on the selected ids when the list is not restricted', () => {
      testRender(launcher({ ...relationships, restrictRemoveToContainerMembers: false }));
      fireEvent.click(screen.getByRole('button', { name: 'Launch' }));

      expect(sentInput().ids).toEqual(['rel-1', 'rel-2']);
    });
  });
});
