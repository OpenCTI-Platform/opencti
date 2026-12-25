import React, { ComponentProps } from 'react';
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import testRender, { createMockUserContext } from '../../../utils/tests/test-render';
import DataTableToolBar from './DataTableToolBar';

const mocks = vi.hoisted(() => ({
  taskLaunch: vi.fn(),
  fetchQuery: vi.fn(),
}));

// The toolbar searches through the application environment, not the test one
vi.mock('../../../relay/environment', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../relay/environment')>()),
  fetchQuery: mocks.fetchQuery,
}));

// The task launcher is replaced to read the task the toolbar asks for
vi.mock('../common/background_task/BackgroundTaskLaunch', () => ({
  default: (props: { display: boolean; actions: unknown[] }) => {
    mocks.taskLaunch(props);
    return null;
  },
}));

// The creation form is replaced by a button creating a report
vi.mock('../common/stix_domain_objects/StixDomainObjectCreation', () => ({
  default: ({ open, creationCallback }: { open: boolean; creationCallback: (data: unknown) => void }) => (open ? (
    <button type="button" onClick={() => creationCallback({ id: 'report-1', name: 'My report', entity_type: 'Report' })}>
      Create the report
    </button>
  ) : null),
}));

vi.mock('../common/custom_fields/useCustomFieldDefinitions', () => ({
  default: () => [],
}));

const userContext = createMockUserContext({
  me: { id: 'user-1', capabilities: [{ name: 'BYPASS' }], draftContext: null },
  settings: { platform_enterprise_edition: { license_validated: false }, platform_feature_flags: [], platform_user_statuses: [] },
  platformModuleHelpers: { isRuleEngineEnable: () => true },
  schema: { scos: [], sdos: [], scrs: [], filterKeysSchema: new Map() },
});

const toolbar = (props: Partial<ComponentProps<typeof DataTableToolBar>> = {}) => (
  <DataTableToolBar
    numberOfSelectedElements={1}
    selectedElements={{ 'tool-1': { id: 'tool-1', entity_type: 'Tool', name: 'tool1' } }}
    selectAll={false}
    handleClearSelectedElements={() => {}}
    {...props}
  />
);

const lastTask = () => mocks.taskLaunch.mock.lastCall?.[0];

const toolbarButton = (name: string) => within(screen.getByTestId('opencti-toolbar')).getByRole('button', { name });

describe('DataTableToolBar', () => {
  beforeEach(() => {
    mocks.fetchQuery.mockReturnValue({ toPromise: () => Promise.resolve({}) });
  });

  afterEach(() => {
    mocks.taskLaunch.mockReset();
    mocks.fetchQuery.mockReset();
  });

  it('adds the selected elements to a container created from the add in container dialog', () => {
    testRender(toolbar(), { userContext });

    fireEvent.click(toolbarButton('Add in container'));
    fireEvent.click(screen.getByRole('button', { name: 'Create container' }));
    fireEvent.click(screen.getByRole('button', { name: 'Create the report' }));

    // The created report is selected once
    expect(screen.getAllByText('My report')).toHaveLength(1);

    fireEvent.click(screen.getByRole('button', { name: 'Add' }));

    expect(lastTask()).toMatchObject({
      display: true,
      actions: [{
        type: 'ADD',
        context: {
          field: 'container-object',
          type: 'ATTRIBUTE',
          values: [{ label: 'My report', value: 'report-1', type: 'Report' }],
        },
      }],
    });
  });

  it('launches a deletion of the selected elements', () => {
    testRender(toolbar(), { userContext });

    expect(lastTask()).toMatchObject({ display: false, actions: [] });

    fireEvent.click(toolbarButton('delete'));

    expect(lastTask()).toMatchObject({ display: true, actions: [{ type: 'DELETE' }] });
  });

  it('hides the edit buttons when they are not to be displayed, as in a draft the user cannot edit', () => {
    testRender(toolbar({ displayEditButtons: false }), { userContext });

    expect(screen.getByText('selected')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'delete' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Add in container' })).not.toBeInTheDocument();
  });

  it('offers only the vocabularies of the category of the field to update', async () => {
    const { user } = testRender(toolbar({
      selectedElements: { 'case-1': { id: 'case-1', entity_type: 'Case-Incident', name: 'case1' } },
    }), { userContext });

    fireEvent.click(toolbarButton('update'));
    await user.click(screen.getByRole('combobox', { name: /Action type/ }));
    await user.click(screen.getByRole('option', { name: 'Replace' }));
    await user.click(screen.getByRole('combobox', { name: /Field/ }));
    await user.click(screen.getByRole('option', { name: 'Severity' }));
    fireEvent.focus(screen.getByRole('combobox', { name: /Select Value/ }));

    const vocabularySearch = mocks.fetchQuery.mock.calls.find(([, variables]) => variables?.orderBy === 'name');
    expect(vocabularySearch?.[1]).toMatchObject({
      filters: { filters: [{ key: ['category'], values: ['case_severity_ov'] }] },
    });
  });

  describe('assignees and participants', () => {
    const incidents = {
      'incident-1': { id: 'incident-1', entity_type: 'Incident', name: 'incident1' },
      'incident-2': { id: 'incident-2', entity_type: 'Incident', name: 'incident2' },
    };

    const openFieldList = async (user: ReturnType<typeof testRender>['user'], actionType: string) => {
      fireEvent.click(toolbarButton('update'));
      await user.click(screen.getByRole('combobox', { name: /Action type/ }));
      await user.click(screen.getByRole('option', { name: actionType }));
      await user.click(screen.getByRole('combobox', { name: /Field/ }));
    };

    it('offers assignees and participants when all the incidents of the list are selected', async () => {
      const { user } = testRender(toolbar({
        numberOfSelectedElements: 25,
        selectedElements: {},
        selectAll: true,
        filters: {
          mode: 'and',
          filters: [{ key: 'entity_type', values: ['Incident'], operator: 'eq', mode: 'or' }],
          filterGroups: [],
        },
      }), { userContext });

      await openFieldList(user, 'Add');

      expect(screen.getByRole('option', { name: 'Assignees' })).toBeInTheDocument();
      expect(screen.getByRole('option', { name: 'Participants' })).toBeInTheDocument();
    });

    it('does not offer assignees and participants when a selected type has none', async () => {
      const { user } = testRender(toolbar({
        numberOfSelectedElements: 2,
        selectedElements: {
          ...incidents,
          'malware-1': { id: 'malware-1', entity_type: 'Malware', name: 'malware1' },
        },
      }), { userContext });

      await openFieldList(user, 'Add');

      expect(screen.getByRole('option', { name: 'Labels' })).toBeInTheDocument();
      expect(screen.queryByRole('option', { name: 'Assignees' })).not.toBeInTheDocument();
      expect(screen.queryByRole('option', { name: 'Participants' })).not.toBeInTheDocument();
    });

    it.each([
      ['Add', 'Assignees', 'ADD', 'object-assignee'],
      ['Replace', 'Assignees', 'REPLACE', 'object-assignee'],
      ['Remove', 'Assignees', 'REMOVE', 'object-assignee'],
      ['Add', 'Participants', 'ADD', 'object-participant'],
      ['Replace', 'Participants', 'REPLACE', 'object-participant'],
      ['Remove', 'Participants', 'REMOVE', 'object-participant'],
    ])('launches a task to %s %s on the selected incidents', async (actionLabel, fieldLabel, actionType, field) => {
      mocks.fetchQuery.mockReturnValue({
        toPromise: () => Promise.resolve({
          members: { edges: [{ node: { id: 'user-2', name: 'Analyst', entity_type: 'User' } }] },
        }),
      });
      const { user } = testRender(toolbar({ numberOfSelectedElements: 2, selectedElements: incidents }), { userContext });

      await openFieldList(user, actionLabel);
      await user.click(screen.getByRole('option', { name: fieldLabel }));
      await user.click(screen.getByRole('combobox', { name: 'Values' }));
      await user.click(await screen.findByRole('option', { name: 'Analyst' }));
      await user.click(screen.getByRole('button', { name: 'Update' }));

      expect(lastTask()).toMatchObject({
        display: true,
        actions: [{
          type: actionType,
          context: { field, type: 'RELATION', values: [{ value: 'user-2' }] },
        }],
      });
    });

    it('clears the Values search text after selecting an option', async () => {
      mocks.fetchQuery.mockReturnValue({
        toPromise: () => Promise.resolve({
          members: { edges: [{ node: { id: 'user-2', name: 'Analyst', entity_type: 'User' } }] },
        }),
      });
      const { user } = testRender(toolbar({ numberOfSelectedElements: 2, selectedElements: incidents }), { userContext });

      await openFieldList(user, 'Add');
      await user.click(screen.getByRole('option', { name: 'Assignees' }));

      const valuesInput = screen.getByRole('combobox', { name: 'Values' });
      await user.click(valuesInput);
      await user.type(valuesInput, 'Anal');
      await user.click(await screen.findByRole('option', { name: 'Analyst' }));

      // The leftover search text is gone and the selection is still applied.
      expect(valuesInput).toHaveValue('');

      await user.click(screen.getByRole('button', { name: 'Update' }));
      expect(lastTask()).toMatchObject({
        display: true,
        actions: [{
          type: 'ADD',
          context: { field: 'object-assignee', type: 'RELATION', values: [{ value: 'user-2' }] },
        }],
      });
    });
  });

  describe('start an investigation', () => {
    const investigationContext = (featureFlagEnabled = true, capabilities = [{ name: 'BYPASS' }]) => createMockUserContext({
      me: { id: 'user-1', capabilities, draftContext: null },
      settings: {
        platform_enterprise_edition: { license_validated: false },
        platform_feature_flags: featureFlagEnabled ? [{ id: 'INVESTIGATION_FROM_SELECTION', enable: true }] : [],
        platform_user_statuses: [],
      },
      platformModuleHelpers: { isRuleEngineEnable: () => true },
      schema: { scos: [{ id: 'IPv4-Addr', label: 'IPv4-Addr' }], sdos: [{ id: 'Tool', label: 'Tool' }], scrs: [{ id: 'uses', label: 'uses' }], filterKeysSchema: new Map() },
    });
    const startButton = () => within(screen.getByTestId('opencti-toolbar')).queryByRole('button', { name: 'Start an investigation' });

    it('is offered on knowledge lists, for entities, observables, relationships and sightings', () => {
      testRender(toolbar({
        numberOfSelectedElements: 4,
        selectedElements: {
          'tool-1': { id: 'tool-1', entity_type: 'Tool' },
          'ip-1': { id: 'ip-1', entity_type: 'IPv4-Addr' },
          'rel-1': { id: 'rel-1', entity_type: 'uses' },
          'sighting-1': { id: 'sighting-1', entity_type: 'stix-sighting-relationship' },
        },
        taskScope: 'KNOWLEDGE',
      }), { userContext: investigationContext() });

      expect(startButton()).toBeEnabled();
    });

    it('is offered on select all', () => {
      testRender(toolbar({ selectAll: true, selectedElements: {}, numberOfSelectedElements: 1000 }), { userContext: investigationContext() });

      expect(startButton()).toBeEnabled();
    });

    it('is offered on select all in a Knowledge tab listing an abstract type', () => {
      testRender(toolbar({
        selectAll: true,
        selectedElements: {},
        numberOfSelectedElements: 4,
        filters: { mode: 'and', filters: [{ id: 'f-1', key: 'entity_type', values: ['Threat-Actor'], operator: 'eq', mode: 'or' }], filterGroups: [] },
      }), { userContext: investigationContext() });

      expect(startButton()).toBeEnabled();
    });

    it('is disabled while a task of the toolbar is being launched', () => {
      testRender(toolbar(), { userContext: investigationContext() });
      fireEvent.click(toolbarButton('delete'));

      act(() => lastTask().onLaunch());

      expect(startButton()).toBeDisabled();
    });

    it.each([
      ['the feature flag is off', {}, investigationContext(false)],
      ['the user may not update investigations', {}, investigationContext(true, [{ name: 'KNOWLEDGE_KNUPDATE' }])],
      ['the list is the trash', { trashOperationsEnabled: true }, investigationContext()],
      ['the list belongs to a dashboard', { taskScope: 'DASHBOARD' }, investigationContext()],
      ['the list is a list of users', { taskScope: 'USER' }, investigationContext()],
      ['access restrictions are being removed', { removeAuthMembersEnabled: true }, investigationContext()],
      ['a selected type cannot be investigated', { selectedElements: { 'label-1': { id: 'label-1', entity_type: 'Label' } } }, investigationContext()],
    ])('is not offered when %s', (_case, props, context) => {
      testRender(toolbar(props), { userContext: context });

      expect(startButton()).not.toBeInTheDocument();
    });
  });

  describe('values comboboxes', () => {
    // The share dialogs are gated behind a valid enterprise license.
    const eeUserContext = createMockUserContext({
      me: { id: 'user-1', capabilities: [{ name: 'BYPASS' }], draftContext: null },
      settings: { platform_enterprise_edition: { license_validated: true }, platform_feature_flags: [], platform_user_statuses: [] },
      platformModuleHelpers: { isRuleEngineEnable: () => true },
      schema: { scos: [], sdos: [], scrs: [], filterKeysSchema: new Map() },
    });

    it('searches the list again when reopening a containers list after a selection', async () => {
      mocks.fetchQuery.mockImplementation((_query, variables) => ({
        toPromise: () => Promise.resolve({
          containers: {
            edges: variables?.search
              ? [{ node: { id: 'container-apt', representative: { main: 'APT report' }, entity_type: 'Report' } }]
              : [{ node: { id: 'container-all', representative: { main: 'All report' }, entity_type: 'Report' } }],
          },
        }),
      }));
      const { user } = testRender(toolbar(), { userContext });

      fireEvent.click(toolbarButton('Add in container'));
      const valuesInput = screen.getByRole('combobox', { name: 'Values' });
      await user.click(valuesInput);
      await user.type(valuesInput, 'APT');
      await user.click(await screen.findByRole('option', { name: 'APT report' }));

      // The leftover search text is gone and the selection is still applied.
      expect(valuesInput).toHaveValue('');

      // Selecting searched again with the emptied text, so reopening the list
      // shows the unfiltered options instead of the previous search's matches.
      await waitFor(() => expect(mocks.fetchQuery).toHaveBeenCalledWith(
        expect.anything(),
        expect.objectContaining({ search: '' }),
      ));
      await user.click(valuesInput);
      expect(await screen.findByRole('option', { name: 'All report' })).toBeInTheDocument();
      expect(screen.queryByRole('option', { name: 'APT report' })).not.toBeInTheDocument();
    });

    it('searches the organizations again after a selection in the share dialog', async () => {
      mocks.fetchQuery.mockReturnValue({
        toPromise: () => Promise.resolve({
          organizations: {
            edges: [
              { node: { id: 'org-2', representative: { main: 'Org B' }, entity_type: 'Organization' } },
            ],
          },
        }),
      });
      const { user } = testRender(toolbar(), { userContext: eeUserContext });

      // The share and unshare buttons are the only two named 'input' in the toolbar.
      fireEvent.click(within(screen.getByTestId('opencti-toolbar')).getAllByRole('button', { name: 'input' })[0]);
      const valuesInput = await screen.findByRole('combobox', { name: 'Values' });
      await user.click(valuesInput);
      await user.type(valuesInput, 'Org');
      await user.click(await screen.findByRole('option', { name: 'Org B' }));

      // The leftover search text is gone in the share dialog too, and the last
      // search ran with the emptied text so the options are no longer filtered.
      expect(valuesInput).toHaveValue('');
      await waitFor(() => expect(mocks.fetchQuery).toHaveBeenLastCalledWith(
        expect.anything(),
        expect.objectContaining({ search: '' }),
      ));
    });
  });
});
