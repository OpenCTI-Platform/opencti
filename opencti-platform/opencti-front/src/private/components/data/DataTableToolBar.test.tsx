import React, { ComponentProps } from 'react';
import { act, fireEvent, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import testRender, { createMockUserContext } from '../../../utils/tests/test-render';
import DataTableToolBar from './DataTableToolBar';
import ToolBar from './ToolBar';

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

const investigationMocks = vi.hoisted(() => ({
  createInvestigation: vi.fn(),
}));

// The investigation creation is replaced to read the entities it is started with
vi.mock('../workspaces/investigations/useCreateInvestigationFromSelection', () => ({
  default: () => ({ createInvestigation: investigationMocks.createInvestigation, creating: false }),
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
      expect(screen.getByRole('option', { name: 'Participant' })).toBeInTheDocument();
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
      expect(screen.queryByRole('option', { name: 'Participant' })).not.toBeInTheDocument();
    });

    it.each([
      ['Add', 'Assignees', 'ADD', 'object-assignee'],
      ['Replace', 'Assignees', 'REPLACE', 'object-assignee'],
      ['Remove', 'Assignees', 'REMOVE', 'object-assignee'],
      ['Add', 'Participant', 'ADD', 'object-participant'],
      ['Replace', 'Participant', 'REPLACE', 'object-participant'],
      ['Remove', 'Participant', 'REMOVE', 'object-participant'],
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
  });

  describe('start an investigation', () => {
    const investigationContext = (
      capabilities = [{ name: 'BYPASS' }],
      draftContext: { id: string; name: string } | null = null,
    ) => createMockUserContext({
      me: { id: 'user-1', capabilities, draftContext },
      settings: { platform_enterprise_edition: { license_validated: false }, platform_feature_flags: [], platform_user_statuses: [] },
      platformModuleHelpers: { isRuleEngineEnable: () => true },
      schema: {
        scos: [{ id: 'IPv4-Addr', label: 'IPv4-Addr' }],
        sdos: [{ id: 'Tool', label: 'Tool' }, { id: 'Malware', label: 'Malware' }],
        scrs: [{ id: 'uses', label: 'uses' }],
        filterKeysSchema: new Map(),
      },
    });
    const startButton = () => within(screen.getByTestId('opencti-toolbar')).queryByRole('button', { name: 'Start an investigation' });

    afterEach(() => {
      investigationMocks.createInvestigation.mockReset();
    });

    it('starts an investigation with the selection and the current entity, each once', () => {
      testRender(toolbar({
        numberOfSelectedElements: 2,
        selectedElements: {
          'tool-1': { id: 'tool-1', entity_type: 'Tool', name: 'tool1' },
          'malware-1': { id: 'malware-1', entity_type: 'Malware', name: 'malware1' },
        },
        knowledgeEntityId: 'malware-1',
      }), { userContext: investigationContext() });

      fireEvent.click(toolbarButton('Start an investigation'));

      expect(investigationMocks.createInvestigation).toHaveBeenCalledWith(['tool-1', 'malware-1']);
    });

    it('starts an investigation from a selected relationship', () => {
      testRender(toolbar({
        selectedElements: { 'rel-1': { id: 'rel-1', entity_type: 'uses' } },
        knowledgeEntityId: 'malware-1',
      }), { userContext: investigationContext() });

      fireEvent.click(toolbarButton('Start an investigation'));

      expect(investigationMocks.createInvestigation).toHaveBeenCalledWith(['rel-1', 'malware-1']);
    });

    it.each([
      ['every element of the query is selected', { selectAll: true }],
      ['a selected type cannot be investigated', { selectedElements: { 'label-1': { id: 'label-1', entity_type: 'Label' } } }],
    ])('is disabled when %s', (_case, props) => {
      testRender(toolbar(props), { userContext: investigationContext() });

      expect(startButton()).toBeDisabled();
    });

    it('cannot be started while the user works in a draft', () => {
      testRender(toolbar(), { userContext: investigationContext(undefined, { id: 'draft-1', name: 'Draft' }) });

      expect(startButton()).toBeDisabled();
      fireEvent.click(toolbarButton('Start an investigation'));
      expect(investigationMocks.createInvestigation).not.toHaveBeenCalled();
    });

    it('cannot be started from a list of elements to remove from a draft', () => {
      testRender(toolbar({ removeFromDraftEnabled: true }), { userContext: investigationContext() });

      expect(startButton()).toBeDisabled();
      fireEvent.click(toolbarButton('Start an investigation'));
      expect(investigationMocks.createInvestigation).not.toHaveBeenCalled();
    });

    it('cannot be started while a background task of the toolbar is being launched', () => {
      testRender(toolbar(), { userContext: investigationContext() });
      fireEvent.click(toolbarButton('delete'));

      act(() => lastTask().onLaunch());
      expect(startButton()).toBeDisabled();

      act(() => lastTask().onCompleted());
      expect(startButton()).toBeEnabled();
    });

    it('is offered to a user allowed to update investigations', () => {
      testRender(toolbar(), { userContext: investigationContext([{ name: 'INVESTIGATION_INUPDATE' }]) });

      expect(startButton()).toBeEnabled();
    });

    it('is not offered to a user not allowed to update investigations', () => {
      testRender(toolbar(), { userContext: investigationContext([{ name: 'KNOWLEDGE_KNUPDATE' }]) });

      expect(startButton()).not.toBeInTheDocument();
    });

    it.each([
      ['the users list', { taskScope: 'USER' }],
      ['the removal of members', { removeAuthMembersEnabled: true }],
    ])('is not offered on %s', (_case, props) => {
      testRender(toolbar(props), { userContext: investigationContext() });

      expect(startButton()).not.toBeInTheDocument();
    });

    it('is started with the current entity given to the toolbar drawer', () => {
      testRender(
        <ToolBar
          numberOfSelectedElements={1}
          selectedElements={{ 'rel-1': { id: 'rel-1', entity_type: 'uses' } }}
          selectAll={false}
          handleClearSelectedElements={() => {}}
          knowledgeEntityId="malware-1"
        />,
        { userContext: investigationContext() },
      );

      fireEvent.click(toolbarButton('Start an investigation'));

      expect(investigationMocks.createInvestigation).toHaveBeenCalledWith(['rel-1', 'malware-1']);
    });

    it('keeps the removal from the container next to it', () => {
      testRender(toolbar({ container: { id: 'report-1' } }), { userContext: investigationContext() });

      expect(startButton()).toBeEnabled();
      expect(toolbarButton('remove')).toBeEnabled();
    });
  });
});
