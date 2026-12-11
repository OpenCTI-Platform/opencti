import React, { ComponentProps } from 'react';
import { fireEvent, screen, within } from '@testing-library/react';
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
    // Severity is offered from the editable attributes of the targeted type, as computed by the backend
    mocks.fetchQuery.mockImplementation((_query, variables) => ({
      toPromise: () => Promise.resolve(variables?.entityTypes ? {
        editableAttributes: [{ name: 'severity', label: 'Severity', type: 'string', format: 'vocabulary', multiple: false, vocabularyCategory: 'case_severity_ov', operations: ['replace'] }],
      } : {}),
    }));
    const { user } = testRender(toolbar({
      selectedElements: { 'case-1': { id: 'case-1', entity_type: 'Case-Incident', name: 'case1' } },
    }), { userContext });

    fireEvent.click(toolbarButton('update'));
    await user.click(screen.getByRole('combobox', { name: /Action type/ }));
    await user.click(screen.getByRole('option', { name: 'Replace' }));
    await user.click(screen.getByRole('combobox', { name: /Field/ }));
    await user.click(await screen.findByRole('option', { name: 'Severity' }));
    fireEvent.focus(screen.getByRole('combobox', { name: /Select Value/ }));

    const vocabularySearch = mocks.fetchQuery.mock.calls.find(([, variables]) => variables?.orderBy === 'name');
    expect(vocabularySearch?.[1]).toMatchObject({
      filters: { filters: [{ key: ['category'], values: ['case_severity_ov'] }] },
    });
  });

  it('adds values of a multiple vocabulary attribute, Indicator types, from the schema', async () => {
    mocks.fetchQuery.mockImplementation((_query, variables) => ({
      toPromise: () => Promise.resolve(variables?.entityTypes ? {
        editableAttributes: [{ name: 'indicator_types', label: 'Indicator types', type: 'string', format: 'vocabulary', multiple: true, vocabularyCategory: 'indicator_type_ov', operations: ['add', 'replace', 'remove'] }],
      } : {}),
    }));
    const { user } = testRender(toolbar({
      selectedElements: { 'indicator-1': { id: 'indicator-1', entity_type: 'Indicator', name: 'indicator1' } },
    }), { userContext });

    fireEvent.click(toolbarButton('update'));
    await user.click(screen.getByRole('combobox', { name: /Action type/ }));
    await user.click(screen.getByRole('option', { name: 'Add' }));
    await user.click(screen.getByRole('combobox', { name: /Field/ }));
    await user.click(await screen.findByRole('option', { name: 'Indicator types' }));
    fireEvent.focus(screen.getByRole('combobox', { name: /Select Value/ }));

    const vocabularySearch = mocks.fetchQuery.mock.calls.find(([, variables]) => variables?.orderBy === 'name');
    expect(vocabularySearch?.[1]).toMatchObject({
      filters: { filters: [{ key: ['category'], values: ['indicator_type_ov'] }] },
    });
  });

  it('edits a long text attribute in a multi-line field', async () => {
    mocks.fetchQuery.mockImplementation((_query, variables) => ({
      toPromise: () => Promise.resolve(variables?.entityTypes ? {
        editableAttributes: [{ name: 'content', label: 'Content', type: 'string', format: 'text', multiple: false, vocabularyCategory: null, operations: ['replace'] }],
      } : {}),
    }));
    const { user } = testRender(toolbar(), { userContext });

    fireEvent.click(toolbarButton('update'));
    await user.click(screen.getByRole('combobox', { name: /Action type/ }));
    await user.click(screen.getByRole('option', { name: 'Replace' }));
    await user.click(screen.getByRole('combobox', { name: /Field/ }));
    await user.click(await screen.findByRole('option', { name: 'Content' }));

    expect(screen.getByRole('textbox', { name: 'Values' }).tagName).toBe('TEXTAREA');
  });

  it('sends each value of an attribute holding several free values', async () => {
    mocks.fetchQuery.mockImplementation((_query, variables) => ({
      toPromise: () => Promise.resolve(variables?.entityTypes ? {
        editableAttributes: [{ name: 'goals', label: 'Goals', type: 'string', format: 'short', multiple: true, vocabularyCategory: null, operations: ['add', 'replace', 'remove'] }],
      } : {}),
    }));
    const { user } = testRender(toolbar(), { userContext });

    fireEvent.click(toolbarButton('update'));
    await user.click(screen.getByRole('combobox', { name: /Action type/ }));
    await user.click(screen.getByRole('option', { name: 'Add' }));
    await user.click(screen.getByRole('combobox', { name: /Field/ }));
    await user.click(await screen.findByRole('option', { name: 'Goals' }));
    await user.type(screen.getByRole('combobox', { name: /Values/ }), 'espionage{Enter}profit{Enter}');
    await user.click(screen.getByRole('button', { name: 'Update' }));

    expect(lastTask()).toMatchObject({
      display: true,
      actions: [{ type: 'ADD', context: { field: 'goals', values: ['espionage', 'profit'] } }],
    });
  });

  it('keeps the chosen field on an operation change only while the field is offered for it', async () => {
    mocks.fetchQuery.mockImplementation((_query, variables) => ({
      toPromise: () => Promise.resolve(variables?.entityTypes ? {
        editableAttributes: [
          { name: 'severity', label: 'Severity', type: 'string', format: 'short', multiple: false, vocabularyCategory: null, operations: ['replace'] },
          { name: 'goals', label: 'Goals', type: 'string', format: 'short', multiple: true, vocabularyCategory: null, operations: ['add', 'replace', 'remove'] },
        ],
      } : {}),
    }));
    const { user } = testRender(toolbar(), { userContext });
    const chooseOperation = async (name: string) => {
      await user.click(screen.getByRole('combobox', { name: /Action type/ }));
      await user.click(screen.getByRole('option', { name }));
    };

    fireEvent.click(toolbarButton('update'));
    await chooseOperation('Replace');
    await user.click(screen.getByRole('combobox', { name: /Field/ }));
    await user.click(await screen.findByRole('option', { name: 'Goals' }));
    await chooseOperation('Add');
    expect(screen.getByRole('combobox', { name: /Field/ })).toHaveTextContent('Goals');

    await chooseOperation('Replace');
    await user.click(screen.getByRole('combobox', { name: /Field/ }));
    await user.click(await screen.findByRole('option', { name: 'Severity' }));
    await chooseOperation('Remove');
    expect(screen.getByRole('combobox', { name: /Field/ })).not.toHaveTextContent('Severity');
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
});
