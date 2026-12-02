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
});
