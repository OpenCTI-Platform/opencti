import React from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import testRender, { createMockUserContext } from '../../../../../utils/tests/test-render';
import WorkbenchFileContent from './WorkbenchFileContent';

vi.mock('react-relay', async (importOriginal) => ({
  ...(await importOriginal<typeof import('react-relay')>()),
  createFragmentContainer: (component: React.ComponentType) => component,
}));
vi.mock('../../../../../relay/environment', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../relay/environment')>()),
  commitMutation: vi.fn(),
  // Answers the attributes query of the container form, and nothing else.
  QueryRenderer: ({ variables, render }: { variables: object; render: (data: { props: unknown }) => React.ReactNode }) => (
    render({ props: 'elementType' in variables ? { schemaAttributeNames: { edges: [] } } : null })
  ),
}));
vi.mock('../../../../../utils/hooks/useVocabularyCategory', () => ({
  default: () => ({ fields: [], fieldToCategory: () => undefined, getFieldDefinition: () => undefined }),
}));
vi.mock('../../form/CreatedByField', () => ({ default: () => null }));
vi.mock('../../form/ObjectLabelField', () => ({ default: () => null }));
vi.mock('../../form/ObjectMarkingField', () => ({ default: () => null }));
vi.mock('../../form/ExternalReferencesField', () => ({ ExternalReferencesField: () => null }));
vi.mock('./WorkbenchFilePopover', () => ({ default: () => null }));
vi.mock('./WorkbenchFileToolbar', () => ({ default: () => null }));

const MALWARES = ['Beta', 'Alpha', 'Gamma'];
const objects = [
  ...MALWARES.map((name, index) => ({ id: `malware--${index}`, type: 'malware', name })),
  { id: 'report--0', type: 'report', name: 'Weekly report' },
];

const renderWorkbench = async () => {
  const rendered = testRender(
    <WorkbenchFileContent
      // eslint-disable-next-line @typescript-eslint/ban-ts-comment
      // @ts-ignore plain data, as the fragment container is mocked
      file={{ id: 'workbench-id', name: 'workbench.json', metaData: {} }}
      connectorsImport={[]}
      stixDomainObjectTypes={{ edges: [{ node: { id: 'Malware' } }] }}
      observableTypes={{ edges: [] }}
    />,
    { userContext: createMockUserContext({ schema: { sdos: [], scos: [] } }) },
  );
  await screen.findByText('Alpha');
  return rendered;
};

const header = (container: HTMLElement) => within(within(container).getByRole('button', { name: 'Default value' }));
const names = (container: HTMLElement) => within(container).getAllByText(/^(Alpha|Beta|Gamma)$/).map((element) => element.textContent);

describe('WorkbenchFileContent sort indicator', () => {
  beforeEach(() => {
    vi.stubGlobal('fetch', vi.fn(async () => ({ ok: true, json: async () => ({ objects }) })));
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('points in the direction the objects are sorted in', async () => {
    const { user } = await renderWorkbench();
    const list = screen.getByRole('tabpanel');

    expect(names(list)).toEqual(['Alpha', 'Beta', 'Gamma']);
    expect(header(list).getByTestId('ArrowDropUpIcon')).toBeInTheDocument();

    await user.click(within(list).getByRole('button', { name: 'Default value' }));

    expect(names(list)).toEqual(['Gamma', 'Beta', 'Alpha']);
    expect(header(list).getByTestId('ArrowDropDownIcon')).toBeInTheDocument();
  });

  it('points in the direction the objects to put in a container are sorted in', async () => {
    const { user } = await renderWorkbench();
    await user.click(screen.getByRole('tab', { name: /Containers/ }));
    await user.click(screen.getByText('Weekly report'));
    await user.click(await screen.findByRole('button', { name: 'Update and complete' }));
    await screen.findByText('Alpha');
    const drawer = screen.getByRole('dialog');

    expect(names(drawer)).toEqual(['Alpha', 'Beta', 'Gamma']);
    expect(header(drawer).getByTestId('ArrowDropUpIcon')).toBeInTheDocument();

    await user.click(within(drawer).getByRole('button', { name: 'Default value' }));

    expect(names(drawer)).toEqual(['Gamma', 'Beta', 'Alpha']);
    expect(header(drawer).getByTestId('ArrowDropDownIcon')).toBeInTheDocument();
  });
});
