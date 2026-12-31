import React, { ReactNode, useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { act, screen, within } from '@testing-library/react';
import { GraphQLTaggedNode, PreloadedQuery, useFragment, usePreloadedQuery } from 'react-relay';
import { MockPayloadGenerator } from 'relay-test-utils';
import { ConcreteRequest, OperationType } from 'relay-runtime';
import { MockResolvers } from 'relay-test-utils/lib/RelayMockPayloadGenerator';
import { RelayMockEnvironment } from 'relay-test-utils/lib/RelayModernMockEnvironment';
import { ExternalReferencesLines_data$data, ExternalReferencesLines_data$key } from '@components/analyses/__generated__/ExternalReferencesLines_data.graphql';
import { ExternalReferencesLine_node$data, ExternalReferencesLine_node$key } from '@components/analyses/__generated__/ExternalReferencesLine_node.graphql';
import testRender, { createMockUserContext } from '../../../../utils/tests/test-render';
import StixCoreObjectExternalReferences from './StixCoreObjectExternalReferences';
import { ExternalReferenceCreationMutation$data } from './__generated__/ExternalReferenceCreationMutation.graphql';

// The search input needs the chatbot context of the application: a plain field stands for it
vi.mock('../../../../components/SearchInput', () => ({
  default: ({ onSubmit, keyword }: { onSubmit: (value: string) => void; keyword?: string }) => (
    <input
      aria-label="Search"
      defaultValue={keyword}
      onKeyDown={(event) => {
        if (event.key === 'Enter') onSubmit(event.currentTarget.value);
      }}
    />
  ),
}));

const ENTITY_ID = 'malware--test';
// The panel loads the first 7 of the 20 references of the entity
const PANEL_TOTAL = 20;
const PANEL_LOADED = 7;
const CREATED_ID = 'external-reference--created';

// A user who can edit the knowledge: the "+" of the panel is displayed
const admin = createMockUserContext({ me: { id: 'user-1', capabilities: [{ name: 'BYPASS' }] } });

// ---------------------------------------------------------------------------------------------------------------
// Stand-ins for the picker table and the creation form.
// The real table needs the whole platform context (entity settings, schema, filters): the stand-in reads the same
// queries and fragments, and renders, for each reference, the checkbox of the picker and a button that clicks the row.
// ---------------------------------------------------------------------------------------------------------------

interface PickerTableProps {
  preloadedPaginationProps: {
    linesQuery: GraphQLTaggedNode;
    linesFragment: GraphQLTaggedNode;
    queryRef: PreloadedQuery<OperationType>;
  };
  lineFragment: GraphQLTaggedNode;
  icon: (externalReference: ExternalReferencesLine_node$data) => ReactNode;
  onLineClick: (externalReference: ExternalReferencesLine_node$data) => void;
  createButton: ReactNode;
}

const PickerRow = ({ node, lineFragment, icon, onLineClick }: Pick<PickerTableProps, 'lineFragment' | 'icon' | 'onLineClick'> & {
  node: ExternalReferencesLine_node$key;
}) => {
  const externalReference = useFragment(lineFragment, node) as ExternalReferencesLine_node$data;
  return (
    <div>
      {icon(externalReference)}
      <button type="button" onClick={() => onLineClick(externalReference)}>{`Pick ${externalReference.source_name}`}</button>
    </div>
  );
};

const PickerTable = ({ preloadedPaginationProps, lineFragment, icon, onLineClick, createButton }: PickerTableProps) => {
  const { linesQuery, linesFragment, queryRef } = preloadedPaginationProps;
  const queryData = usePreloadedQuery(linesQuery, queryRef) as ExternalReferencesLines_data$key;
  const data = useFragment(linesFragment, queryData) as ExternalReferencesLines_data$data;
  // The rows leave the page and come back, as when a search replaces them
  const [rowsShown, setRowsShown] = useState(true);
  const nodes = (data.externalReferences?.edges ?? []).flatMap((edge) => (edge?.node ? [edge.node] : []));
  return (
    <div>
      {createButton}
      <button type="button" onClick={() => setRowsShown(!rowsShown)}>Replace the rows</button>
      {rowsShown && nodes.map((node) => (
        <PickerRow key={node.id} node={node} lineFragment={lineFragment} icon={icon} onLineClick={onLineClick} />
      ))}
    </div>
  );
};

vi.mock('../../../../components/dataGrid/DataTable', () => ({
  default: (props: PickerTableProps) => <PickerTable {...props} />,
}));

// The creation form answers as the server does once the reference is created
vi.mock('./ExternalReferenceCreation', () => ({
  default: ({ openContextual, creationCallback }: {
    openContextual?: boolean;
    creationCallback?: (data: ExternalReferenceCreationMutation$data) => void;
  }) => (openContextual
    ? (
        <button
          type="button"
          onClick={() => creationCallback?.({ externalReferenceAdd: { id: CREATED_ID } } as ExternalReferenceCreationMutation$data)}
        >
          Submit the creation
        </button>
      )
    : null),
}));

// ---------------------------------------------------------------------------------------------------------------
// Mock server
// ---------------------------------------------------------------------------------------------------------------

const reference = (position: number) => ({
  id: `external-reference--${position}`,
  source_name: `Source ${position}`,
  external_id: null,
  description: `Description ${position}`,
  url: null,
  hash: null,
  entity_type: 'External-Reference',
  fileId: null,
  created: '2026-01-01T00:00:00.000Z',
  draftVersion: null,
  creators: [],
  importFiles: { edges: [] },
});

const connection = (positions: number[], globalCount = positions.length) => ({
  edges: positions.map((position) => ({ cursor: `cursor-${position}`, node: reference(position) })),
  pageInfo: { globalCount, hasNextPage: globalCount > positions.length, endCursor: `cursor-${positions.at(-1)}` },
});

const range = (from: number, count: number) => Array.from({ length: count }, (_, index) => from + index);

const operationsNamed = (relayEnv: RelayMockEnvironment, name: string) => relayEnv.mock.getAllOperations()
  .filter((operation) => operation.request.node.operation.name === name);

// Ids the generator makes up are unique across the answers of a test: two answers giving the same made-up id
// to records of different types would conflict in the store.
let mockIdCount = 0;
const uniqueIds: MockResolvers = {
  ID: () => {
    mockIdCount += 1;
    return `mock-id--${mockIdCount}`;
  },
};

const lastOperationNamed = (relayEnv: RelayMockEnvironment, name: string) => {
  const operation = operationsNamed(relayEnv, name).at(-1);
  if (!operation) throw new Error(`${name} was not sent`);
  return operation;
};

// Answers the last request of the given operation.
// Answered by query, whatever its variables: Relay completes the variables it sends (cursor: null...),
// and the mock environment only matches the exact variables of a request.
const respondWith = (relayEnv: RelayMockEnvironment, name: string, data: Record<string, unknown>) => {
  const operation = lastOperationNamed(relayEnv, name);
  act(() => relayEnv.mock.resolve(operation.request.node as ConcreteRequest, { data }));
  return operation;
};

// Answers with generated data, shaped by the resolvers given
const respond = (relayEnv: RelayMockEnvironment, name: string, resolvers?: MockResolvers) => {
  const operation = lastOperationNamed(relayEnv, name);
  act(() => relayEnv.mock.resolve(operation.request.node as ConcreteRequest, MockPayloadGenerator.generate(operation, { ...uniqueIds, ...resolvers })));
  return operation;
};

// The server attached the reference: the relationship created, to the reference.
// Written by hand: the generator cannot tell which of the possible types the relationship points to.
const respondAttach = (relayEnv: RelayMockEnvironment, position: number) => respondWith(relayEnv, 'AddExternalReferencesRelationAddMutation', {
  externalReferenceEdit: {
    relationAdd: {
      id: `external-reference-relationship--${position}`,
      to: { __typename: 'ExternalReference', ...reference(position) },
    },
  },
});

// The panel of the entity, with its first 7 references
const renderPanel = () => {
  const { relayEnv, user } = testRender(<StixCoreObjectExternalReferences stixCoreObjectId={ENTITY_ID} />, { userContext: admin });
  // Written by hand: the generator answers for one of the possible types, under a made-up id,
  // and the picker updates the list of the entity under its real id
  respondWith(relayEnv, 'StixCoreObjectExternalReferencesLinesQuery', {
    stixCoreObject: {
      __typename: 'Malware',
      id: ENTITY_ID,
      externalReferences: connection(range(0, PANEL_LOADED), PANEL_TOTAL),
    },
    connectorsForImport: [],
  });
  return { relayEnv, user };
};

// Opens the picker: the server says which references are attached, and which ones can be picked
const openPicker = async (
  relayEnv: RelayMockEnvironment,
  user: ReturnType<typeof renderPanel>['user'],
  { attached, listed }: { attached: number[]; listed: number[] },
) => {
  await user.click(await screen.findByRole('button', { name: 'Add' }));
  // Written by hand: the generator answers for one of the possible types, not the entity
  respondWith(relayEnv, 'AddExternalReferencesAttachedQuery', {
    stixObjectOrStixRelationship: {
      __typename: 'Malware',
      __isStixCoreObject: 'Malware',
      id: ENTITY_ID,
      externalReferences: { edges: attached.map((position) => ({ node: { id: `external-reference--${position}` } })) },
    },
  });
  respond(relayEnv, 'ExternalReferencesLinesPaginationQuery', {
    ExternalReferenceConnection: () => connection(listed),
  });
  return within(await screen.findByRole('dialog', { name: 'Add external references' }));
};

// The panel is behind the picker, hidden from the accessibility tree while the picker is open
const showMoreButton = (count: number) => screen.queryByRole('button', { name: `Show more (${count})`, hidden: true });

describe('AddExternalReferences', () => {
  it('should tick the references the server says are attached', async () => {
    const { relayEnv, user } = renderPanel();
    const picker = await openPicker(relayEnv, user, { attached: [0, 15], listed: [0, 1, 15] });

    expect(await picker.findByRole('checkbox', { name: 'Source 0' })).toBeChecked();
    expect(picker.getByRole('checkbox', { name: 'Source 1' })).not.toBeChecked();
    expect(picker.getByRole('checkbox', { name: 'Source 15' })).toBeChecked();
  });

  it('should attach a reference, and tick it once the server answers', async () => {
    const { relayEnv, user } = renderPanel();
    const picker = await openPicker(relayEnv, user, { attached: [], listed: [10] });

    await user.click(await picker.findByRole('button', { name: 'Pick Source 10' }));
    const operation = respondAttach(relayEnv, 10);
    expect(operation.request.variables).toEqual({
      id: 'external-reference--10',
      input: { fromId: ENTITY_ID, relationship_type: 'external-reference' },
    });

    expect(await picker.findByRole('checkbox', { name: 'Source 10' })).toBeChecked();
  });

  it('should send one attach only when the row is clicked again before the server answers', async () => {
    const { relayEnv, user } = renderPanel();
    const picker = await openPicker(relayEnv, user, { attached: [], listed: [10] });

    const row = await picker.findByRole('button', { name: 'Pick Source 10' });
    await user.click(row);
    await user.click(row);

    expect(operationsNamed(relayEnv, 'AddExternalReferencesRelationAddMutation')).toHaveLength(1);
    expect(operationsNamed(relayEnv, 'AddExternalReferencesRelationDeleteMutation')).toHaveLength(0);
  });

  it('should remove a loaded reference from the panel when it is detached', async () => {
    const { relayEnv, user } = renderPanel();
    expect(await screen.findByText('Description 0')).toBeInTheDocument();
    const picker = await openPicker(relayEnv, user, { attached: [0], listed: [0] });

    await user.click(await picker.findByRole('button', { name: 'Pick Source 0' }));
    const operation = respond(relayEnv, 'AddExternalReferencesRelationDeleteMutation');
    expect(operation.request.variables).toEqual({
      id: 'external-reference--0',
      fromId: ENTITY_ID,
      relationship_type: 'external-reference',
    });

    expect(screen.queryByText('Description 0')).not.toBeInTheDocument();
    expect(await picker.findByRole('checkbox', { name: 'Source 0' })).not.toBeChecked();
  });

  it('should lower the panel total when a reference it has not loaded is detached', async () => {
    const { relayEnv, user } = renderPanel();
    expect(await screen.findByRole('button', { name: 'Show more (13)' })).toBeInTheDocument();
    const picker = await openPicker(relayEnv, user, { attached: [15], listed: [15] });

    await user.click(await picker.findByRole('button', { name: 'Pick Source 15' }));
    respond(relayEnv, 'AddExternalReferencesRelationDeleteMutation');

    expect(showMoreButton(12)).toBeInTheDocument();
    expect(showMoreButton(13)).not.toBeInTheDocument();
  });

  it('should keep the ticks when the rows are replaced, as after a search', async () => {
    const { relayEnv, user } = renderPanel();
    const picker = await openPicker(relayEnv, user, { attached: [0], listed: [0, 1, 2] });

    await user.click(await picker.findByRole('button', { name: 'Pick Source 2' }));
    respondAttach(relayEnv, 2);
    await user.click(await picker.findByRole('button', { name: 'Pick Source 0' }));
    respond(relayEnv, 'AddExternalReferencesRelationDeleteMutation');

    await user.click(picker.getByRole('button', { name: 'Replace the rows' }));
    expect(picker.queryByRole('checkbox', { name: 'Source 2' })).not.toBeInTheDocument();
    await user.click(picker.getByRole('button', { name: 'Replace the rows' }));

    expect(picker.getByRole('checkbox', { name: 'Source 0' })).not.toBeChecked();
    expect(picker.getByRole('checkbox', { name: 'Source 1' })).not.toBeChecked();
    expect(picker.getByRole('checkbox', { name: 'Source 2' })).toBeChecked();
  });

  it('should put a reference attached from the picker at the top of the panel', async () => {
    const { relayEnv, user } = renderPanel();
    expect(await screen.findByText('Description 0')).toBeInTheDocument();
    const picker = await openPicker(relayEnv, user, { attached: [], listed: [10] });

    await user.click(await picker.findByRole('button', { name: 'Pick Source 10' }));
    respondAttach(relayEnv, 10);

    // The descriptions are only displayed by the panel lines, not by the picker
    const descriptions = screen.getAllByText(/^Description \d+$/).map((element) => element.textContent);
    expect(descriptions[0]).toBe('Description 10');
    expect(descriptions.filter((description) => description === 'Description 10')).toHaveLength(1);
  });

  it('should attach a reference created from the picker', async () => {
    const { relayEnv, user } = renderPanel();
    const picker = await openPicker(relayEnv, user, { attached: [], listed: [] });

    await user.click(await picker.findByRole('button', { name: /^Create/ }));
    await user.click(await screen.findByRole('button', { name: 'Submit the creation' }));

    const attaches = operationsNamed(relayEnv, 'AddExternalReferencesRelationAddMutation');
    expect(attaches).toHaveLength(1);
    expect(attaches[0].request.variables).toEqual({
      id: CREATED_ID,
      input: { fromId: ENTITY_ID, relationship_type: 'external-reference' },
    });
  });
});
