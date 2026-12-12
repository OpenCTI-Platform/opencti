import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import * as entrepriseEdition from '../../../src/enterprise-edition/ee';
import gql from 'graphql-tag';
import { queryAsAdminWithError, queryAsAdminWithSuccess, queryAsUserIsExpectedForbidden, queryAsUserWithSuccess } from '../../utils/testQueryHelper';
import type { PlaybookAddLinkInput, PlaybookAddNodeInput } from '../../../src/generated/graphql';
import { PLAYBOOK_INTERNAL_DATA_CRON, PLAYBOOK_MATCHING_COMPONENT } from '../../../src/modules/playbook/playbook-components';
import { PLAYBOOK_SHARING_COMPONENT } from '../../../src/modules/playbook/components/sharing-component';
import { BAD_USER_INPUT_ERROR, FUNCTIONAL_ERROR, UNSUPPORTED_ERROR } from '../../../src/config/errors';
import { getUserIdByEmail, USER_PARTICIPATE, USER_SECURITY } from '../../utils/testQuery';

const LIST_PLAYBOOKS = gql`
  query playbooks(
    $first: Int
    $after: ID
    $orderBy: PlaybooksOrdering
    $orderMode: OrderingMode
    $filters: FilterGroup
    $search: String
  ) {
    playbooks(
      first: $first
      after: $after
      orderBy: $orderBy
      orderMode: $orderMode
      filters: $filters
      search: $search
    ) {
      edges {
        node {
          id
          name
        }
      }
    }
  }
`;

const CREATE_PLAYBOOK = gql`
  mutation playbookAdd($input: PlaybookAddInput!) {
    playbookAdd(input: $input){
      id
      name
      created_at
      updated_at
    }
  }
`;

const READ_PLAYBOOK = gql`
  query playbook($id: String!) {
    playbook(id: $id) {
      id
      name
      description
      playbook_running
      playbook_definition
      playbook_debug
      skipped_events {
        event_id
        reason
        filter_key
      }
      created_at
      updated_at
      creators {
        id
        name
      }
    }
  }
`;

const UPDATE_PLAYBOOK = gql`
  mutation playbookFieldPatchEdit($id: ID!, $input: [EditInput!]!) {
    playbookFieldPatch(id: $id, input: $input) {
      id
      name
      updated_at
    }
  }
`;

const ADD_NODE_PLAYBOOK = gql`
    mutation playbookAddNode($id: ID!, $input: PlaybookAddNodeInput!) {
        playbookAddNode(id: $id, input: $input)
    }
`;

const REPLACE_NODE_PLAYBOOK = gql`
    mutation playbookReplaceNode($id: ID!, $nodeId: ID!, $input: PlaybookAddNodeInput!) {
        playbookReplaceNode(id: $id, nodeId: $nodeId, input: $input)
    }
`;

const INSERT_NODE_PLAYBOOK = gql`
    mutation playbookInsertNode($id: ID!, $parentNodeId: ID!, $parentPortId: ID!, $childNodeId: ID!, $input: PlaybookAddNodeInput!) {
        playbookInsertNode(id: $id, parentNodeId: $parentNodeId, parentPortId: $parentPortId, childNodeId: $childNodeId, input: $input) {
            nodeId
            linkId
        }
    }
`;

const ADD_LINK_PLAYBOOK = gql`
    mutation playbookAddLink($id: ID!, $input: PlaybookAddLinkInput!) {
        playbookAddLink(id: $id, input: $input)
    }
`;

const RELINK_PLAYBOOK = gql`
    mutation playbookRelink($id: ID!, $linkId: ID!, $toNodeId: ID!, $fromNodeId: ID, $fromPortId: ID) {
        playbookRelink(id: $id, linkId: $linkId, toNodeId: $toNodeId, fromNodeId: $fromNodeId, fromPortId: $fromPortId)
    }
`;

const MOVE_NODE_PLAYBOOK = gql`
    mutation playbookMoveNode($id: ID!, $nodeId: ID!, $parentNodeId: ID!, $parentPortId: ID!) {
        playbookMoveNode(id: $id, nodeId: $nodeId, parentNodeId: $parentNodeId, parentPortId: $parentPortId)
    }
`;

const DELETE_NODE_PLAYBOOK = gql`
    mutation playbookDeleteNode($id: ID!, $nodeId: ID!, $keepChildren: Boolean) {
        playbookDeleteNode(id: $id, nodeId: $nodeId, keepChildren: $keepChildren) {
            id
            playbook_definition
        }
    }
`;

const DELETE_LINK_PLAYBOOK = gql`
    mutation playbookDeleteLink($id: ID!, $linkId: ID!) {
        playbookDeleteLink(id: $id, linkId: $linkId) {
            id
        }
    }
`;

const DELETE_PLAYBOOK = gql`
  mutation playbookDelete($id: ID!) {
    playbookDelete(id:$id)
  }
`;
const PLAYBOOK_MANAGER_INFO = gql`
  query playbookManagerInfo {
    playbookManagerInfo {
      activated
      lastProcessedEventDate
    }
  }
`;

const EMPTY_STRING_FILTERS = JSON.stringify({
  mode: 'and',
  filters: [
    { key: ['entity_type'], values: ['Report'], operator: 'eq' },
  ],
  filterGroups: [],
});

// -- Helpers to build playbook state --

const createPlaybook = async (name: string) => {
  const result = await queryAsUserWithSuccess(USER_SECURITY, {
    query: CREATE_PLAYBOOK,
    variables: { input: { name } },
  });
  return result.data?.playbookAdd;
};

const deletePlaybook = async (id: string) => {
  await queryAsUserWithSuccess(USER_SECURITY, {
    query: DELETE_PLAYBOOK,
    variables: { id },
  });
};

const addEntryNode = async (playbookId: string, name = 'entry-node'): Promise<string> => {
  const addNodeInput: PlaybookAddNodeInput = {
    component_id: PLAYBOOK_INTERNAL_DATA_CRON.id,
    configuration: JSON.stringify({ filters: EMPTY_STRING_FILTERS }),
    name,
    position: { x: 1, y: 1 },
  };
  const result = await queryAsAdminWithSuccess({
    query: ADD_NODE_PLAYBOOK,
    variables: { id: playbookId, input: addNodeInput },
  });
  return result.data?.playbookAddNode;
};

// Every node but the entry point needs a parent: the node and its link are created together.
const addMatchingNode = async (playbookId: string, parentNodeId: string, name = 'matching-node', parentPortId = 'out'): Promise<string> => {
  const addNodeInput: PlaybookAddNodeInput = {
    component_id: PLAYBOOK_MATCHING_COMPONENT.id,
    configuration: JSON.stringify({ filters: EMPTY_STRING_FILTERS }),
    name,
    position: { x: 5, y: 5 },
    parentNodeId,
    parentPortId,
  };
  const result = await queryAsAdminWithSuccess({
    query: ADD_NODE_PLAYBOOK,
    variables: { id: playbookId, input: addNodeInput },
  });
  return result.data?.playbookAddNode;
};

const addLink = async (playbookId: string, fromNode: string, toNode: string, fromPort = 'out'): Promise<string> => {
  const addLinkInput: PlaybookAddLinkInput = {
    from_node: fromNode,
    from_port: fromPort,
    to_node: toNode,
  };
  const result = await queryAsAdminWithSuccess({
    query: ADD_LINK_PLAYBOOK,
    variables: { id: playbookId, input: addLinkInput },
  });
  return result.data?.playbookAddLink;
};

const readPlaybookDefinition = async (playbookId: string) => {
  const result = await queryAsAdminWithSuccess({ query: READ_PLAYBOOK, variables: { id: playbookId } });
  return JSON.parse(result.data?.playbook.playbook_definition);
};

const findLinkId = async (playbookId: string, fromNode: string, toNode: string, fromPort = 'out'): Promise<string> => {
  const playbookDef = await readPlaybookDefinition(playbookId);
  return playbookDef.links.find((l: { from: { id: string; port: string }; to: { id: string } }) => {
    return l.from.id === fromNode && l.from.port === fromPort && l.to.id === toNode;
  })?.id;
};

const clearPlaybook = async (playbookId: string) => {
  // A link cannot be deleted when it would orphan its target: deleting the
  // root node removes its whole subtree with its links.
  const playbookDef = await readPlaybookDefinition(playbookId);
  const targets = new Set(playbookDef.links.map((l: { to: { id: string } }) => l.to.id));
  for (const node of playbookDef.nodes.filter((n: { id: string }) => !targets.has(n.id))) {
    await queryAsAdminWithSuccess({
      query: DELETE_NODE_PLAYBOOK,
      variables: { id: playbookId, nodeId: node.id },
    });
  }
};

describe('Playbook resolver standard behavior', () => {
  let playbookId = '';
  let playbookCreatedAt = '';
  let playbookUpdatedAt = '';
  let entryNodeId = '';
  let matchingNodeId = '';
  let linkId = '';

  beforeAll(async () => {
    // Activate EE
    vi.spyOn(entrepriseEdition, 'checkEnterpriseEdition').mockResolvedValue();
    vi.spyOn(entrepriseEdition, 'isEnterpriseEdition').mockResolvedValue(true);
    const playbook = await createPlaybook('Playbook1');
    playbookId = playbook.id;
    playbookCreatedAt = playbook.created_at;
    playbookUpdatedAt = playbook.updated_at;
  });

  afterAll(async () => {
    // May already be deleted by the playbookDelete describe
    await deletePlaybook(playbookId).catch(() => {});
  });

  describe('playbook CRUD', () => {
    it('should have created_at and updated_at set on creation', () => {
      expect(playbookCreatedAt).toBeDefined();
      expect(playbookUpdatedAt).toBeDefined();
      // Both timestamps should be valid ISO date strings
      expect(new Date(playbookCreatedAt).getTime()).not.toBeNaN();
      expect(new Date(playbookUpdatedAt).getTime()).not.toBeNaN();
    });

    it('should list playbooks', async () => {
      const queryResult = await queryAsAdminWithSuccess({ query: LIST_PLAYBOOKS, variables: { first: 10 } });
      expect(queryResult.data?.playbooks.edges.length).toEqual(1);
    });

    it('should not add playbook if no Manage Playbooks capability', async () => {
      await queryAsUserIsExpectedForbidden(USER_PARTICIPATE, {
        query: CREATE_PLAYBOOK,
        variables: { input: { name: 'Playbook-forbidden' } },
      });
    });

    it('should read playbook', async () => {
      const queryResult = await queryAsAdminWithSuccess({ query: READ_PLAYBOOK, variables: { id: playbookId } });
      const playbook = queryResult.data?.playbook;
      expect(playbook?.name).toEqual('Playbook1');
      expect(playbook?.playbook_running).toEqual(false);
      // A playbook that never received an event has no skipped events (opencti #21045)
      expect(playbook?.skipped_events).toEqual([]);
      // created_at and updated_at should be returned and should match the original values
      expect(playbook?.created_at).toBeDefined();
      expect(playbook?.updated_at).toBeDefined();
      expect(playbook?.created_at).toEqual(playbookCreatedAt);
      // creators should be returned and contain the user who created the playbook
      expect(playbook?.creators.length).toEqual(1);
      const securityUserId = await getUserIdByEmail(USER_SECURITY.email);
      expect(playbook?.creators[0].id).toEqual(securityUserId);
    });

    it('should not update playbook if no Manage Playbooks capability', async () => {
      await queryAsUserIsExpectedForbidden(USER_PARTICIPATE, {
        query: UPDATE_PLAYBOOK,
        variables: {
          id: playbookId,
          input: [{ key: 'name', value: ['Playbook1 - updated'] }],
        },
      });
    });

    it('should update playbook with Manage Playbooks capability', async () => {
      const queryResult = await queryAsUserWithSuccess(USER_SECURITY, {
        query: UPDATE_PLAYBOOK,
        variables: {
          id: playbookId,
          input: [{ key: 'name', value: ['Playbook1 - updated'] }],
        },
      });
      expect(queryResult.data?.playbookFieldPatch.name).toEqual('Playbook1 - updated');
    });

    it('should have updated_at changed after update', async () => {
      const queryResult = await queryAsAdminWithSuccess({ query: READ_PLAYBOOK, variables: { id: playbookId } });
      const newUpdatedAt = queryResult.data?.playbook.updated_at;
      expect(newUpdatedAt).toBeDefined();
      // updated_at should be > the original value after an update
      expect(new Date(newUpdatedAt).getTime()).toBeGreaterThan(new Date(playbookUpdatedAt).getTime());
      // created_at should remain unchanged
      expect(queryResult.data?.playbook.created_at).toEqual(playbookCreatedAt);
    });
  });

  describe('playbookAddNode', () => {
    // playbook is empty after global creation

    it('should add entry node to a playbook', async () => {
      const addNodeInput: PlaybookAddNodeInput = {
        component_id: PLAYBOOK_INTERNAL_DATA_CRON.id,
        configuration: JSON.stringify({ filters: EMPTY_STRING_FILTERS }),
        name: 'node1',
        position: { x: 1, y: 1 },
      };
      await queryAsAdminWithSuccess({
        query: ADD_NODE_PLAYBOOK,
        variables: { id: playbookId, input: addNodeInput },
      });
      const playbookDef = await readPlaybookDefinition(playbookId);
      expect(playbookDef.nodes.length).toEqual(1);
      const node1 = playbookDef.nodes[0];
      expect(node1.name).toEqual('node1');
      expect(node1.position.x).toEqual(1);
      expect(JSON.parse(node1.configuration).filters).toEqual(EMPTY_STRING_FILTERS);
    });

    it('should not add several entry nodes to a playbook', async () => {
      // Ensure an entry node exists
      const playbookDef = await readPlaybookDefinition(playbookId);
      if (playbookDef.nodes.length === 0) {
        await addEntryNode(playbookId);
      }
      const addNodeInput: PlaybookAddNodeInput = {
        component_id: PLAYBOOK_INTERNAL_DATA_CRON.id,
        configuration: JSON.stringify({ filters: EMPTY_STRING_FILTERS }),
        name: 'duplicate-entry',
        position: { x: 1, y: 2 },
      };
      await queryAsAdminWithError(
        {
          query: ADD_NODE_PLAYBOOK,
          variables: { id: playbookId, input: addNodeInput },
        },
        'Playbook multiple entrypoint is not supported',
        UNSUPPORTED_ERROR,
      );
    });

    it('should not add unknown component to a playbook', async () => {
      const addNodeInput: PlaybookAddNodeInput = {
        component_id: 'fake_component_id',
        configuration: JSON.stringify({ filters: EMPTY_STRING_FILTERS }),
        name: 'unknown-component',
        position: { x: 3, y: 12 },
      };
      await queryAsAdminWithError(
        {
          query: ADD_NODE_PLAYBOOK,
          variables: { id: playbookId, input: addNodeInput },
        },
        'Playbook related component not found',
        UNSUPPORTED_ERROR,
      );
    });

    it('should not add node with incorrect filters for PLAYBOOK_INTERNAL_DATA_CRON component', async () => {
      const incorrectStringFilters = JSON.stringify({
        mode: 'and',
        filters: [{ key: ['fake_key'], values: [], operator: 'nil' }],
        filterGroups: [],
      });
      const addNodeInput: PlaybookAddNodeInput = {
        component_id: PLAYBOOK_INTERNAL_DATA_CRON.id,
        configuration: JSON.stringify({ filters: incorrectStringFilters }),
        name: 'incorrectNode',
        position: { x: 1, y: 1 },
      };
      await queryAsAdminWithError(
        {
          query: ADD_NODE_PLAYBOOK,
          variables: { id: playbookId, input: addNodeInput },
        },
        'Incorrect filter keys not existing in any schema definition',
        BAD_USER_INPUT_ERROR,
      );
    });

    it('should not add node with incorrect filters for components with stix filtering', async () => {
      const incorrectStringFilters = JSON.stringify({
        mode: 'and',
        filters: [{ key: ['published'], values: [], operator: 'nil' }],
        filterGroups: [],
      });
      const addNodeInput: PlaybookAddNodeInput = {
        component_id: PLAYBOOK_MATCHING_COMPONENT.id,
        configuration: JSON.stringify({ filters: incorrectStringFilters }),
        name: 'incorrectNode',
        position: { x: 1, y: 1 },
      };
      await queryAsAdminWithError(
        {
          query: ADD_NODE_PLAYBOOK,
          variables: { id: playbookId, input: addNodeInput },
        },
        'Stix filtering is not compatible with the provided filter key',
        UNSUPPORTED_ERROR,
      );
    });

    it('should not add node with invalid JSON configuration', async () => {
      const addNodeInput: PlaybookAddNodeInput = {
        component_id: PLAYBOOK_MATCHING_COMPONENT.id,
        configuration: '{"a":',
        name: 'invalid-json-node',
        position: { x: 1, y: 1 },
      };
      await queryAsAdminWithError(
        {
          query: ADD_NODE_PLAYBOOK,
          variables: { id: playbookId, input: addNodeInput },
        },
        'Playbook node configuration is not valid JSON',
        FUNCTIONAL_ERROR,
      );
    });

    it('should not add node with truncated applyWithFilters', async () => {
      const addNodeInput: PlaybookAddNodeInput = {
        component_id: PLAYBOOK_MATCHING_COMPONENT.id,
        configuration: JSON.stringify({
          filters: EMPTY_STRING_FILTERS,
          applyWithFilters: '{"mode":',
        }),
        name: 'truncated-apply-with-filters-node',
        position: { x: 1, y: 1 },
      };
      await queryAsAdminWithError(
        {
          query: ADD_NODE_PLAYBOOK,
          variables: { id: playbookId, input: addNodeInput },
        },
        'Playbook node filters are not valid JSON',
        FUNCTIONAL_ERROR,
      );
    });

    it('should persist description when adding a node', async () => {
      await clearPlaybook(playbookId);
      const addNodeInput: PlaybookAddNodeInput = {
        component_id: PLAYBOOK_INTERNAL_DATA_CRON.id,
        configuration: JSON.stringify({ filters: EMPTY_STRING_FILTERS }),
        name: 'node-with-description',
        description: 'My custom description',
        position: { x: 1, y: 1 },
      };
      await queryAsAdminWithSuccess({
        query: ADD_NODE_PLAYBOOK,
        variables: { id: playbookId, input: addNodeInput },
      });
      const playbookDef = await readPlaybookDefinition(playbookId);
      const node = playbookDef.nodes[0];
      expect(node.description).toEqual('My custom description');
    });

    it('should not set description on node when omitted', async () => {
      await clearPlaybook(playbookId);
      const addNodeInput: PlaybookAddNodeInput = {
        component_id: PLAYBOOK_INTERNAL_DATA_CRON.id,
        configuration: JSON.stringify({ filters: EMPTY_STRING_FILTERS }),
        name: 'node-without-description',
        position: { x: 1, y: 1 },
      };
      await queryAsAdminWithSuccess({
        query: ADD_NODE_PLAYBOOK,
        variables: { id: playbookId, input: addNodeInput },
      });
      const playbookDef = await readPlaybookDefinition(playbookId);
      const node = playbookDef.nodes[0];
      expect(node.description).toBeUndefined();
    });

    it('should refuse a non-entry node without a parent on an empty playbook', async () => {
      await clearPlaybook(playbookId);
      const addNodeInput: PlaybookAddNodeInput = {
        component_id: PLAYBOOK_MATCHING_COMPONENT.id,
        configuration: JSON.stringify({ filters: EMPTY_STRING_FILTERS }),
        name: 'orphan-first-node',
        position: { x: 5, y: 5 },
      };
      await queryAsAdminWithError(
        {
          query: ADD_NODE_PLAYBOOK,
          variables: { id: playbookId, input: addNodeInput },
        },
        'Playbook node needs a parent: only the entry point has none, give parentNodeId and parentPortId',
        FUNCTIONAL_ERROR,
      );
      const playbookDef = await readPlaybookDefinition(playbookId);
      expect(playbookDef.nodes.length).toEqual(0);
    });

    it('should refuse a non-entry node without a parent', async () => {
      await clearPlaybook(playbookId);
      entryNodeId = await addEntryNode(playbookId);
      const addNodeInput: PlaybookAddNodeInput = {
        component_id: PLAYBOOK_MATCHING_COMPONENT.id,
        configuration: JSON.stringify({ filters: EMPTY_STRING_FILTERS }),
        name: 'orphan-node',
        position: { x: 5, y: 5 },
      };
      await queryAsAdminWithError(
        {
          query: ADD_NODE_PLAYBOOK,
          variables: { id: playbookId, input: addNodeInput },
        },
        'Playbook node needs a parent: only the entry point has none, give parentNodeId and parentPortId',
        FUNCTIONAL_ERROR,
      );
      const playbookDef = await readPlaybookDefinition(playbookId);
      expect(playbookDef.nodes.length).toEqual(1);
    });

    it('should add a node with its parent link in one write', async () => {
      matchingNodeId = await addMatchingNode(playbookId, entryNodeId);
      const playbookDef = await readPlaybookDefinition(playbookId);
      expect(playbookDef.nodes.length).toEqual(2);
      expect(playbookDef.links.length).toEqual(1);
      expect(playbookDef.links[0].from).toEqual({ id: entryNodeId, port: 'out' });
      expect(playbookDef.links[0].to.id).toEqual(matchingNodeId);
    });

    it('should refuse a parent port that is not an out port of the parent', async () => {
      const addNodeInput: PlaybookAddNodeInput = {
        component_id: PLAYBOOK_MATCHING_COMPONENT.id,
        configuration: JSON.stringify({ filters: EMPTY_STRING_FILTERS }),
        name: 'bad-port-node',
        position: { x: 5, y: 5 },
        parentNodeId: entryNodeId,
        parentPortId: 'fake-port',
      };
      await queryAsAdminWithError(
        {
          query: ADD_NODE_PLAYBOOK,
          variables: { id: playbookId, input: addNodeInput },
        },
        'Playbook link must leave an out port of its source node',
        FUNCTIONAL_ERROR,
      );
      const playbookDef = await readPlaybookDefinition(playbookId);
      expect(playbookDef.nodes.length).toEqual(2);
    });

    it('should refuse a crafted definition with two roots through the field patch', async () => {
      const playbookDef = await readPlaybookDefinition(playbookId);
      const twoRoots = { nodes: playbookDef.nodes, links: [] };
      await queryAsAdminWithError(
        {
          query: UPDATE_PLAYBOOK,
          variables: { id: playbookId, input: [{ key: 'playbook_definition', value: [JSON.stringify(twoRoots)] }] },
        },
        'Playbook must have a single entry point: every other node needs a parent',
        FUNCTIONAL_ERROR,
      );
      const storedDef = await readPlaybookDefinition(playbookId);
      expect(storedDef.links.length).toEqual(1);
    });

    it('should refuse a node configuration that is not valid JSON through the field patch', async () => {
      const playbookDef = await readPlaybookDefinition(playbookId);
      const malformed = {
        ...playbookDef,
        nodes: playbookDef.nodes.map((n: { id: string }) => (n.id === matchingNodeId ? { ...n, configuration: '{"filters":' } : n)),
      };
      await queryAsAdminWithError(
        {
          query: UPDATE_PLAYBOOK,
          variables: { id: playbookId, input: [{ key: 'playbook_definition', value: [JSON.stringify(malformed)] }] },
        },
        'Playbook node configuration is not valid JSON',
        FUNCTIONAL_ERROR,
      );
      const storedDef = await readPlaybookDefinition(playbookId);
      const storedNode = storedDef.nodes.find((n: { id: string }) => n.id === matchingNodeId);
      expect(() => JSON.parse(storedNode.configuration)).not.toThrow();
    });

    it('should refuse node filters that are not valid JSON through the field patch', async () => {
      const playbookDef = await readPlaybookDefinition(playbookId);
      const malformed = {
        ...playbookDef,
        nodes: playbookDef.nodes.map((n: { id: string; configuration: string }) => (n.id === matchingNodeId
          ? { ...n, configuration: JSON.stringify({ ...JSON.parse(n.configuration), filters: '{"mode":"and","filters":[]' }) }
          : n)),
      };
      await queryAsAdminWithError(
        {
          query: UPDATE_PLAYBOOK,
          variables: { id: playbookId, input: [{ key: 'playbook_definition', value: [JSON.stringify(malformed)] }] },
        },
        'Playbook node filters are not valid JSON',
        FUNCTIONAL_ERROR,
      );
      const storedDef = await readPlaybookDefinition(playbookId);
      const storedNode = storedDef.nodes.find((n: { id: string }) => n.id === matchingNodeId);
      const originalNode = playbookDef.nodes.find((n: { id: string }) => n.id === matchingNodeId);
      expect(storedNode.configuration).toEqual(originalNode.configuration);
    });

    it('should accept a valid definition through the field patch', async () => {
      const playbookDef = await readPlaybookDefinition(playbookId);
      await queryAsAdminWithSuccess({
        query: UPDATE_PLAYBOOK,
        variables: { id: playbookId, input: [{ key: 'playbook_definition', value: [JSON.stringify(playbookDef)] }] },
      });
      const storedDef = await readPlaybookDefinition(playbookId);
      expect(storedDef.nodes.length).toEqual(2);
      expect(storedDef.links.length).toEqual(1);
    });
  });

  describe('playbookReplaceNode', () => {
    beforeAll(async () => {
      await clearPlaybook(playbookId);
      entryNodeId = await addEntryNode(playbookId, 'node-to-replace');
    });

    it('should replace an existing node in the playbook', async () => {
      const replaceNodeInput: PlaybookAddNodeInput = {
        component_id: PLAYBOOK_INTERNAL_DATA_CRON.id,
        configuration: JSON.stringify({ filters: EMPTY_STRING_FILTERS }),
        name: 'node1-replaced',
        position: { x: 10, y: 20 },
      };
      const replaceResult = await queryAsAdminWithSuccess({
        query: REPLACE_NODE_PLAYBOOK,
        variables: { id: playbookId, nodeId: entryNodeId, input: replaceNodeInput },
      });
      expect(replaceResult.data?.playbookReplaceNode).toEqual(entryNodeId);

      const playbookDef = await readPlaybookDefinition(playbookId);
      expect(playbookDef.nodes.length).toEqual(1);
      const replacedNode = playbookDef.nodes[0];
      expect(replacedNode.id).toEqual(entryNodeId);
      expect(replacedNode.name).toEqual('node1-replaced');
      expect(replacedNode.position.x).toEqual(10);
      expect(replacedNode.position.y).toEqual(20);
      expect(replacedNode.component_id).toEqual(PLAYBOOK_INTERNAL_DATA_CRON.id);
    });

    it('should not replace a node with an unknown component', async () => {
      const replaceNodeInput: PlaybookAddNodeInput = {
        component_id: 'fake_component_id',
        configuration: JSON.stringify({ filters: EMPTY_STRING_FILTERS }),
        name: 'bad-node',
        position: { x: 1, y: 1 },
      };
      await queryAsAdminWithError(
        {
          query: REPLACE_NODE_PLAYBOOK,
          variables: { id: playbookId, nodeId: entryNodeId, input: replaceNodeInput },
        },
        'Playbook related component not found',
        UNSUPPORTED_ERROR,
      );
    });

    it('should not replace the entry point with a non-entry component', async () => {
      const replaceNodeInput: PlaybookAddNodeInput = {
        component_id: PLAYBOOK_MATCHING_COMPONENT.id,
        configuration: JSON.stringify({ filters: EMPTY_STRING_FILTERS }),
        name: 'non-entry-root',
        position: { x: 1, y: 1 },
      };
      await queryAsAdminWithError(
        {
          query: REPLACE_NODE_PLAYBOOK,
          variables: { id: playbookId, nodeId: entryNodeId, input: replaceNodeInput },
        },
        'Playbook root must be an entry point component',
        FUNCTIONAL_ERROR,
      );
      const playbookDef = await readPlaybookDefinition(playbookId);
      expect(playbookDef.nodes[0].component_id).toEqual(PLAYBOOK_INTERNAL_DATA_CRON.id);
    });

    it('should not replace a node with incorrect filters', async () => {
      const incorrectStringFilters = JSON.stringify({
        mode: 'and',
        filters: [{ key: ['fake_key'], values: [], operator: 'nil' }],
        filterGroups: [],
      });
      const replaceNodeInput: PlaybookAddNodeInput = {
        component_id: PLAYBOOK_INTERNAL_DATA_CRON.id,
        configuration: JSON.stringify({ filters: incorrectStringFilters }),
        name: 'bad-filters-node',
        position: { x: 1, y: 1 },
      };
      await queryAsAdminWithError(
        {
          query: REPLACE_NODE_PLAYBOOK,
          variables: { id: playbookId, nodeId: entryNodeId, input: replaceNodeInput },
        },
        'Incorrect filter keys not existing in any schema definition',
        BAD_USER_INPUT_ERROR,
      );
    });

    it('should not replace a node with invalid JSON configuration', async () => {
      const replaceNodeInput: PlaybookAddNodeInput = {
        component_id: PLAYBOOK_INTERNAL_DATA_CRON.id,
        configuration: '{"a":',
        name: 'invalid-json-node',
        position: { x: 1, y: 1 },
      };
      await queryAsAdminWithError(
        {
          query: REPLACE_NODE_PLAYBOOK,
          variables: { id: playbookId, nodeId: entryNodeId, input: replaceNodeInput },
        },
        'Playbook node configuration is not valid JSON',
        FUNCTIONAL_ERROR,
      );
    });

    it('should not replace a node if no Manage Playbooks capability', async () => {
      const replaceNodeInput: PlaybookAddNodeInput = {
        component_id: PLAYBOOK_INTERNAL_DATA_CRON.id,
        configuration: JSON.stringify({ filters: EMPTY_STRING_FILTERS }),
        name: 'forbidden-replace',
        position: { x: 1, y: 1 },
      };
      await queryAsUserIsExpectedForbidden(USER_PARTICIPATE, {
        query: REPLACE_NODE_PLAYBOOK,
        variables: { id: playbookId, nodeId: entryNodeId, input: replaceNodeInput },
      });
    });

    it('should persist description when replacing a node', async () => {
      const replaceNodeInput: PlaybookAddNodeInput = {
        component_id: PLAYBOOK_INTERNAL_DATA_CRON.id,
        configuration: JSON.stringify({ filters: EMPTY_STRING_FILTERS }),
        name: 'replaced-with-description',
        description: 'Replaced description',
        position: { x: 1, y: 1 },
      };
      await queryAsAdminWithSuccess({
        query: REPLACE_NODE_PLAYBOOK,
        variables: { id: playbookId, nodeId: entryNodeId, input: replaceNodeInput },
      });
      const updatedDef = await readPlaybookDefinition(playbookId);
      const replacedNode = updatedDef.nodes.find((n: { id: string }) => n.id === entryNodeId);
      expect(replacedNode?.description).toEqual('Replaced description');
    });
  });

  describe('playbookInsertNode', () => {
    beforeAll(async () => {
      await clearPlaybook(playbookId);
      entryNodeId = await addEntryNode(playbookId);
      matchingNodeId = await addMatchingNode(playbookId, entryNodeId);
      linkId = await findLinkId(playbookId, entryNodeId, matchingNodeId);
    });

    it('should persist description when inserting a node', async () => {
      const insertNodeInput: PlaybookAddNodeInput = {
        component_id: PLAYBOOK_MATCHING_COMPONENT.id,
        configuration: JSON.stringify({ filters: EMPTY_STRING_FILTERS }),
        name: 'inserted-with-description',
        description: 'Inserted description',
        position: { x: 3, y: 3 },
      };
      const insertResult = await queryAsAdminWithSuccess({
        query: INSERT_NODE_PLAYBOOK,
        variables: {
          id: playbookId,
          parentNodeId: entryNodeId,
          parentPortId: 'out',
          childNodeId: matchingNodeId,
          input: insertNodeInput,
        },
      });
      const insertedNodeId = insertResult.data?.playbookInsertNode.nodeId;
      expect(insertedNodeId).toBeDefined();

      const playbookDef = await readPlaybookDefinition(playbookId);
      const insertedNode = playbookDef.nodes.find((n: { id: string }) => n.id === insertedNodeId);
      expect(insertedNode?.description).toEqual('Inserted description');
    });

    it('should not insert a node with truncated filters', async () => {
      const insertNodeInput: PlaybookAddNodeInput = {
        component_id: PLAYBOOK_MATCHING_COMPONENT.id,
        configuration: JSON.stringify({ filters: '{"mode":' }),
        name: 'truncated-filters-node',
        position: { x: 3, y: 3 },
      };
      await queryAsAdminWithError(
        {
          query: INSERT_NODE_PLAYBOOK,
          variables: {
            id: playbookId,
            parentNodeId: entryNodeId,
            parentPortId: 'out',
            childNodeId: matchingNodeId,
            input: insertNodeInput,
          },
        },
        'Playbook node filters are not valid JSON',
        FUNCTIONAL_ERROR,
      );

      const playbookDef = await readPlaybookDefinition(playbookId);
      expect(playbookDef.nodes.find((n: { name: string }) => n.name === 'truncated-filters-node')).toBeUndefined();
    });

    it('should not insert a node with incorrect filters for components with stix filtering', async () => {
      const incorrectStringFilters = JSON.stringify({
        mode: 'and',
        filters: [{ key: ['published'], values: [], operator: 'nil' }],
        filterGroups: [],
      });
      const insertNodeInput: PlaybookAddNodeInput = {
        component_id: PLAYBOOK_MATCHING_COMPONENT.id,
        configuration: JSON.stringify({ filters: incorrectStringFilters }),
        name: 'incorrect-filters-node',
        position: { x: 3, y: 3 },
      };
      await queryAsAdminWithError(
        {
          query: INSERT_NODE_PLAYBOOK,
          variables: {
            id: playbookId,
            parentNodeId: entryNodeId,
            parentPortId: 'out',
            childNodeId: matchingNodeId,
            input: insertNodeInput,
          },
        },
        'Stix filtering is not compatible with the provided filter key',
        UNSUPPORTED_ERROR,
      );

      const playbookDef = await readPlaybookDefinition(playbookId);
      expect(playbookDef.nodes.find((n: { name: string }) => n.name === 'incorrect-filters-node')).toBeUndefined();
    });

    it('should not set description on inserted node when omitted', async () => {
      await clearPlaybook(playbookId);
      entryNodeId = await addEntryNode(playbookId);
      matchingNodeId = await addMatchingNode(playbookId, entryNodeId);
      linkId = await findLinkId(playbookId, entryNodeId, matchingNodeId);

      const insertNodeInput: PlaybookAddNodeInput = {
        component_id: PLAYBOOK_MATCHING_COMPONENT.id,
        configuration: JSON.stringify({ filters: EMPTY_STRING_FILTERS }),
        name: 'inserted-without-description',
        position: { x: 3, y: 3 },
      };
      const insertResult = await queryAsAdminWithSuccess({
        query: INSERT_NODE_PLAYBOOK,
        variables: {
          id: playbookId,
          parentNodeId: entryNodeId,
          parentPortId: 'out',
          childNodeId: matchingNodeId,
          input: insertNodeInput,
        },
      });
      const insertedNodeId = insertResult.data?.playbookInsertNode.nodeId;
      expect(insertedNodeId).toBeDefined();

      const playbookDef = await readPlaybookDefinition(playbookId);
      const insertedNode = playbookDef.nodes.find((n: { id: string }) => n.id === insertedNodeId);
      expect(insertedNode?.description).toBeUndefined();
    });

    it('should add an end-of-playbook step as a new branch and keep the steps below the link', async () => {
      await clearPlaybook(playbookId);
      entryNodeId = await addEntryNode(playbookId);
      matchingNodeId = await addMatchingNode(playbookId, entryNodeId);
      const secondMatchingNodeId = await addMatchingNode(playbookId, matchingNodeId, 'below-the-link');
      linkId = await findLinkId(playbookId, entryNodeId, matchingNodeId);

      const insertResult = await queryAsAdminWithSuccess({
        query: INSERT_NODE_PLAYBOOK,
        variables: {
          id: playbookId,
          parentNodeId: entryNodeId,
          parentPortId: 'out',
          childNodeId: matchingNodeId,
          input: { component_id: 'PLAYBOOK_INGESTION_COMPONENT', configuration: '{}', name: 'end-step', position: { x: 4, y: 4 } },
        },
      });
      const endNodeId = insertResult.data?.playbookInsertNode.nodeId;
      expect(endNodeId).toBeDefined();

      const playbookDef = await readPlaybookDefinition(playbookId);
      const nodeIds = playbookDef.nodes.map((n: { id: string }) => n.id);
      expect(nodeIds).toEqual(expect.arrayContaining([entryNodeId, matchingNodeId, secondMatchingNodeId, endNodeId]));
      const links = playbookDef.links as { id: string; from: { id: string; port: string }; to: { id: string } }[];
      // The former link and the step after it are kept
      expect(links.find((l) => l.id === linkId)).toMatchObject({ from: { id: entryNodeId, port: 'out' }, to: { id: matchingNodeId } });
      expect(links.some((l) => l.from.id === matchingNodeId && l.to.id === secondMatchingNodeId)).toBe(true);
      // The end step hangs on the same output as a new branch
      const endLink = links.find((l) => l.to.id === endNodeId);
      expect(endLink).toMatchObject({ id: insertResult.data?.playbookInsertNode.linkId, from: { id: entryNodeId, port: 'out' } });
      expect(links.some((l) => l.from.id === endNodeId)).toBe(false);
    });
  });

  describe('playbookAddLink', () => {
    let secondMatchingNodeId = '';

    beforeAll(async () => {
      await clearPlaybook(playbookId);
      entryNodeId = await addEntryNode(playbookId);
      matchingNodeId = await addMatchingNode(playbookId, entryNodeId);
      secondMatchingNodeId = await addMatchingNode(playbookId, matchingNodeId, 'second-matching-node');
    });

    it('should add a link between two nodes', async () => {
      linkId = await addLink(playbookId, matchingNodeId, secondMatchingNodeId, 'no-match');
      expect(linkId).toBeDefined();

      const playbookDef = await readPlaybookDefinition(playbookId);
      expect(playbookDef.links.length).toEqual(3);
      const link = playbookDef.links.find((l: { id: string }) => l.id === linkId);
      expect(link.from.id).toEqual(matchingNodeId);
      expect(link.from.port).toEqual('no-match');
      expect(link.to.id).toEqual(secondMatchingNodeId);
    });

    it('should not add a duplicate link', async () => {
      const addLinkInput: PlaybookAddLinkInput = {
        from_node: entryNodeId,
        from_port: 'out',
        to_node: matchingNodeId,
      };
      await queryAsAdminWithError(
        {
          query: ADD_LINK_PLAYBOOK,
          variables: { id: playbookId, input: addLinkInput },
        },
        'Playbook link duplication is not possible',
        UNSUPPORTED_ERROR,
      );
    });

    it('should not add a link with an unknown from_node', async () => {
      const addLinkInput: PlaybookAddLinkInput = {
        from_node: 'fake-node-id',
        from_port: 'out',
        to_node: matchingNodeId,
      };
      await queryAsAdminWithError(
        {
          query: ADD_LINK_PLAYBOOK,
          variables: { id: playbookId, input: addLinkInput },
        },
        'Playbook link node from not found',
        UNSUPPORTED_ERROR,
      );
    });

    it('should not add a link with an invalid from_port', async () => {
      const addLinkInput: PlaybookAddLinkInput = {
        from_node: entryNodeId,
        from_port: 'fake-port',
        to_node: matchingNodeId,
      };
      await queryAsAdminWithError(
        {
          query: ADD_LINK_PLAYBOOK,
          variables: { id: playbookId, input: addLinkInput },
        },
        'Playbook link invalid from configuration',
        UNSUPPORTED_ERROR,
      );
    });

    it('should not add a link with an unknown to_node', async () => {
      const addLinkInput: PlaybookAddLinkInput = {
        from_node: entryNodeId,
        from_port: 'out',
        to_node: 'fake-node-id',
      };
      await queryAsAdminWithError(
        {
          query: ADD_LINK_PLAYBOOK,
          variables: { id: playbookId, input: addLinkInput },
        },
        'Playbook link node from not found',
        UNSUPPORTED_ERROR,
      );
    });

    it('should not add a link if no Manage Playbooks capability', async () => {
      const addLinkInput: PlaybookAddLinkInput = {
        from_node: entryNodeId,
        from_port: 'out',
        to_node: matchingNodeId,
      };
      await queryAsUserIsExpectedForbidden(USER_PARTICIPATE, {
        query: ADD_LINK_PLAYBOOK,
        variables: { id: playbookId, input: addLinkInput },
      });
    });
  });

  describe('playbookRelink and playbookMoveNode (rewiring without deleting a branch)', () => {
    // entry -> a (matching: out, no-match) ; a.out -> b ; b.out -> c
    let rewireId = '';
    let entry = '';
    let a = '';
    let b = '';
    let c = '';

    beforeAll(async () => {
      const playbook = await createPlaybook('Playbook rewiring');
      rewireId = playbook.id;
      entry = await addEntryNode(rewireId);
      a = await addMatchingNode(rewireId, entry, 'a');
      b = await addMatchingNode(rewireId, a, 'b');
      c = await addMatchingNode(rewireId, b, 'c');
    });

    afterAll(async () => {
      await deletePlaybook(rewireId).catch(() => {});
    });

    it('should move a node and its branch under another out port in one write', async () => {
      const result = await queryAsAdminWithSuccess({
        query: MOVE_NODE_PLAYBOOK,
        variables: { id: rewireId, nodeId: b, parentNodeId: a, parentPortId: 'no-match' },
      });
      const newLinkId = result.data?.playbookMoveNode;
      const def = await readPlaybookDefinition(rewireId);
      const into = def.links.filter((l: { to: { id: string } }) => l.to.id === b);
      expect(into).toHaveLength(1);
      expect(into[0]).toEqual({ id: newLinkId, from: { id: a, port: 'no-match' }, to: { id: b } });
      // The branch below b moved with it.
      expect(await findLinkId(rewireId, b, c)).toBeDefined();
      expect(def.nodes).toHaveLength(4);
    });

    it('should re-point a link to another target and port in one write', async () => {
      const linkId = await findLinkId(rewireId, b, c);
      await queryAsAdminWithSuccess({
        query: RELINK_PLAYBOOK,
        variables: { id: rewireId, linkId, toNodeId: c, fromNodeId: a, fromPortId: 'out' },
      });
      const def = await readPlaybookDefinition(rewireId);
      expect(def.links.find((l: { id: string }) => l.id === linkId)).toEqual({ id: linkId, from: { id: a, port: 'out' }, to: { id: c } });
    });

    it('should refuse a move that creates a cycle', async () => {
      // c is now a child of a; moving a under c would loop.
      await queryAsAdminWithError(
        { query: MOVE_NODE_PLAYBOOK, variables: { id: rewireId, nodeId: a, parentNodeId: c, parentPortId: 'out' } },
        'Playbook links cannot form a cycle',
        FUNCTIONAL_ERROR,
      );
    });

    it('should refuse a relink onto the source itself', async () => {
      const linkId = await findLinkId(rewireId, a, c);
      await queryAsAdminWithError(
        { query: RELINK_PLAYBOOK, variables: { id: rewireId, linkId, toNodeId: a } },
        'Playbook links cannot form a cycle',
        FUNCTIONAL_ERROR,
      );
    });

    it('should refuse a relink that leaves its old target without a parent', async () => {
      // b has a single parent link (a.no-match): sending it to c orphans b.
      const linkId = await findLinkId(rewireId, a, b, 'no-match');
      await queryAsAdminWithError(
        { query: RELINK_PLAYBOOK, variables: { id: rewireId, linkId, toNodeId: c } },
        'Playbook must have a single entry point: every other node needs a parent',
        FUNCTIONAL_ERROR,
      );
    });

    it('should refuse an in port or an unknown port as the new source', async () => {
      const linkId = await findLinkId(rewireId, a, c);
      await queryAsAdminWithError(
        { query: RELINK_PLAYBOOK, variables: { id: rewireId, linkId, toNodeId: c, fromNodeId: b, fromPortId: 'unknown' } },
        'Playbook link must leave an out port of its source node',
        FUNCTIONAL_ERROR,
      );
    });

    it('should refuse to give the entry point a parent', async () => {
      await queryAsAdminWithError(
        { query: MOVE_NODE_PLAYBOOK, variables: { id: rewireId, nodeId: entry, parentNodeId: a, parentPortId: 'out' } },
        'Playbook entry point cannot have a parent',
        FUNCTIONAL_ERROR,
      );
    });

    it('should refuse rewiring without Manage Playbooks capability', async () => {
      await queryAsUserIsExpectedForbidden(USER_PARTICIPATE, {
        query: MOVE_NODE_PLAYBOOK,
        variables: { id: rewireId, nodeId: b, parentNodeId: a, parentPortId: 'out' },
      });
    });
  });

  describe('playbookDeleteLink', () => {
    let secondMatchingNodeId = '';
    let extraLinkId = '';

    beforeAll(async () => {
      await clearPlaybook(playbookId);
      entryNodeId = await addEntryNode(playbookId);
      matchingNodeId = await addMatchingNode(playbookId, entryNodeId);
      linkId = await findLinkId(playbookId, entryNodeId, matchingNodeId);
      secondMatchingNodeId = await addMatchingNode(playbookId, matchingNodeId, 'second-matching-node');
      extraLinkId = await addLink(playbookId, matchingNodeId, secondMatchingNodeId, 'no-match');
    });

    it('should not delete a link if no Manage Playbooks capability', async () => {
      await queryAsUserIsExpectedForbidden(USER_PARTICIPATE, {
        query: DELETE_LINK_PLAYBOOK,
        variables: { id: playbookId, linkId },
      });
    });

    it('should delete a link whose target keeps another parent and keep nodes', async () => {
      const deleteResult = await queryAsAdminWithSuccess({
        query: DELETE_LINK_PLAYBOOK,
        variables: { id: playbookId, linkId: extraLinkId },
      });
      expect(deleteResult.data?.playbookDeleteLink.id).toBeDefined();

      const playbookDef = await readPlaybookDefinition(playbookId);
      expect(playbookDef.links.length).toEqual(2);
      expect(playbookDef.nodes.length).toEqual(3);
    });

    it('should refuse to delete the last link reaching a node', async () => {
      await queryAsAdminWithError(
        {
          query: DELETE_LINK_PLAYBOOK,
          variables: { id: playbookId, linkId },
        },
        'Playbook link cannot be deleted: its target node would be left without a parent, delete the node instead',
        FUNCTIONAL_ERROR,
      );
      const playbookDef = await readPlaybookDefinition(playbookId);
      expect(playbookDef.links.length).toEqual(2);
    });

    it('should handle deleting a non-existent link gracefully', async () => {
      const deleteResult = await queryAsAdminWithSuccess({
        query: DELETE_LINK_PLAYBOOK,
        variables: { id: playbookId, linkId: 'non-existent-link-id' },
      });
      expect(deleteResult.data?.playbookDeleteLink.id).toBeDefined();
    });
  });

  describe('playbookDeleteNode', () => {
    beforeAll(async () => {
      await clearPlaybook(playbookId);
      entryNodeId = await addEntryNode(playbookId);
      matchingNodeId = await addMatchingNode(playbookId, entryNodeId);
    });

    it('should not delete a node if no Manage Playbooks capability', async () => {
      await queryAsUserIsExpectedForbidden(USER_PARTICIPATE, {
        query: DELETE_NODE_PLAYBOOK,
        variables: { id: playbookId, nodeId: entryNodeId },
      });
    });

    it('should delete a node and its associated links', async () => {
      const deleteResult = await queryAsAdminWithSuccess({
        query: DELETE_NODE_PLAYBOOK,
        variables: { id: playbookId, nodeId: matchingNodeId },
      });
      expect(deleteResult.data?.playbookDeleteNode.id).toBeDefined();

      const playbookDef = await readPlaybookDefinition(playbookId);
      expect(playbookDef.nodes.length).toEqual(1);
      expect(playbookDef.nodes[0].id).toEqual(entryNodeId);
      expect(playbookDef.links.length).toEqual(0);
    });

    it('should delete the last remaining entry node and leave the playbook empty', async () => {
      const deleteResult = await queryAsAdminWithSuccess({
        query: DELETE_NODE_PLAYBOOK,
        variables: { id: playbookId, nodeId: entryNodeId },
      });
      expect(deleteResult.data?.playbookDeleteNode.id).toBeDefined();

      const playbookDef = await readPlaybookDefinition(playbookId);
      expect(playbookDef.nodes.length).toEqual(0);
      expect(playbookDef.links.length).toEqual(0);
    });
  });

  describe('required configuration fields (#8353)', () => {
    const created: string[] = [];
    afterAll(async () => {
      for (const id of created) {
        await deletePlaybook(id).catch(() => {});
      }
    });
    const sharingInput = (parentNodeId: string, organizations: string[]): PlaybookAddNodeInput => ({
      component_id: PLAYBOOK_SHARING_COMPONENT.id,
      configuration: JSON.stringify({ organizations, applyToElements: 'only-main' }),
      name: 'share',
      position: { x: 5, y: 5 },
      parentNodeId,
      parentPortId: 'out',
    });

    it('should refuse to add a step whose required choice is empty', async () => {
      const playbook = await createPlaybook('Required fields: add');
      created.push(playbook.id);
      const entry = await addEntryNode(playbook.id);
      await queryAsAdminWithError(
        { query: ADD_NODE_PLAYBOOK, variables: { id: playbook.id, input: sharingInput(entry, []) } },
        'Playbook node configuration misses required fields',
        FUNCTIONAL_ERROR,
      );
      const def = await readPlaybookDefinition(playbook.id);
      expect(def.nodes.length).toEqual(1);
    });

    it('should add the step once the required choice is set, and refuse to update it back to empty', async () => {
      const playbook = await createPlaybook('Required fields: replace');
      created.push(playbook.id);
      const entry = await addEntryNode(playbook.id);
      const result = await queryAsAdminWithSuccess({
        query: ADD_NODE_PLAYBOOK,
        variables: { id: playbook.id, input: sharingInput(entry, ['organization-id']) },
      });
      const nodeId = result.data?.playbookAddNode;
      expect(nodeId).toBeDefined();
      const replaceInput: PlaybookAddNodeInput = {
        component_id: PLAYBOOK_SHARING_COMPONENT.id,
        configuration: JSON.stringify({ organizations: [], applyToElements: 'only-main' }),
        name: 'share',
        position: { x: 5, y: 5 },
      };
      await queryAsAdminWithError(
        { query: REPLACE_NODE_PLAYBOOK, variables: { id: playbook.id, nodeId, input: replaceInput } },
        'Playbook node configuration misses required fields',
        FUNCTIONAL_ERROR,
      );
    });

    it('should name an organization that no longer exists as deleted when the playbook is read (#15762)', async () => {
      const playbook = await createPlaybook('Deleted organization on read');
      created.push(playbook.id);
      const entry = await addEntryNode(playbook.id);
      await queryAsAdminWithSuccess({
        query: ADD_NODE_PLAYBOOK,
        variables: { id: playbook.id, input: { ...sharingInput(entry, []), configuration: JSON.stringify({ organizations: [{ label: 'Imported org', value: 'organization-missing' }], applyToElements: 'only-main' }) } },
      });
      const def = await readPlaybookDefinition(playbook.id);
      const share = def.nodes.find((n: { component_id: string }) => n.component_id === PLAYBOOK_SHARING_COMPONENT.id);
      expect(JSON.parse(share.configuration).organizations).toEqual([{ label: 'Imported org', value: 'organization-missing', deleted: true }]);
    });
  });

  describe('playbookDeleteNode with keepChildren (single-step delete)', () => {
    type TestLink = { from: { id: string; port: string }; to: { id: string } };
    const created: string[] = [];
    const newPlaybook = async (name: string) => {
      const playbook = await createPlaybook(name);
      created.push(playbook.id);
      return playbook.id as string;
    };
    const deleteKeepingChildren = (id: string, nodeId: string) => queryAsAdminWithSuccess({
      query: DELETE_NODE_PLAYBOOK,
      variables: { id, nodeId, keepChildren: true },
    });
    const edges = (links: TestLink[]) => links.map((l) => `${l.from.id}:${l.from.port}->${l.to.id}`).sort();

    afterAll(async () => {
      for (const id of created) {
        await deletePlaybook(id).catch(() => {});
      }
    });

    it('should remove a middle step and link its child to its parent', async () => {
      const id = await newPlaybook('Single-step delete: middle');
      const entry = await addEntryNode(id);
      const a = await addMatchingNode(id, entry, 'a');
      const b = await addMatchingNode(id, a, 'b');
      const result = await deleteKeepingChildren(id, a);
      expect(result.data?.playbookDeleteNode.id).toEqual(id);
      const def = await readPlaybookDefinition(id);
      expect(def.nodes.map((n: { id: string }) => n.id).sort()).toEqual([entry, b].sort());
      expect(edges(def.links)).toEqual([`${entry}:out->${b}`]);
    });

    it('should link the children to the same output of the parent (no-match branch)', async () => {
      const id = await newPlaybook('Single-step delete: branch output');
      const entry = await addEntryNode(id);
      const a = await addMatchingNode(id, entry, 'a');
      const b = await addMatchingNode(id, a, 'b', 'no-match');
      const c = await addMatchingNode(id, b, 'c');
      const d = await addMatchingNode(id, b, 'd', 'no-match');
      await deleteKeepingChildren(id, b);
      const def = await readPlaybookDefinition(id);
      expect(def.nodes.length).toEqual(4);
      expect(edges(def.links)).toEqual([`${entry}:out->${a}`, `${a}:no-match->${c}`, `${a}:no-match->${d}`].sort());
    });

    it('should link the children to every parent of a step with two parents', async () => {
      const id = await newPlaybook('Single-step delete: two parents');
      const entry = await addEntryNode(id);
      const a = await addMatchingNode(id, entry, 'a');
      const b = await addMatchingNode(id, a, 'b');
      await addLink(id, a, b, 'no-match');
      const c = await addMatchingNode(id, b, 'c');
      await deleteKeepingChildren(id, b);
      const def = await readPlaybookDefinition(id);
      expect(edges(def.links)).toEqual([`${entry}:out->${a}`, `${a}:out->${c}`, `${a}:no-match->${c}`].sort());
    });

    it('should remove a leaf step and its incoming link only', async () => {
      const id = await newPlaybook('Single-step delete: leaf');
      const entry = await addEntryNode(id);
      const a = await addMatchingNode(id, entry, 'a');
      await deleteKeepingChildren(id, a);
      const def = await readPlaybookDefinition(id);
      expect(def.nodes.map((n: { id: string }) => n.id)).toEqual([entry]);
      expect(def.links.length).toEqual(0);
    });

    it('should refuse the entry point when it has children', async () => {
      const id = await newPlaybook('Single-step delete: entry point');
      const entry = await addEntryNode(id);
      await addMatchingNode(id, entry, 'a');
      await queryAsAdminWithError(
        { query: DELETE_NODE_PLAYBOOK, variables: { id, nodeId: entry, keepChildren: true } },
        'Playbook entry point cannot be deleted alone: its steps would have no parent',
        FUNCTIONAL_ERROR,
      );
      const def = await readPlaybookDefinition(id);
      expect(def.nodes.length).toEqual(2);
      expect(def.links.length).toEqual(1);
    });

    it('should keep the branch delete unchanged without the argument', async () => {
      const id = await newPlaybook('Single-step delete: default');
      const entry = await addEntryNode(id);
      const a = await addMatchingNode(id, entry, 'a');
      await addMatchingNode(id, a, 'b');
      await queryAsAdminWithSuccess({ query: DELETE_NODE_PLAYBOOK, variables: { id, nodeId: a } });
      const def = await readPlaybookDefinition(id);
      expect(def.nodes.map((n: { id: string }) => n.id)).toEqual([entry]);
      expect(def.links.length).toEqual(0);
    });
  });

  describe('playbookDelete', () => {
    it('should not delete playbook if no Manage Playbooks capability', async () => {
      await queryAsUserIsExpectedForbidden(USER_PARTICIPATE, {
        query: DELETE_PLAYBOOK,
        variables: { id: playbookId },
      });
    });

    it('should remove playbook with Manage Playbooks capability', async () => {
      const queryResult = await queryAsUserWithSuccess(USER_SECURITY, {
        query: DELETE_PLAYBOOK,
        variables: { id: playbookId },
      });
      expect(queryResult.data?.playbookDelete).toEqual(playbookId);
    });
  });
});

describe('Playbook manager info', () => {
  it('should return playbook manager info', async () => {
    const queryResult = await queryAsAdminWithSuccess({ query: PLAYBOOK_MANAGER_INFO });
    const managerInfo = queryResult.data?.playbookManagerInfo;
    expect(managerInfo).toBeDefined();
    expect(managerInfo.activated).toBeDefined();
    expect(typeof managerInfo.activated).toBe('boolean');
  });
});
