import gql from 'graphql-tag';
import { describe, expect, it, vi } from 'vitest';
import { elRawUpdateByQuery } from '../../../src/database/engine';
import { READ_INDEX_STIX_META_OBJECTS } from '../../../src/database/utils';
import { logApp } from '../../../src/config/conf';
import { queryAsAdminWithSuccess } from '../../utils/testQueryHelper';

const CREATE_QUERY = gql`
  mutation KillChainPhaseAdd($input: KillChainPhaseAddInput!) {
    killChainPhaseAdd(input: $input) {
      id
    }
  }
`;

const LIST_QUERY = gql`
  query killChainPhases($filters: FilterGroup) {
    killChainPhases(filters: $filters) {
      edges {
        node {
          id
          kill_chain_name
          phase_name
        }
      }
    }
  }
`;

const DELETE_QUERY = gql`
  mutation killChainPhaseDelete($id: ID!) {
    killChainPhaseEdit(id: $id) {
      delete
    }
  }
`;

const KILL_CHAIN_NAME = 'kill-chain-19826';
const PHASE_NAME = 'phase-without-kill-chain-name';

const setStoredKillChainName = async (id: string, killChainName: string | undefined) => {
  const source = killChainName === undefined
    ? "ctx._source.remove('kill_chain_name')"
    : 'ctx._source.kill_chain_name = params.kill_chain_name';
  await elRawUpdateByQuery({
    index: [READ_INDEX_STIX_META_OBJECTS],
    refresh: true,
    wait_for_completion: true,
    body: {
      script: { source, lang: 'painless', params: { kill_chain_name: killChainName } },
      query: { term: { 'internal_id.keyword': { value: id } } },
    },
  });
};

describe('Kill chain phase resolver standard behavior', () => {
  it('should list the kill chain phases when one is stored without kill chain name', async () => {
    const created = await queryAsAdminWithSuccess({
      query: CREATE_QUERY,
      variables: { input: { kill_chain_name: KILL_CHAIN_NAME, phase_name: PHASE_NAME, x_opencti_order: 0 } },
    });
    const phaseId = created.data.killChainPhaseAdd.id;
    const warnSpy = vi.spyOn(logApp, 'warn');
    try {
      // A phase stored before kill_chain_name was checked at creation
      await setStoredKillChainName(phaseId, undefined);
      const list = await queryAsAdminWithSuccess({
        query: LIST_QUERY,
        variables: { filters: { mode: 'and', filters: [{ key: ['phase_name'], values: [PHASE_NAME] }], filterGroups: [] } },
      });
      const nodes = list.data.killChainPhases.edges.map((edge: { node: unknown }) => edge.node);
      expect(nodes).toEqual([{ id: phaseId, kill_chain_name: '', phase_name: PHASE_NAME }]);
      expect(warnSpy).toHaveBeenCalledWith(expect.stringContaining('without kill chain name'), { id: phaseId });
    } finally {
      warnSpy.mockRestore();
      await setStoredKillChainName(phaseId, KILL_CHAIN_NAME);
      await queryAsAdminWithSuccess({ query: DELETE_QUERY, variables: { id: phaseId } });
    }
  });
});
