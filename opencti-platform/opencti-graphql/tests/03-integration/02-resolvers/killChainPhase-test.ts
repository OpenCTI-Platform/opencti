import gql from 'graphql-tag';
import { describe, expect, it, vi } from 'vitest';
import { elRawUpdateByQuery } from '../../../src/database/engine';
import { READ_INDEX_STIX_META_OBJECTS } from '../../../src/database/utils';
import { logApp } from '../../../src/config/conf';
import { queryAsAdminWithSuccess } from '../../utils/testQueryHelper';

const READ_QUERY = gql`
  query killChainPhase($id: String!) {
    killChainPhase(id: $id) {
      id
      kill_chain_name
      phase_name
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

// A phase of the test dataset: changing it in the index directly emits no stream event
const DATASET_PHASE_ID = 'kill-chain-phase--56330302-292c-5ad4-bece-bacaa99c16e0';

const setStoredKillChainName = async (killChainName: string | undefined) => {
  const source = killChainName === undefined
    ? "ctx._source.remove('kill_chain_name')"
    : 'ctx._source.kill_chain_name = params.kill_chain_name';
  await elRawUpdateByQuery({
    index: [READ_INDEX_STIX_META_OBJECTS],
    refresh: true,
    wait_for_completion: true,
    body: {
      script: { source, lang: 'painless', params: { kill_chain_name: killChainName } },
      query: { term: { 'standard_id.keyword': { value: DATASET_PHASE_ID } } },
    },
  });
};

describe('Kill chain phase resolver standard behavior', () => {
  it('should list the kill chain phases when one is stored without kill chain name', async () => {
    const read = await queryAsAdminWithSuccess({ query: READ_QUERY, variables: { id: DATASET_PHASE_ID } });
    const { id: phaseId, kill_chain_name: killChainName, phase_name: phaseName } = read.data.killChainPhase;
    expect(killChainName).toBeTruthy();
    const warnSpy = vi.spyOn(logApp, 'warn');
    try {
      // A phase stored before kill_chain_name was checked at creation
      await setStoredKillChainName(undefined);
      const list = await queryAsAdminWithSuccess({
        query: LIST_QUERY,
        variables: { filters: { mode: 'and', filters: [{ key: ['phase_name'], values: [phaseName] }], filterGroups: [] } },
      });
      const nodes = list.data.killChainPhases.edges.map((edge: { node: { id: string } }) => edge.node);
      expect(nodes.find((node: { id: string }) => node.id === phaseId)).toEqual({ id: phaseId, kill_chain_name: '', phase_name: phaseName });
      expect(warnSpy).toHaveBeenCalledWith(expect.stringContaining('without kill chain name'), { id: phaseId });
    } finally {
      warnSpy.mockRestore();
      await setStoredKillChainName(killChainName);
    }
    const restored = await queryAsAdminWithSuccess({ query: READ_QUERY, variables: { id: DATASET_PHASE_ID } });
    expect(restored.data.killChainPhase.kill_chain_name).toEqual(killChainName);
  });
});
