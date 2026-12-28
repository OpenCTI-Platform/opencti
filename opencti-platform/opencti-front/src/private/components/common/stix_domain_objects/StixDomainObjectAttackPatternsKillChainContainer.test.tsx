import React, { Suspense } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { act, render, screen } from '@testing-library/react';
import { createMockEnvironment, MockPayloadGenerator } from 'relay-test-utils';
import { OperationDescriptor } from 'relay-runtime';
import { createMockUserContext, ProvidersWrapper } from '../../../../utils/tests/test-render';
import useQueryLoading from '../../../../utils/hooks/useQueryLoading';
import { UseLocalStorageHelpers } from '../../../../utils/hooks/useLocalStorage';
import StixDomainObjectAttackPatternsKillChainContainer from './StixDomainObjectAttackPatternsKillChainContainer';
import { stixDomainObjectAttackPatternsKillChainQuery } from './StixDomainObjectAttackPatternsKillChain';
import {
  StixDomainObjectAttackPatternsKillChainQuery,
  StixDomainObjectAttackPatternsKillChainQuery$variables,
} from './__generated__/StixDomainObjectAttackPatternsKillChainQuery.graphql';

vi.mock('../../../../utils/hooks/useTopBanner', () => ({ default: () => ({ height: 0 }) }));
// The search field of the toolbar reads the chatbot settings, provided by the app root.
vi.mock('@components/chatbox/ChatbotContext', () => ({ useChatbot: () => ({ xtmOneConfigured: false }) }));

const MATRIX_QUERY = 'AttackPatternsMatrixQuery';
const ENTITY_QUERY = 'StixDomainObjectAttackPatternsKillChainQuery';
const USED_ID = 'attack-pattern--used';

// Every variable is set: the mock environment matches a pending request on its exact variables.
const PAGINATION: StixDomainObjectAttackPatternsKillChainQuery$variables = {
  search: null, first: 500, cursor: null, orderBy: null, orderMode: null, filters: null,
};

// The toolbar filters read the filter keys of the schema, its export menu the themes.
const userContext = createMockUserContext({
  schema: { filterKeysSchema: new Map(), scos: [], sdos: [], smos: [], scrs: [] },
  themes: { edges: [] },
});

const helpers = new Proxy({}, { get: () => vi.fn() }) as UseLocalStorageHelpers;

const technique = (id: string, name: string, x_mitre_id: string) => ({
  attack_pattern_id: id,
  name,
  description: null,
  x_mitre_id,
  subAttackPatterns: [],
  subAttackPatternsSearchText: null,
  killChainPhasesIds: [],
});

const resolveOperation = (operation: OperationDescriptor) => MockPayloadGenerator.generate(operation, {
  AttackPatternsMatrix: () => ({
    attackPatternsOfPhases: [{
      kill_chain_id: 'phase-execution',
      kill_chain_name: 'mitre-attack',
      phase_name: 'execution',
      x_opencti_order: 1,
      attackPatterns: [
        technique(USED_ID, 'Used technique', 'T1059'),
        technique('attack-pattern--other', 'Other technique', 'T1204'),
      ],
    }],
  }),
  AttackPatternConnection: () => ({ edges: [{ node: { id: USED_ID, name: 'Used technique' } }] }),
});

// The page around the container: it loads the entity query, then hands its queryRef down.
const Page = ({ view }: { view: string }) => {
  const queryRef = useQueryLoading<StixDomainObjectAttackPatternsKillChainQuery>(
    stixDomainObjectAttackPatternsKillChainQuery,
    PAGINATION,
  );
  if (!queryRef) return null;
  return (
    <Suspense fallback={<span>loading</span>}>
      <StixDomainObjectAttackPatternsKillChainContainer
        helpers={helpers}
        queryRef={queryRef}
        queryPaginationOptions={PAGINATION}
        stixDomainObjectId="intrusion-set--test"
        view={view}
        disableExport
        availableFilterKeys={[]}
        storageKey="test-attack-patterns"
        entityType="Intrusion-Set"
      />
    </Suspense>
  );
};

// Answers every operation the page sends, most recent first, until none is pending, and records each one by name.
const renderPage = async (view: string) => {
  const sent: string[] = [];
  const relayEnv = createMockEnvironment();
  render(<ProvidersWrapper relayEnv={relayEnv} userContext={userContext}><Page view={view} /></ProvidersWrapper>);
  const answerPending = async () => {
    // Bounded, so a page that keeps loading fails the test instead of hanging it.
    for (let round = 0; round < 10 && relayEnv.mock.getAllOperations().length > 0; round += 1) {
      sent.push(relayEnv.mock.getMostRecentOperation().request.node.params.name);
      await act(async () => relayEnv.mock.resolveMostRecentOperation(resolveOperation));
    }
  };
  await answerPending();
  return { relayEnv, sent, answerPending };
};

describe('StixDomainObjectAttackPatternsKillChainContainer', () => {
  it('sends the matrix query once in the matrix view', async () => {
    const { sent, answerPending } = await renderPage('matrix');
    expect(await screen.findByText('Used technique')).toBeInTheDocument();
    expect(screen.getByText('Other technique')).toBeInTheDocument();
    // A load started by a nested component after the first answers is counted too.
    await answerPending();
    expect(sent.filter((name) => name === ENTITY_QUERY)).toHaveLength(1);
    expect(sent.filter((name) => name === MATRIX_QUERY)).toHaveLength(1);
  });
});
