import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import testRender, { createMockUserContext } from '../../../../utils/tests/test-render';
import PirKnowledgeEntities from './PirKnowledgeEntities';

vi.mock('../../../../components/dataGrid/DataTable', () => ({ default: () => null }));
vi.mock('./PirRadialScore', () => ({ default: () => null }));
vi.mock('../../../../utils/hooks/useAppData', () => ({ useComputeLink: () => () => '' }));

describe('Component: PirKnowledgeEntities', () => {
  it('lists every flagged core object, observables included', () => {
    const { relayEnv } = testRender(
      <PirKnowledgeEntities
        pirId="pir-id"
        pirCriteria={[]}
        localStorage={{ viewStorage: {}, helpers: {}, localStorageKey: 'pir', paginationOptions: {} } as never}
        initialValues={{}}
        additionalHeaderButtons={[]}
      />,
      {
        userContext: createMockUserContext({
          platformModuleHelpers: { isRuntimeFieldEnable: () => true },
          schema: { filterKeysSchema: new Map() },
        }),
      },
    );

    const [operation] = relayEnv.mock.getAllOperations();
    expect(operation.request.node.params).toMatchObject({ text: expect.stringContaining('stixCoreObjects(') });
  });
});
