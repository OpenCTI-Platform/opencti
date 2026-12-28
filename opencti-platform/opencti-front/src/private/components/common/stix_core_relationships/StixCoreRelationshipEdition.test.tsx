import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import testRender from '../../../../utils/tests/test-render';
import StixCoreRelationshipEdition from './StixCoreRelationshipEdition';

const operationNames = (relayEnv: ReturnType<typeof testRender>['relayEnv']) => relayEnv.mock
  .getAllOperations()
  .map((operation) => operation.request.node.params.name);

describe('StixCoreRelationshipEdition', () => {
  const drawer = (open: boolean) => (
    <StixCoreRelationshipEdition
      stixCoreRelationshipId="relationship-id"
      open={open}
      handleClose={vi.fn()}
      noStoreUpdate
    />
  );

  it('does not query the relationship while the drawer stays closed', () => {
    const { relayEnv } = testRender(drawer(false));

    expect(relayEnv.mock.getAllOperations()).toHaveLength(0);
  });

  it('queries the relationship when the drawer opens', () => {
    const { relayEnv, rerender } = testRender(drawer(false));
    rerender(drawer(true));

    expect(operationNames(relayEnv)).toEqual(['StixCoreRelationshipEditionContextQuery']);
  });

  it('queries the relationship when the drawer is open from the start', () => {
    const { relayEnv } = testRender(drawer(true));

    expect(operationNames(relayEnv)).toEqual(['StixCoreRelationshipEditionContextQuery']);
  });
});
