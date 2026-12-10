import React, { FunctionComponent } from 'react';
import { PreloadedQuery } from 'react-relay';
import { TargetEntity } from '@components/common/stix_core_relationships/StixCoreRelationshipCreationFromEntity';
import {
  StixDomainObjectAttackPatternsKillChainContainer_data$data,
} from '@components/common/stix_domain_objects/__generated__/StixDomainObjectAttackPatternsKillChainContainer_data.graphql';
import { AttackPatternsMatrixQuery } from '@components/techniques/attack_patterns/attack_patterns_matrix/__generated__/AttackPatternsMatrixQuery.graphql';
import AttackPatternsMatrix from '../../techniques/attack_patterns/attack_patterns_matrix/AttackPatternsMatrix';
import type { TechniqueUsage } from '../../workspaces/investigations/matrix/matrixTypes';

interface StixDomainObjectAttackPatternsKillChainMatrixProps {
  searchTerm: string;
  data: StixDomainObjectAttackPatternsKillChainContainer_data$data;
  handleAdd: (entity: TargetEntity) => void;
  selectedKillChain: string;
  entityType: string;
  attackPatternIdsToOverlap?: string[];
  isModeOnlyActive: boolean;
  expandAll?: boolean;
  // The matrix query the page already loaded: without it, the matrix loads the same query again.
  queryRef: PreloadedQuery<AttackPatternsMatrixQuery>;
  procedureUsage?: Map<string, TechniqueUsage>;
}
const StixDomainObjectAttackPatternsKillChainMatrix: FunctionComponent<StixDomainObjectAttackPatternsKillChainMatrixProps> = (
  {
    searchTerm,
    data,
    handleAdd,
    selectedKillChain,
    entityType,
    attackPatternIdsToOverlap,
    isModeOnlyActive,
    expandAll,
    queryRef,
    procedureUsage,
  },
) => {
  const attackPatterns = (data.attackPatterns?.edges ?? []).map((n) => n.node);
  return (
    <AttackPatternsMatrix
      attackPatterns={attackPatterns}
      searchTerm={searchTerm}
      entityType={entityType}
      handleAdd={handleAdd}
      selectedKillChain={selectedKillChain}
      attackPatternIdsToOverlap={attackPatternIdsToOverlap}
      isModeOnlyActive={isModeOnlyActive}
      expandAll={expandAll}
      queryRef={queryRef}
      procedureUsage={procedureUsage}
    />
  );
};

export default StixDomainObjectAttackPatternsKillChainMatrix;
