import { describe, it, expect, vi } from 'vitest';
import testRender, { createMockUserContext } from '../../../../utils/tests/test-render';
import { StixCoreRelationshipEditionOverviewComponent } from './StixCoreRelationshipEditionOverview';
import { screen } from '@testing-library/react';
import { StixCoreRelationshipEditionOverview_stixCoreRelationship$data } from './__generated__/StixCoreRelationshipEditionOverview_stixCoreRelationship.graphql';

vi.mock('../../../../utils/hooks/useFormEditor', () => ({
  default: () => ({
    fieldPatch: vi.fn(),
    changeFocus: vi.fn(),
    changeField: vi.fn(),
    changeKillChainPhases: vi.fn(),
    changeCreated: vi.fn(),
    changeMarking: vi.fn(),
  }),
}));

describe('Component: StixCoreRelationshipEditionOverviewComponent', () => {
  const userContext = createMockUserContext({
    entitySettings: { edges: [] },
  });

  const relationship = (relationshipType: string, coverageLastResult: string | null = null) => {
    return {
      relationship_type: relationshipType,
      coverage_information: [],
      coverage_last_result: coverageLastResult,
      editContext: [],
    } as unknown as StixCoreRelationshipEditionOverview_stixCoreRelationship$data;
  };

  it('should display Coverage Information if isCoverage is true and relationship is not has-covered', () => {
    testRender(
      <StixCoreRelationshipEditionOverviewComponent
        isCoverage={true}
        stixCoreRelationship={relationship('targets')}
        handleClose={vi.fn()}
        noStoreUpdate
      />,
      { userContext },
    );

    const coverageEdition = screen.queryByText('Coverage Information');
    expect(coverageEdition).toBeInTheDocument();
  });

  it('should display Coverage Information if isCoverage is false and relationship is has-covered', () => {
    testRender(
      <StixCoreRelationshipEditionOverviewComponent
        isCoverage={false}
        stixCoreRelationship={relationship('has-covered')}
        handleClose={vi.fn()}
        noStoreUpdate
      />,
      { userContext },
    );

    const coverageEdition = screen.queryByText('Coverage Information');
    expect(coverageEdition).toBeInTheDocument();
  });

  it('should not display Coverage Information if isCoverage is false and relationship is not has-covered', () => {
    testRender(
      <StixCoreRelationshipEditionOverviewComponent
        isCoverage={false}
        stixCoreRelationship={relationship('targets')}
        handleClose={vi.fn()}
        noStoreUpdate
      />,
      { userContext },
    );

    const coverageEdition = screen.queryByText('Coverage Information');
    expect(coverageEdition).not.toBeInTheDocument();
  });

  it('should edit the start and stop times with the design system date picker', () => {
    testRender(
      <StixCoreRelationshipEditionOverviewComponent
        stixCoreRelationship={relationship('targets')}
        handleClose={vi.fn()}
        noStoreUpdate
      />,
      { userContext },
    );

    expect(screen.getByRole('textbox', { name: 'Start time' })).toBeInTheDocument();
    expect(screen.getByRole('textbox', { name: 'Stop time' })).toBeInTheDocument();
  });

  it('should edit the last result date of a has-covered relationship (#20949)', () => {
    testRender(
      <StixCoreRelationshipEditionOverviewComponent
        stixCoreRelationship={relationship('has-covered', new Date(2026, 10, 15, 14, 30).toISOString())}
        handleClose={vi.fn()}
        noStoreUpdate
      />,
      { userContext },
    );

    expect(screen.getByRole('textbox', { name: 'Last result' })).toHaveValue('2026-11-15 02:30 PM');
  });

  it('should not propose a last result date for another relationship', () => {
    testRender(
      <StixCoreRelationshipEditionOverviewComponent
        stixCoreRelationship={relationship('targets')}
        handleClose={vi.fn()}
        noStoreUpdate
      />,
      { userContext },
    );

    expect(screen.queryByRole('textbox', { name: 'Last result' })).not.toBeInTheDocument();
  });
});
