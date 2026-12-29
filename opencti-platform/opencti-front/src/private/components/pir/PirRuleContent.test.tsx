import React from 'react';
import { screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import testRender from '../../../utils/tests/test-render';
import { FilterGroup } from '../../../utils/filters/filtersHelpers-types';
import PirRuleContent from './PirRuleContent';

// The chips resolve their values on the server: only what they are given is checked here.
vi.mock('../../../components/FilterIconButton', () => ({
  default: ({ filters }: { filters: { mode: string; filters: { key: string }[] } }) => (
    <span>{`chips: ${filters.filters.map((filter) => filter.key).join(` ${filters.mode} `)}`}</span>
  ),
}));

/** A filter of a rule, its values do not matter here. */
const filter = (key: string, values: unknown[] = ['x']) => ({
  key,
  values,
  operator: 'eq',
  mode: 'or',
});

/** A filter group of a rule. */
const group = (
  filters: ReturnType<typeof filter>[],
  mode = 'and',
  filterGroups: FilterGroup[] = [],
): FilterGroup => ({
  mode,
  filters,
  filterGroups,
});

/** Renders the content of a relationship rule. */
const renderContent = (filters: FilterGroup) => testRender(
  <PirRuleContent
    filters={filters}
    entityTypes={['stix-core-relationship']}
  />,
);

describe('Component: PirRuleContent', () => {
  it('shows plain filters on a single line of chips', () => {
    renderContent(group([filter('entity_type'), filter('toId')]));

    expect(screen.getByText('chips: entity_type and toId')).toBeInTheDocument();
    expect(screen.queryByText('and')).not.toBeInTheDocument();
  });

  it('shows what each filter group holds, and how the groups are joined', () => {
    renderContent(group([], 'or', [
      group([filter('toId')]),
      group([filter('fromId'), filter('confidence')], 'or'),
    ]));

    expect(screen.getByText('chips: toId')).toBeInTheDocument();
    expect(screen.getByText('chips: fromId or confidence')).toBeInTheDocument();
    expect(screen.getByText('or')).toBeInTheDocument();
  });

  it('shows the filters of a dynamic filter under its name', () => {
    renderContent(group([
      filter('entity_type'),
      filter('dynamicTo', [group([filter('killChainPhases')])]),
    ]));

    expect(screen.getByText('chips: entity_type')).toBeInTheDocument();
    expect(screen.getByText('and')).toBeInTheDocument();
    expect(screen.getByText('Dynamic to')).toBeInTheDocument();
    expect(screen.getByText('chips: killChainPhases')).toBeInTheDocument();
  });

  it('says when a dynamic filter excludes what it reads', () => {
    renderContent(group([
      { ...filter('dynamicFrom', [group([filter('name')])]), operator: 'not_eq' },
    ]));

    expect(screen.getByText('Dynamic from (Not equals)')).toBeInTheDocument();
  });

  it('shows a dynamic filter held by a group, and a group held by a dynamic filter', () => {
    renderContent(group([], 'and', [
      group([
        filter('dynamicFrom', [
          group([], 'or', [group([filter('x_opencti_product')])]),
        ]),
      ]),
    ]));

    expect(screen.getByText('Dynamic from')).toBeInTheDocument();
    expect(screen.getByText('chips: x_opencti_product')).toBeInTheDocument();
  });
});
