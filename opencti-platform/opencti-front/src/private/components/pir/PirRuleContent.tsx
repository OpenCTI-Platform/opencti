/*
Copyright (c) 2021-2025 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is
licensed under the OpenCTI Enterprise Edition License (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

https://github.com/OpenCTI-Platform/opencti/blob/master/LICENSE

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
*/

import React, { Fragment } from 'react';
import { Text } from '@filigran/design-system';
import FilterIconButton from '../../../components/FilterIconButton';
import { useFormatter } from '../../../components/i18n';
import GroupModeChip from '../../../components/filters/group/GroupModeChip';
import { FilterGroup } from '../../../utils/filters/filtersHelpers-types';

interface PirRuleContentProps {
  filters: FilterGroup;
  /** The entity types the filters are applied to, they give the labels of the chips. */
  entityTypes: string[];
}

// Filters whose value is itself a filter group, read on one end of the relationship.
const DYNAMIC_KEYS = ['dynamicFrom', 'dynamicTo'];

/**
 * All the filters of a rule, read only and fully unfolded: the chips of the plain filters, then one indented block
 * for each dynamic filter and each filter group. The chips alone only say that those exist, not what they hold.
 */
const PirRuleContent = ({ filters, entityTypes }: PirRuleContentProps) => {
  const { t_i18n } = useFormatter();
  const plainFilters = filters.filters.filter((filter) => !DYNAMIC_KEYS.includes(filter.key));
  const dynamicFilters = filters.filters.filter((filter) => DYNAMIC_KEYS.includes(filter.key));

  /** A filter group held by this one, indented, under the name of the dynamic filter reading it. */
  const nestedBlock = (key: string, group: FilterGroup, groupEntityTypes: string[], label?: string) => (
    <div
      key={key}
      className="flex flex-col items-start gap-1 border-l-2 border-elevation-subtle pl-3"
    >
      {label && (
        <Text variant="content-compact" className="text-default-secondary">
          {label}
        </Text>
      )}
      <PirRuleContent
        filters={group}
        entityTypes={groupEntityTypes}
      />
    </div>
  );

  const blocks = [
    ...(plainFilters.length > 0
      ? [(
          <FilterIconButton
            key="chips"
            filters={{ mode: filters.mode, filters: plainFilters, filterGroups: [] }}
            entityTypes={entityTypes}
          />
        )]
      : []),
    ...dynamicFilters.flatMap((filter, filterIndex) => {
      const name = filter.key === 'dynamicFrom' ? t_i18n('Dynamic from') : t_i18n('Dynamic to');
      const label = filter.operator === 'not_eq' ? `${name} (${t_i18n('Not equals')})` : name;

      // the element read by a dynamic filter can be of any type
      return filter.values.map((group) => nestedBlock(`dynamic-${filterIndex}`, group as FilterGroup, ['Stix-Core-Object'], label));
    }),
    ...filters.filterGroups.map((group, groupIndex) => nestedBlock(`group-${groupIndex}`, group, entityTypes)),
  ];

  return (
    <div className="flex flex-col items-start gap-2">
      {blocks.map((block, index) => (
        <Fragment key={block.key}>
          {/* boxed like between two chips: the and/or between rules is plain text */}
          {index > 0 && <GroupModeChip mode={filters.mode} />}
          {block}
        </Fragment>
      ))}
    </div>
  );
};

export default PirRuleContent;
