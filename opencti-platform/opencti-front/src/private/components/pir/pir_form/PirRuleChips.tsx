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

import React from 'react';
import { useLazyLoadQuery } from 'react-relay';
import { Chip } from '@filigran/design-system';
import { Box } from '@mui/material';
import { useFormatter } from '../../../../components/i18n';
import FilterIconButton from '../../../../components/FilterIconButton';
import { filterValuesContentQuery } from '../../../../components/FilterValuesContent';
import { FilterValuesContentQuery } from '../../../../components/__generated__/FilterValuesContentQuery.graphql';
import type { Filter, FilterGroup } from '../../../../utils/filters/filtersHelpers-types';
import { entityTypesFilters, normalizeFilterGroupForBackend, useBuildFilterKeysMapFromEntityType } from '../../../../utils/filters/filtersUtils';
import type { PirRuleFormData } from './pir-form-utils';
import { filterSummary } from './pir-items';
import { ruleFilterEntityTypes } from './PirRuleField';

// The most values a chip names, the others are counted.
const MAX_CHIP_VALUES = 2;

/**
 * Writes the values of a chip: the first ones, then how many more ("ransomware, locker… +1").
 *
 * @param values The labels of the values.
 * @returns The text.
 */
const chipValues = (values: string[]): string => {
  const shown = values.slice(0, MAX_CHIP_VALUES).join(', ');
  return values.length > MAX_CHIP_VALUES ? `${shown}… +${values.length - MAX_CHIP_VALUES}` : shown;
};

/**
 * Capitalizes the first letter of a label ("targets" → "Targets").
 *
 * @param label The label.
 * @returns The label.
 */
const capitalize = (label: string) => (label ? `${label.charAt(0).toUpperCase()}${label.slice(1)}` : label);

interface PirRuleChipsProps {
  rules: readonly PirRuleFormData[];
  subjectTypes: string[];
}

/**
 * The filters of rules, read-only, one chip per filter: "Malware type: ransomware, wiper", an "In regards of" filter
 * by its relationship ("Targets: Financial services"), a nested group by its first filter. A rule of another kind
 * (relationship or container rule saved through the API) shows the standard filter chips.
 *
 * @param props.rules The rules.
 * @param props.subjectTypes The flagged entity types of the PIR, whose filter keys the entity rules use.
 */
const PirRuleChips = ({ rules, subjectTypes }: PirRuleChipsProps) => {
  const { t_i18n } = useFormatter();
  const entityTypes = ruleFilterEntityTypes('entity', subjectTypes);
  const filterKeysMap = useBuildFilterKeysMapFromEntityType(entityTypes);
  const entityRules = rules.filter((rule) => rule.kind === 'entity');
  const filters = entityRules.flatMap((rule) => rule.filters?.filters ?? []);
  const { filtersRepresentatives } = useLazyLoadQuery<FilterValuesContentQuery>(
    filterValuesContentQuery,
    { filters: normalizeFilterGroupForBackend({ mode: 'and', filters, filterGroups: entityRules.flatMap((rule) => rule.filters?.filterGroups ?? []) }) },
    { fetchPolicy: filters.length > 0 ? 'store-or-network' : 'store-only' },
  );
  const representatives = new Map((filtersRepresentatives ?? []).map((representative) => [representative.representativeId, representative.value]));

  const labels = {
    key: (key: string) => t_i18n(filterKeysMap.get(key)?.label ?? key),
    value: (key: string, value: string) => {
      if (key === 'relationship_type') return t_i18n(`relationship_${value}`);
      if (entityTypesFilters.includes(key)) return t_i18n(`entity_${value}`);
      const type = filterKeysMap.get(key)?.type;
      if (type === 'enum' || type === 'boolean') return t_i18n(value);
      return representatives.get(value) ?? value;
    },
  };

  /**
   * The text of the chip of a filter.
   *
   * @param filter The filter.
   * @returns The text.
   */
  const filterLabel = (filter: Filter): string => {
    if (filter.key === 'regardingOf') {
      const subValues = (key: string) => (filter.values as { key: string; values: string[] }[])
        .filter((sub) => sub?.key === key)
        .flatMap((sub) => sub.values ?? []);
      const relationship = subValues('relationship_type').map((value) => labels.value('relationship_type', value)).join(', ');
      const ends = subValues('id').map((value) => labels.value('id', value));
      const key = capitalize(relationship) || labels.key(filter.key);
      return ends.length > 0 ? `${key}: ${chipValues(ends)}` : key;
    }
    const values = (filter.values ?? [])
      .filter((value): value is string => typeof value === 'string')
      .map((value) => labels.value(filter.key, value));
    return values.length > 0 ? `${labels.key(filter.key)}: ${chipValues(values)}` : labels.key(filter.key);
  };

  return (
    <Box sx={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 1 }}>
      {rules.map((rule, ruleIndex) => {
        if (rule.kind !== 'entity') {
          return (
            <FilterIconButton
              key={ruleIndex}
              filters={rule.filters}
              entityTypes={ruleFilterEntityTypes(rule.kind, subjectTypes)}
            />
          );
        }
        return (
          <React.Fragment key={ruleIndex}>
            {(rule.filters?.filters ?? []).map((filter, index) => (
              <Chip key={filter.id ?? index} label={filterLabel(filter)} />
            ))}
            {(rule.filters?.filterGroups ?? []).map((group: FilterGroup, index) => (
              <Chip key={group.id ?? `group-${index}`} label={filterSummary(group, labels)} />
            ))}
          </React.Fragment>
        );
      })}
    </Box>
  );
};

export default PirRuleChips;
