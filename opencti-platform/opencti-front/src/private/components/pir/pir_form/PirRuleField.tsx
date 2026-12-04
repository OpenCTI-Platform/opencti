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

import React, { useEffect } from 'react';
import { useField, useFormikContext } from 'formik';
import { Box } from '@mui/material';
import { Text } from '@filigran/design-system';
import FilterIconButton from '../../../../components/FilterIconButton';
import { getStixFiltersDisplayedKeys, useAvailableFilterKeysForEntityTypes } from '../../../../utils/filters/filtersUtils';
import useFiltersState from '../../../../utils/filters/useFiltersState';
import Filters from '../../common/lists/Filters';
import { PirCreationFormData, PirRuleFormData } from './pir-form-utils';

export const RELATIONSHIP_TYPES = ['stix-core-relationship', 'stix-sighting-relationship'];
const CONTAINER_TYPES = ['Container'];
const DEFAULT_ENTITY_TYPES = ['Stix-Core-Object'];
// How deep the filter groups of a rule nest: one level of groups under the filters of the rule.
const PIR_MAX_FILTER_GROUP_DEPTH = 1;

/**
 * Gives the entity types whose filter keys a rule can use: the subject types for an entity rule,
 * the relationship types (so dynamicFrom / dynamicTo are offered) for a relationship rule,
 * and the containers for a container rule.
 *
 * @param kind Kind of the rule.
 * @param subjectTypes The flagged entity types of the PIR.
 * @returns The entity types of the rule's filters.
 */
export const ruleFilterEntityTypes = (
  kind: PirRuleFormData['kind'],
  subjectTypes: string[],
): string[] => {
  if (kind === 'relationship') return RELATIONSHIP_TYPES;
  if (kind === 'container') return CONTAINER_TYPES;
  return subjectTypes.length > 0
    ? subjectTypes
    : DEFAULT_ENTITY_TYPES;
};

interface PirRuleFieldProps {
  name: string;
  subjectTypes: string[];
  showErrors: boolean;
}

/**
 * One rule of an item of the criteria step: its filter group, with the standard filters of the platform. A rule is an
 * entity rule: one holding only an "In regards of" filter is saved as the relationship rule it maps to. A relationship
 * or container rule saved through the API keeps its kind and the filter keys of that kind.
 * The filter group lives in a filters state and is copied into Formik on every change,
 * so the form only holds plain data.
 *
 * @param props.name Formik path of the rule, e.g. `items.0.rules.1`.
 * @param props.subjectTypes The flagged entity types of the PIR, used for the keys of an entity rule.
 * @param props.showErrors The user tried to leave the step: the error of the filters shows.
 */
const PirRuleField = ({
  name,
  subjectTypes,
  showErrors,
}: PirRuleFieldProps) => {
  const { setFieldValue } = useFormikContext<PirCreationFormData>();
  const [{ value: rule }] = useField<PirRuleFormData>(name);
  const [, filtersMeta] = useField(`${name}.filters`);

  const [filters, helpers] = useFiltersState(rule.filters);

  useEffect(() => {
    setFieldValue(`${name}.filters`, filters);
  }, [filters]);

  const entityTypes = ruleFilterEntityTypes(rule.kind, subjectTypes);
  const availableFilterKeys = useAvailableFilterKeysForEntityTypes(entityTypes);
  const searchContext = { entityTypes };

  return (
    <Box
      sx={{
        display: 'flex',
        flexDirection: 'column',
        gap: 1,
      }}
    >
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
        <Filters
          helpers={helpers}
          availableFilterKeys={availableFilterKeys}
          searchContext={searchContext}
        />
      </Box>
      <FilterIconButton
        filters={filters}
        helpers={helpers}
        availableFilterKeys={getStixFiltersDisplayedKeys(availableFilterKeys, filters)}
        entityTypes={entityTypes}
        searchContext={searchContext}
        maxGroupDepth={PIR_MAX_FILTER_GROUP_DEPTH}
        redirection
      />
      {showErrors && typeof filtersMeta.error === 'string' && (
        <Text as="p" variant="content-caption">
          <Box component="span" sx={{ color: 'error.main' }}>{filtersMeta.error}</Box>
        </Text>
      )}
    </Box>
  );
};

export default PirRuleField;
