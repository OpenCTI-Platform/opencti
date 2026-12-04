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
import { Field, useField, useFormikContext } from 'formik';
import { Box, FormHelperText } from '@mui/material';
import { DeleteOutlined } from '@mui/icons-material';
import { IconButton } from '@filigran/design-system';
import FilterIconButton from '../../../../components/FilterIconButton';
import SelectFieldFds, { SelectItem } from '../../../../components/fields/SelectFieldFds';
import { useFormatter } from '../../../../components/i18n';
import { getStixFiltersDisplayedKeys, useAvailableFilterKeysForEntityTypes } from '../../../../utils/filters/filtersUtils';
import useFiltersState from '../../../../utils/filters/useFiltersState';
import Filters from '../../common/lists/Filters';
import { PirCreationFormData, PirRuleFormData } from './pir-form-utils';

export const RELATIONSHIP_TYPES = ['stix-core-relationship', 'stix-sighting-relationship'];
const CONTAINER_TYPES = ['Container'];
const DEFAULT_ENTITY_TYPES = ['Stix-Core-Object'];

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
  onRemove?: () => void;
}

/**
 * One rule of an item of the criteria step: its kind, its subject side for a relationship rule, and its filter group.
 * The filter group lives in a filters state and is copied into Formik on every change,
 * so the form only holds plain data.
 *
 * @param props.name Formik path of the rule, e.g. `items.0.rules.1`.
 * @param props.subjectTypes The flagged entity types of the PIR, used for the keys of an entity rule.
 * @param props.showErrors The user tried to leave the step: the error of the filters shows.
 * @param props.onRemove Removes the rule, the remove button is hidden when not given.
 */
const PirRuleField = ({
  name,
  subjectTypes,
  showErrors,
  onRemove,
}: PirRuleFieldProps) => {
  const { t_i18n } = useFormatter();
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

  /**
   * Keeps the rule consistent with its new kind: only a relationship rule has a subject side,
   * and the filters of the previous kind are dropped since their keys may not apply anymore.
   *
   * @param _ Name of the kind field.
   * @param kind New kind of the rule.
   */
  const onChangeKind = (_: string, kind: string) => {
    setFieldValue(
      `${name}.subject_side`,
      kind === 'relationship'
        ? 'from'
        : undefined,
    );
    helpers.handleClearAllFilters();
  };

  return (
    <Box
      sx={{
        display: 'flex',
        flexDirection: 'column',
        gap: 1,
      }}
    >
      <Box
        sx={{
          display: 'flex',
          alignItems: 'flex-end',
          gap: 2,
        }}
      >
        <Field
          component={SelectFieldFds}
          name={`${name}.kind`}
          label={t_i18n('Kind')}
          required
          containerstyle={{ flex: 1 }}
          fullWidth
          onChange={onChangeKind}
        >
          <SelectItem value="entity">{t_i18n('Entity')}</SelectItem>
          <SelectItem value="relationship">{t_i18n('Relationship')}</SelectItem>
          <SelectItem value="container">{t_i18n('Container')}</SelectItem>
        </Field>

        {rule.kind === 'relationship' && (
          <Field
            component={SelectFieldFds}
            name={`${name}.subject_side`}
            label={t_i18n('Subject side')}
            required
            containerstyle={{ flex: 1 }}
            fullWidth
          >
            <SelectItem value="from">{t_i18n('Source')}</SelectItem>
            <SelectItem value="to">{t_i18n('Target')}</SelectItem>
          </Field>
        )}

        {onRemove && (
          <IconButton
            variant="default"
            priority="tertiary"
            aria-label={t_i18n('Remove rule')}
            onClick={onRemove}
            icon={<DeleteOutlined fontSize="small" />}
          />
        )}
      </Box>

      <Filters
        helpers={helpers}
        availableFilterKeys={availableFilterKeys}
        searchContext={searchContext}
      />
      <FilterIconButton
        filters={filters}
        helpers={helpers}
        availableFilterKeys={getStixFiltersDisplayedKeys(availableFilterKeys, filters)}
        entityTypes={entityTypes}
        searchContext={searchContext}
        redirection
      />
      {showErrors && typeof filtersMeta.error === 'string' && (
        <FormHelperText error>
          {filtersMeta.error}
        </FormHelperText>
      )}
    </Box>
  );
};

export default PirRuleField;
