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
import { Field, useFormikContext } from 'formik';
import CloseOutlined from '@mui/icons-material/CloseOutlined';
import { IconButton, Text } from '@filigran/design-system';
import SelectFieldFds, { SelectItem } from '../../../../../components/fields/SelectFieldFds';
import FiltersWithIconButton from '../../../../../components/filters/FiltersWithIconButton';
import { useFormatter } from '../../../../../components/i18n';
import useFiltersState from '../../../../../utils/filters/useFiltersState';
import { useAvailableFilterKeysForEntityTypes } from '../../../../../utils/filters/filtersUtils';
import { getPirRuleError, PirCreationFormData, PirCustomRuleFormData } from '../pir-form-utils';
import { getPirRuleEntityTypes } from '../pir-rule-targets';

interface PirRuleFiltersProps {
  rule: PirCustomRuleFormData;
  // Path of the rule in the form.
  name: string;
  /** Absent for the only rule of a criterion, which cannot be removed. */
  onRemove?: () => void;
}

// Keys describing one end of a relationship: they are not offered on the side of the flagged entity.
// "entity_type" is not offered either: the relationship type is picked with "relationship_type".
const END_FILTER_KEYS = {
  from: ['fromId', 'fromTypes', 'dynamicFrom'],
  to: ['toId', 'toTypes', 'dynamicTo'],
};

/**
 * One rule of a criterion: what it applies to, and the filter editor offering the keys of that target.
 */
const PirRuleFilters = ({
  rule,
  name,
  onRemove,
}: PirRuleFiltersProps) => {
  const { t_i18n } = useFormatter();
  const { values, setFieldValue } = useFormikContext<PirCreationFormData>();
  const [filters, helpers] = useFiltersState(rule.filters);
  const entityTypes = getPirRuleEntityTypes(rule.kind, values.entity_types_to_flag);
  const keys = useAvailableFilterKeysForEntityTypes(entityTypes);
  const availableFilterKeys = rule.kind === 'relationship'
    ? keys.filter((key) => key !== 'entity_type' && !END_FILTER_KEYS[rule.relationship_side].includes(key))
    : keys;

  const error = getPirRuleError(filters);

  useEffect(() => {
    setFieldValue(`${name}.filters`, filters);
  }, [filters]);

  return (
    <div className="flex items-start gap-2">
      <div className="flex-1">
        {/* The filters offered depend on both selects: changing one empties the filters. */}
        <div className="flex gap-3 mb-3">
          <Field
            component={SelectFieldFds}
            name={`${name}.kind`}
            label={t_i18n('Rule applies to')}
            className="w-64"
            fullWidth
            onChange={helpers.handleClearAllFilters}
          >
            <SelectItem value="entity">{t_i18n('The flagged entity')}</SelectItem>
            <SelectItem value="relationship">{t_i18n('Its relationships')}</SelectItem>
            <SelectItem value="container">{t_i18n('Its containers')}</SelectItem>
          </Field>
          {rule.kind === 'relationship' && (
            <Field
              component={SelectFieldFds}
              name={`${name}.relationship_side`}
              label={t_i18n('The flagged entity is')}
              className="w-64"
              fullWidth
              onChange={helpers.handleClearAllFilters}
            >
              <SelectItem value="from">{t_i18n('Source of the relationship')}</SelectItem>
              <SelectItem value="to">{t_i18n('Target of the relationship')}</SelectItem>
            </Field>
          )}
        </div>
        {rule.kind === 'relationship' && (
          <Text
            variant="content-compact"
            className="text-default-secondary mb-3 block"
          >
            {t_i18n('A relationship rule needs a relationship type filter.')}
          </Text>
        )}
        <FiltersWithIconButton
          filters={filters}
          helpers={helpers}
          availableFilterKeys={availableFilterKeys}
          availableEntityTypes={entityTypes}
          entityTypes={entityTypes}
          searchContext={{ entityTypes }}
          disableNestedFilterGroup
        />
        {error && (
          <Text
            variant="content-compact"
            className="text-default-secondary mt-2 block"
            role="alert"
          >
            {t_i18n(error)}
          </Text>
        )}
      </div>
      {onRemove && (
        <IconButton
          priority="tertiary"
          size="sm"
          aria-label={t_i18n('Remove rule')}
          icon={<CloseOutlined fontSize="small" />}
          onClick={onRemove}
        />
      )}
    </div>
  );
};

export default PirRuleFilters;
