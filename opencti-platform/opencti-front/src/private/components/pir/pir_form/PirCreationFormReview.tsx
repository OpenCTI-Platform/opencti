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
import { useFormikContext } from 'formik';
import { Paper, Text } from '@filigran/design-system';
import FilterIconButton from '../../../../components/FilterIconButton';
import { useFormatter } from '../../../../components/i18n';
import { PirCreationFormData, PirCustomRuleFormData } from './pir-form-utils';
import { getPirRuleEntityTypes } from './pir-rule-targets';

/**
 * The last step of a custom PIR: its criteria, read only, before creating it.
 */
const PirCreationFormReview = () => {
  const { t_i18n } = useFormatter();
  const { values } = useFormikContext<PirCreationFormData>();

  /** What a rule applies to, not said for the flagged entity itself. */
  const ruleTarget = (rule: PirCustomRuleFormData) => {
    if (rule.kind === 'entity') {
      return null;
    }
    if (rule.kind === 'container') {
      return t_i18n('Its containers');
    }
    const side = rule.relationship_side === 'from'
      ? t_i18n('Source of the relationship')
      : t_i18n('Target of the relationship');

    return `${t_i18n('Its relationships')} (${side})`;
  };

  return (
    <div className="flex flex-col gap-3 mt-5">
      <Text variant="content-compact" className="text-default-secondary">
        {t_i18n('Entities are flagged when they match any criterion: criteria are joined with OR.')}
      </Text>

      {values.criteria.map((criterion) => (
        <Paper
          key={criterion.id}
          padding={16}
        >
          <div className="flex items-baseline gap-3 mb-2">
            <Text variant="content-base-bold">{criterion.name}</Text>
            {criterion.rules.length > 1 && (
              <Text variant="content-compact" className="text-default-secondary">
                {criterion.mode === 'and'
                  ? t_i18n('All of these rules must match')
                  : t_i18n('Any of these rules must match')}
              </Text>
            )}
          </div>

          <div className="flex flex-col items-start gap-2">
            {criterion.rules.map((rule, index) => (
              <Fragment key={rule.id}>
                {index > 0 && (
                  <Text variant="content-compact" className="text-default-secondary">
                    {t_i18n(criterion.mode)}
                  </Text>
                )}
                <div className="flex flex-col items-start gap-1">
                  {ruleTarget(rule) && (
                    <Text variant="content-compact" className="text-default-secondary">
                      {ruleTarget(rule)}
                    </Text>
                  )}
                  <FilterIconButton
                    filters={rule.filters}
                    entityTypes={getPirRuleEntityTypes(rule.kind, values.entity_types_to_flag)}
                  />
                </div>
              </Fragment>
            ))}
          </div>
        </Paper>
      ))}
    </div>
  );
};

export default PirCreationFormReview;
