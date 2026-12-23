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
import { v4 as uuid } from 'uuid';
import { Field, useFormikContext } from 'formik';
import { Paper, Separator, Text } from '@filigran/design-system';
import Button from '@common/button/Button';
import TextField from '../../../../../components/TextField';
import SelectFieldFds, { SelectItem } from '../../../../../components/fields/SelectFieldFds';
import { useFormatter } from '../../../../../components/i18n';
import { emptyFilterGroup } from '../../../../../utils/filters/filtersUtils';
import PirRuleFilters from './PirRuleFilters';
import { PirCreationFormData, PirCustomCriterionFormData, PirCustomRuleFormData } from '../pir-form-utils';

/** A rule without condition, on the flagged entity. */
export const newPirRule = (): PirCustomRuleFormData => ({
  id: uuid(),
  kind: 'entity',
  relationship_side: 'from',
  filters: emptyFilterGroup,
});

interface PirCriterionCardProps {
  criterion: PirCustomCriterionFormData;
  index: number;
  onRemove: () => void;
}

/**
 * One criterion of a custom PIR: its name, and the rules the flagged entities must match, all of them or any of them.
 */
const PirCriterionCard = ({
  criterion,
  index,
  onRemove,
}: PirCriterionCardProps) => {
  const { t_i18n } = useFormatter();
  const { setFieldValue } = useFormikContext<PirCreationFormData>();
  const { rules } = criterion;

  /** Appends an empty rule to the criterion. */
  const addRule = () => {
    setFieldValue(`criteria.${index}.rules`, [...rules, newPirRule()]);
  };

  /** Removes a rule from the criterion. */
  const removeRule = (id: string) => {
    setFieldValue(`criteria.${index}.rules`, rules.filter((rule) => rule.id !== id));
  };

  return (
    <Paper padding={16}>
      <div className="mb-3">
        <div className="flex items-start gap-3">
          <div className="flex-1">
            <Field
              component={TextField}
              name={`criteria.${index}.name`}
              label={t_i18n('Criterion name')}
              variant="outlined"
              required
              fullWidth
            />
          </div>
          <div style={{ marginTop: 2 }}>
            <Field
              component={SelectFieldFds}
              name={`criteria.${index}.mode`}
              label={t_i18n('Rules operator')}
              className="w-40"
              fullWidth
            >
              <SelectItem value="and">{t_i18n('and')}</SelectItem>
              <SelectItem value="or">{t_i18n('or')}</SelectItem>
            </Field>
          </div>
        </div>
      </div>
      <Paper
        elevation={2}
        padding={16}
      >
        <div className="flex flex-col gap-3">
          <Text variant="content-compact" className="text-default-secondary">
            {t_i18n('Criterion rules')}
          </Text>

          {rules.map((rule, ruleIndex) => (
            <Fragment key={rule.id}>
              {ruleIndex > 0 && (
                <div className="flex items-center gap-3">
                  <Separator className="flex-1" />
                  <Text variant="content-compact" className="text-default-secondary">
                    {t_i18n(criterion.mode)}
                  </Text>
                  <Separator className="flex-1" />
                </div>
              )}
              <PirRuleFilters
                rule={rule}
                name={`criteria.${index}.rules.${ruleIndex}`}
                onRemove={rules.length > 1 ? () => removeRule(rule.id) : undefined}
              />
            </Fragment>
          ))}

          <div>
            <Button
              variant="tertiary"
              size="small"
              onClick={addRule}
            >
              {t_i18n('Add a new rule to the criterion')}
            </Button>
          </div>
        </div>
      </Paper>

      <div className="flex justify-end mt-3">
        <Button
          variant="secondary"
          intent="destructive"
          size="small"
          onClick={onRemove}
        >
          {t_i18n('Delete criterion')}
        </Button>
      </div>
    </Paper>
  );
};

export default PirCriterionCard;
