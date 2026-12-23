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
import { v4 as uuid } from 'uuid';
import AddOutlined from '@mui/icons-material/AddOutlined';
import { Separator, Text } from '@filigran/design-system';
import Button from '@common/button/Button';
import { useFormatter } from '../../../../../components/i18n';
import PirCriterionCard, { newPirRule } from './PirCriterionCard';
import { PirCreationFormData } from '../pir-form-utils';

/**
 * The criteria step of a custom PIR: an entity is flagged when it matches any criterion of the list.
 */
const PirCreationFormCustomCriteria = () => {
  const { t_i18n } = useFormatter();
  const { values, setFieldValue } = useFormikContext<PirCreationFormData>();
  const { criteria } = values;

  /** Appends a criterion without name, with one empty rule. */
  const addCriterion = () => {
    setFieldValue('criteria', [...criteria, { id: uuid(), name: '', mode: 'and', rules: [newPirRule()] }]);
  };

  /** Removes a criterion from the list. */
  const removeCriterion = (id: string) => {
    setFieldValue('criteria', criteria.filter((criterion) => criterion.id !== id));
  };

  return (
    <div className="flex flex-col gap-3 mt-5">
      <Text variant="content-compact" className="text-default-secondary">
        {t_i18n('Entities are flagged when they match any criterion: criteria are joined with OR.')}
      </Text>

      {criteria.map((criterion, index) => (
        <Fragment key={criterion.id}>
          {index > 0 && (
            <div className="flex items-center gap-3">
              <Separator className="flex-1" />
              <Text variant="content-compact" className="text-default-secondary">
                {t_i18n('or')}
              </Text>
              <Separator className="flex-1" />
            </div>
          )}
          <PirCriterionCard
            criterion={criterion}
            index={index}
            onRemove={() => removeCriterion(criterion.id)}
          />
        </Fragment>
      ))}

      <div>
        <Button
          variant="secondary"
          startIcon={<AddOutlined fontSize="small" />}
          onClick={addCriterion}
        >
          {t_i18n('Add criterion')}
        </Button>
      </div>
    </div>
  );
};

export default PirCreationFormCustomCriteria;
