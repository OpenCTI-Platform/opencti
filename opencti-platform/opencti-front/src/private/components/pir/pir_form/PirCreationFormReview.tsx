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
import { useFormikContext } from 'formik';
import { Text } from '@filigran/design-system';
import { useFormatter } from '../../../../components/i18n';
import PirCriteriaList from '../PirCriteriaList';
import { PirCreationFormData } from './pir-form-utils';

/**
 * The last step of a custom PIR: its minimum confidence and its criteria, read only, before creating it.
 */
const PirCreationFormReview = () => {
  const { t_i18n } = useFormatter();
  const { values } = useFormikContext<PirCreationFormData>();
  const criteria = values.criteria.map((criterion) => ({
    ...criterion,
    entityTypesToFlag: values.entity_types_to_flag,
  }));

  return (
    <div className="mt-5">
      <div className="flex items-center gap-2 mb-5">
        <Text variant="content-compact" className="text-default-secondary">
          {t_i18n('Minimum confidence of the relationship')}
        </Text>
        <Text variant="content-base-bold">
          {values.confidence}
        </Text>
      </div>
      <PirCriteriaList criteria={criteria} />
    </div>
  );
};

export default PirCreationFormReview;
