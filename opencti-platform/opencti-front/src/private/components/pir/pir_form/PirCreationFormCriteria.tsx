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
import { FieldArray, useField } from 'formik';
import { Box, FormHelperText } from '@mui/material';
import { AddOutlined } from '@mui/icons-material';
import Button from '@common/button/Button';
import ConfidenceField from '@components/common/form/ConfidenceField';
import { useFormatter } from '../../../../components/i18n';
import { fieldSpacingContainerStyle } from '../../../../utils/field';
import { emptyPirCriterionFormData, PirCriterionFormData } from './pir-form-utils';
import PirCriterionField, { useListKeys } from './PirCriterionField';

/**
 * Second step of the PIR creation: the minimum confidence and the list of criteria.
 */
const PirCreationFormCriteria = () => {
  const { t_i18n } = useFormatter();
  const [{ value: criteria }, criteriaMeta] = useField<PirCriterionFormData[]>('criteria');
  const {
    keys: criterionKeys,
    addKey: addCriterionKey,
    removeKey: removeCriterionKey,
  } = useListKeys(criteria.length);

  return (
    <>
      <div style={{ overflow: 'hidden' }}>
        <ConfidenceField
          name="confidence"
          label={t_i18n('Minimum confidence of the relationship')}
          helperText={t_i18n('Pir confidence...')}
        />
      </div>

      <FieldArray
        name="criteria"
        render={(arrayHelpers) => (
          <Box
            sx={{
              display: 'flex',
              flexDirection: 'column',
              gap: 2,
            }}
            style={fieldSpacingContainerStyle}
          >
            {criteria.map((_, index) => (
              <PirCriterionField
                key={criterionKeys[index]}
                index={index}
                onRemove={criteria.length > 1
                  ? () => {
                      removeCriterionKey(index);
                      arrayHelpers.remove(index);
                    }
                  : undefined}
              />
            ))}
            {typeof criteriaMeta.error === 'string' && (
              <FormHelperText error>
                {criteriaMeta.error}
              </FormHelperText>
            )}
            <Box>
              <Button
                variant="secondary"
                size="small"
                startIcon={<AddOutlined fontSize="small" />}
                onClick={() => {
                  addCriterionKey();
                  arrayHelpers.push(emptyPirCriterionFormData());
                }}
              >
                {t_i18n('Add criterion')}
              </Button>
            </Box>
          </Box>
        )}
      />
    </>
  );
};

export default PirCreationFormCriteria;
