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

import Button from '@common/button/Button';
import { DialogActions, Stack } from '@mui/material';
import { Form, Formik } from 'formik';
import React, { useState } from 'react';
import * as Yup from 'yup';
import { useFormatter } from '../../../../components/i18n';
import type { FilterGroup } from '../../../../utils/filters/filtersHelpers-types';
import { isFilterGroupNotEmpty, normalizeFilterGroupForBackend } from '../../../../utils/filters/filtersUtils';
import { emptyPirCriterionFormData, findDeeperPirCondition, hasDynamicRegardingOfWithCondition, PirCreationFormData } from './pir-form-utils';
import PirCreationFormCriteria from './PirCreationFormCriteria';
import PirCreationFormGeneralSettings from './PirCreationFormGeneralSettings';
import PirCreationFormStepper from './PirCreationFormStepper';

interface PirCreationFormProps {
  onCancel: () => void;
  onSubmit: (data: PirCreationFormData) => void;
}

/**
 * Two-step form creating a PIR: the general settings, then the minimum confidence and the criteria.
 *
 * @param props.onCancel Closes the form without creating anything.
 * @param props.onSubmit Receives the plain form data, criteria and rule filters included.
 */
const PirCreationForm = ({
  onCancel,
  onSubmit,
}: PirCreationFormProps) => {
  const { t_i18n } = useFormatter();
  const [step, setStep] = useState(0);

  const validation = Yup.object().shape({
    name: Yup.string().trim().required(t_i18n('This field is required')),
    description: Yup.string().nullable(),
    pir_rescan_days: Yup.number().nullable().required(t_i18n('This field is required')),
    confidence: Yup.number().integer().required(t_i18n('This field is required')),
    criteria: Yup.array().of(Yup.object().shape({
      weight: Yup.number()
        .integer()
        .min(1)
        .required(t_i18n('This field is required')),
      subject_types: Yup.array()
        .of(Yup.string())
        .min(1, t_i18n('This field is required')),
      mode: Yup.string()
        .oneOf(['and', 'or'])
        .required(t_i18n('This field is required')),
      rules: Yup.array().of(Yup.object().shape({
        kind: Yup.string()
          .oneOf(['entity', 'relationship', 'container'])
          .required(t_i18n('This field is required')),
        subject_side: Yup.string().when('kind', {
          is: 'relationship',
          then: (schema) => schema.oneOf(['from', 'to']).required(t_i18n('This field is required')),
          otherwise: (schema) => schema.notRequired(),
        }),
        filters: Yup.mixed<FilterGroup>().test(
          'filters-not-empty',
          t_i18n('At least one filter is required'),
          (filters) => isFilterGroupNotEmpty(filters),
        ).test({
          name: 'filters-not-too-deep',
          /**
           * Refuses, like the API does and in the same order, a rule with a dynamicRegardingOf holding a condition on
           * the related entity, then a rule with a condition more than one step away from the related entity.
           *
           * @param filters The filters of the rule.
           * @returns True when allowed, the translated refusal otherwise.
           */
          test: function testFiltersDepth(filters) {
            // Same input as the one sent to the API: empty filters and groups do not count.
            const inputFilters = normalizeFilterGroupForBackend(filters);
            // Path looks like `criteria[1].rules[0].filters`, the criterion position is 1-based.
            const criterionPosition = Number(/criteria\[(\d+)\]/.exec(this.path)?.[1] ?? 0) + 1;

            if (hasDynamicRegardingOfWithCondition(inputFilters)) {
              return this.createError({
                message: t_i18n('Criterion {n} uses dynamicRegardingOf with a condition on the related entity: use a relationship rule with dynamicFrom or dynamicTo instead.', {
                  values: {
                    n: criterionPosition,
                  },
                }),
              });
            }

            const deeperCondition = findDeeperPirCondition(inputFilters);
            if (!deeperCondition) {
              return true;
            }

            return this.createError({
              message: t_i18n('Criterion {n} uses a condition more than one step away from the related entity ({inner} inside {outer}): the PIR cannot keep it up to date. Use a condition on the related entity or on its own relationships.', {
                values: {
                  n: criterionPosition,
                  inner: deeperCondition.inner,
                  outer: deeperCondition.outer,
                },
              }),
            });
          },
        }),
      })).min(1, t_i18n('At least one rule is required')),
    })).min(1, t_i18n('At least one criterion is required')),
  });

  const initialValues: PirCreationFormData = {
    name: '',
    description: '',
    pir_rescan_days: 30,
    confidence: 60,
    criteria: [emptyPirCriterionFormData()],
  };

  return (
    <Formik<PirCreationFormData>
      validationSchema={validation}
      initialValues={initialValues}
      onSubmit={onSubmit}
    >
      {({ values, errors, isValid, submitForm }) => {
        const step0Valid = (!!values.name && !errors.name)
          && (!errors.description)
          && ((!!values.pir_rescan_days || values.pir_rescan_days === 0) && !errors.pir_rescan_days);

        const isStepValid = (step === 0 && step0Valid) || (step === 1 && isValid);

        const accessibleSteps = [0];
        if (step0Valid) accessibleSteps.push(1);

        return (
          <>
            <Stack sx={{
              gap: 2,
            }}
            >
              <PirCreationFormStepper
                step={step}
                accessibleSteps={accessibleSteps}
                onClickStep={setStep}
              />

              <Form>
                {step === 0 && <PirCreationFormGeneralSettings />}
                {step === 1 && <PirCreationFormCriteria />}
              </Form>
            </Stack>

            <DialogActions>
              <Button variant="secondary" onClick={onCancel}>
                {t_i18n('Cancel')}
              </Button>
              {step !== 1 && (
                <Button
                  onClick={() => setStep(step + 1)}
                  disabled={!isStepValid}
                >
                  {t_i18n('Next')}
                </Button>
              )}
              {step === 1 && (
                <Button
                  onClick={submitForm}
                  disabled={!isStepValid}
                >
                  {t_i18n('Create')}
                </Button>
              )}
            </DialogActions>
          </>
        );
      }}
    </Formik>
  );
};

export default PirCreationForm;
