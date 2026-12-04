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
import { Box, Stack } from '@mui/material';
import { Form, Formik, FormikErrors, FormikHelpers } from 'formik';
import React, { useState } from 'react';
import * as Yup from 'yup';
import { useFormatter } from '../../../../components/i18n';
import type { FilterGroup } from '../../../../utils/filters/filtersHelpers-types';
import { isFilterGroupNotEmpty, normalizeFilterGroupForBackend } from '../../../../utils/filters/filtersUtils';
import { emptyPirCriterionFormData, findDeeperPirCondition, hasDynamicRegardingOfWithCondition, PirCreationFormData, PirFormType } from './pir-form-utils';
import PirCreationFormCriteria from './PirCreationFormCriteria';
import PirCreationFormGeneralSettings from './PirCreationFormGeneralSettings';
import PirCreationFormStepper from './PirCreationFormStepper';
import PirTypeChoice from './PirTypeChoice';

type PirCreationStep = 'type' | 'general' | 'criteria';

// The steps of each type of PIR: a threat landscape PIR has its targets in its general settings.
const PIR_STEPS: Record<PirFormType, PirCreationStep[]> = {
  THREAT_LANDSCAPE: ['type', 'general'],
  THREAT_CUSTOM: ['type', 'general', 'criteria'],
};

const STEP_LABELS: Record<PirCreationStep, string> = {
  type: 'Type',
  general: 'General settings',
  criteria: 'Criteria',
};

/**
 * The fields a step holds, checked before leaving it.
 *
 * @param step The step.
 * @param pirType The type of the PIR created.
 * @returns The names of the fields of the step.
 */
const stepFields = (step: PirCreationStep, pirType: PirFormType): (keyof PirCreationFormData)[] => {
  if (step === 'general') {
    return pirType === 'THREAT_LANDSCAPE'
      ? ['name', 'description', 'pir_rescan_days', 'sectors', 'locations', 'confidence']
      : ['name', 'description', 'pir_rescan_days', 'subject_types'];
  }
  if (step === 'criteria') {
    return ['confidence', 'criteria'];
  }
  return ['pir_type'];
};

interface PirCreationFormProps {
  onCancel: () => void;
  onSubmit: (data: PirCreationFormData, helpers: FormikHelpers<PirCreationFormData>) => void;
}

/**
 * Form creating a PIR, step by step: its type, its general settings (the targets of a threat landscape PIR
 * included), then the minimum confidence and the criteria of a custom PIR. The errors of a step show once the user
 * tried to leave it.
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
  // The user tried to leave the current step with errors: they show, and follow the changes.
  const [showErrors, setShowErrors] = useState(false);

  /**
   * Opens a step, its errors hidden until the user tries to leave it.
   *
   * @param index The step to open.
   */
  const goToStep = (index: number) => {
    setShowErrors(false);
    setStep(index);
  };

  const criteriaValidation = Yup.array().of(Yup.object().shape({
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
  })).min(1, t_i18n('At least one criterion is required'));

  const atLeastOneTarget = t_i18n('At least 1 location or 1 sector is required');
  const validation = Yup.object().shape({
    pir_type: Yup.string().oneOf(['THREAT_LANDSCAPE', 'THREAT_CUSTOM']).required(t_i18n('This field is required')),
    name: Yup.string().trim().required(t_i18n('This field is required')),
    description: Yup.string().nullable(),
    pir_rescan_days: Yup.number().nullable().required(t_i18n('This field is required')),
    confidence: Yup.number().integer().required(t_i18n('This field is required')),
    subject_types: Yup.array().when('pir_type', {
      is: 'THREAT_CUSTOM',
      then: (schema) => schema.of(Yup.string()).min(1, t_i18n('This field is required')),
      otherwise: (schema) => schema.notRequired(),
    }),
    // A threat landscape PIR targets at least one location or sector.
    locations: Yup.array().when(['pir_type', 'sectors'], {
      is: (pirType: PirFormType, sectors: unknown[]) => pirType === 'THREAT_LANDSCAPE' && (sectors?.length ?? 0) === 0,
      then: (schema) => schema.min(1, atLeastOneTarget),
      otherwise: (schema) => schema.notRequired(),
    }),
    sectors: Yup.array().when(['pir_type', 'locations'], {
      is: (pirType: PirFormType, locations: unknown[]) => pirType === 'THREAT_LANDSCAPE' && (locations?.length ?? 0) === 0,
      then: (schema) => schema.min(1, atLeastOneTarget),
      otherwise: (schema) => schema.notRequired(),
    }),
    criteria: Yup.array().when('pir_type', {
      is: 'THREAT_CUSTOM',
      then: () => criteriaValidation,
      otherwise: (schema) => schema.notRequired(),
    }),
  }, [['sectors', 'locations']]);

  const initialValues: PirCreationFormData = {
    pir_type: 'THREAT_LANDSCAPE',
    name: '',
    description: '',
    pir_rescan_days: 30,
    confidence: 60,
    subject_types: [],
    sectors: [],
    locations: [],
    criteria: [emptyPirCriterionFormData()],
    items: [],
  };

  return (
    <Formik<PirCreationFormData>
      validationSchema={validation}
      initialValues={initialValues}
      onSubmit={onSubmit}
      // Errors show once the user tried to leave the step, then follow the changes.
      validateOnBlur={false}
      validateOnChange={showErrors}
    >
      {({ values, isSubmitting, validateForm, setTouched, setFieldValue, submitForm }) => {
        const steps = PIR_STEPS[values.pir_type];
        const currentStep = steps[step];
        const isLastStep = step === steps.length - 1;

        /**
         * Shows the errors of the current step, and tells if it has any.
         *
         * @param errors The errors of the form.
         * @returns True when the step can be left.
         */
        const checkStep = (errors: FormikErrors<PirCreationFormData>) => {
          const fields = stepFields(currentStep, values.pir_type);
          if (fields.some((field) => errors[field])) {
            setShowErrors(true);
            setTouched(Object.fromEntries(fields.map((field) => [field, true])), false);
            return false;
          }
          return true;
        };

        const next = async () => {
          if (!checkStep(await validateForm())) {
            return;
          }
          if (currentStep === 'general' && values.pir_type === 'THREAT_CUSTOM') {
            // A criterion without subject types flags the types of the PIR.
            await setFieldValue('criteria', values.criteria.map((criterion) => (criterion.subject_types.length > 0
              ? criterion
              : { ...criterion, subject_types: values.subject_types })), false);
          }
          goToStep(step + 1);
        };

        // Submitting touches every field (the nested ones of the criteria included) and submits only a valid form.
        const create = () => {
          setShowErrors(true);
          submitForm();
        };

        return (
          // Escape closes a select or picker of the steps, never the drawer with the steps done: their popups are
          // portals, whose key events still bubble here through React.
          <Box
            onKeyDown={(event) => {
              if (event.key === 'Escape') event.stopPropagation();
            }}
          >
            <Stack sx={{ gap: 2 }}>
              <PirCreationFormStepper
                steps={steps.map((key) => t_i18n(STEP_LABELS[key]))}
                step={step}
                onClickStep={goToStep}
              />

              <Form>
                {currentStep === 'type' && <PirTypeChoice />}
                {currentStep === 'general' && <PirCreationFormGeneralSettings pirType={values.pir_type} />}
                {currentStep === 'criteria' && <PirCreationFormCriteria />}
              </Form>
            </Stack>

            <Box sx={{ display: 'flex', justifyContent: 'flex-end', gap: 1, mt: 3 }}>
              <Button variant="secondary" onClick={onCancel}>
                {t_i18n('Cancel')}
              </Button>
              {step > 0 && (
                <Button variant="secondary" onClick={() => goToStep(step - 1)}>
                  {t_i18n('Back')}
                </Button>
              )}
              {isLastStep
                ? (
                    <Button onClick={create} disabled={isSubmitting}>
                      {t_i18n('Create')}
                    </Button>
                  )
                : (
                    <Button onClick={next}>
                      {t_i18n('Next')}
                    </Button>
                  )}
            </Box>
          </Box>
        );
      }}
    </Formik>
  );
};

export default PirCreationForm;
