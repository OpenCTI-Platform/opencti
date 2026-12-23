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
import { DrawerBody, DrawerClose } from '@filigran/design-system';
import { Form, Formik } from 'formik';
import React, { useState } from 'react';
import * as Yup from 'yup';
import { useFormatter } from '../../../../components/i18n';
import { PirCreationFormData } from './pir-form-utils';
import PirCreationFormTargetsCriteria from './pir_form_criteria/PirCreationFormTargetsCriteria';
import PirCreationFormGeneralSettings from './PirCreationFormGeneralSettings';
import PirCreationFormStepper from './PirCreationFormStepper';
import PirCreationFormType from './PirCreationFormType';
import { Stack } from '@mui/material';

interface PirCreationFormProps {
  submitting: boolean;
  onSubmit: (data: PirCreationFormData) => void;
}

/**
 * Body of the PIR creation drawer: a form in two steps, general settings then
 * criteria, with its buttons in the drawer footer.
 */
const PirCreationForm = ({
  submitting,
  onSubmit,
}: PirCreationFormProps) => {
  const { t_i18n } = useFormatter();
  const [step, setStep] = useState(0);

  const validation = Yup.object().shape({
    pir_type: Yup.string().trim().required(t_i18n('This field is required')),
    name: Yup.string().trim().required(t_i18n('This field is required')),
    description: Yup.string().nullable(),
    pir_rescan_days: Yup.number().nullable().required(t_i18n('This field is required')),
    confidence: Yup.number().integer().required(t_i18n('This field is required')),
    entity_types_to_flag: Yup.array().when('pir_type', {
      is: 'THREAT_CUSTOM',
      then: (schema) => schema.min(1, t_i18n('This field is required')),
      otherwise: (schema) => schema.min(0),
    }),
    locations: Yup.array().when('sectors', {
      is: (sectors: unknown[]) => sectors?.length === 0,
      then: (schema) => schema.min(1, t_i18n('At least 1 location or 1 sector is required')),
      otherwise: (schema) => schema.min(0),
    }),
    sectors: Yup.array().when('locations', {
      is: (locations: unknown[]) => locations?.length === 0,
      then: (schema) => schema.min(1, t_i18n('At least 1 location or 1 sector is required')),
      otherwise: (schema) => schema.min(0),
    }),
  }, [['sectors', 'locations']]);

  const initialValues: PirCreationFormData = {
    pir_type: undefined,
    name: '',
    description: '',
    pir_rescan_days: 0,
    confidence: 60,
    locations: [],
    sectors: [],
    entity_types_to_flag: [],
    criteria: [],
  };

  return (
    <Formik<PirCreationFormData>
      validationSchema={validation}
      initialValues={initialValues}
      onSubmit={onSubmit}
    >
      {({ values, errors, isValid, submitForm }) => {
        const step0Valid = !!values.pir_type;
        const step1Valid = (!!values.name && !errors.name)
          && (!errors.description)
          && ((!!values.pir_rescan_days || values.pir_rescan_days === 0) && !errors.pir_rescan_days)
          && (values.pir_type !== 'THREAT_CUSTOM' || (values.entity_types_to_flag.length > 0 && !errors.entity_types_to_flag));

        const isStepValid = (step === 0 && step0Valid) || (step === 1 && step1Valid) || (step === 2 && isValid);

        const accessibleSteps = [0];
        if (step0Valid) accessibleSteps.push(1);
        if (step1Valid) accessibleSteps.push(2);

        return (
          <DrawerBody asChild>
            <Form>
              <PirCreationFormStepper
                step={step}
                accessibleSteps={accessibleSteps}
                onClickStep={setStep}
                type={values.pir_type}
              />

              {step === 0 && <PirCreationFormType />}
              {step === 1 && <PirCreationFormGeneralSettings />}
              {step === 2 && <PirCreationFormTargetsCriteria />}

              <Stack direction="row" spacing={2} sx={{justifyContent: 'end', mt: 2}}>
                <DrawerClose asChild>
                  <Button variant="secondary">
                    {t_i18n('Cancel')}
                  </Button>
                </DrawerClose>
                {step !== 2 && (
                  <Button
                    onClick={() => setStep(step + 1)}
                    disabled={!isStepValid}
                  >
                    {t_i18n('Next')}
                  </Button>
                )}
                {step === 2 && (
                  <Button
                    onClick={submitForm}
                    disabled={!isStepValid}
                    loading={submitting}
                  >
                    {t_i18n('Create')}
                  </Button>
                )}
              </Stack>
            </Form>
          </DrawerBody>
        );
      }}
    </Formik>
  );
};

export default PirCreationForm;
