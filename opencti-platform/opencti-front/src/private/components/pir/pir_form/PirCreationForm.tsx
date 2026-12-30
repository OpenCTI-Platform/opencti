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
import { useFormatter } from '../../../../components/i18n';
import { PirCreationFormData } from './pir-form-utils';
import pirCreationValidation from './pir-form-validation';
import PirCreationFormCustomCriteria from './pir_form_criteria/PirCreationFormCustomCriteria';
import PirCreationFormTargetsCriteria from './pir_form_criteria/PirCreationFormTargetsCriteria';
import PirCreationFormGeneralSettings from './PirCreationFormGeneralSettings';
import PirCreationFormStepper from './PirCreationFormStepper';
import PirCreationFormType from './PirCreationFormType';
import PirCreationFormReview from './PirCreationFormReview';
import { Stack } from '@mui/material';

interface PirCreationFormProps {
  submitting: boolean;
  onSubmit: (data: PirCreationFormData) => void;
}

/**
 * Body of the PIR creation drawer: a form in steps, type, general settings then
 * criteria, followed by a review for a custom PIR.
 */
const PirCreationForm = ({
  submitting,
  onSubmit,
}: PirCreationFormProps) => {
  const { t_i18n } = useFormatter();
  const [step, setStep] = useState(0);

  const validation = pirCreationValidation(t_i18n);

  const initialValues: PirCreationFormData = {
    pir_type: undefined,
    name: '',
    description: '',
    pir_rescan_days: 30,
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
          && (values.pir_type !== 'THREAT_CUSTOM' || (values.entity_types_to_flag.length > 0 && !errors.entity_types_to_flag && !errors.confidence));

        // A custom PIR ends with a review of its criteria.
        const lastStep = values.pir_type === 'THREAT_CUSTOM' ? 3 : 2;
        const isStepValid = (step === 0 && step0Valid) || (step === 1 && step1Valid) || (step >= 2 && isValid);

        const accessibleSteps = [0];
        if (step0Valid) accessibleSteps.push(1);
        if (step1Valid) accessibleSteps.push(2);
        if (step1Valid && isValid) accessibleSteps.push(3);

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
              {step === 2 && (values.pir_type === 'THREAT_CUSTOM'
                ? <PirCreationFormCustomCriteria />
                : <PirCreationFormTargetsCriteria />
              )}
              {step === 3 && <PirCreationFormReview />}

              <Stack direction="row" spacing={2} sx={{justifyContent: 'end', mt: 2}}>
                <DrawerClose asChild>
                  <Button variant="secondary">
                    {t_i18n('Cancel')}
                  </Button>
                </DrawerClose>
                {step !== lastStep && (
                  <Button
                    onClick={() => setStep(step + 1)}
                    disabled={!isStepValid}
                  >
                    {t_i18n('Next')}
                  </Button>
                )}
                {step === lastStep && (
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
