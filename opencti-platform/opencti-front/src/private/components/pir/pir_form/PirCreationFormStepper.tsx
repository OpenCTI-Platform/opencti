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

import { Step, StepButton, Stepper } from '@mui/material';
import { useFormatter } from '../../../../components/i18n';
import { PirType } from './pir-form-utils';
import PirCreationFormRecap from './PirCreationFormRecap';

interface PirCreationFormStepperProps {
  step: number;
  accessibleSteps: number[];
  onClickStep: (step: number) => void;
  type?: PirType;
}

const PirCreationFormStepper = ({
  step,
  accessibleSteps,
  onClickStep,
  type,
}: PirCreationFormStepperProps) => {
  const { t_i18n } = useFormatter();

  const steps: Record<PirType | 'none', string[]> = {
    none: [t_i18n('PIR Type')],
    THREAT_LANDSCAPE: [
      t_i18n('PIR Type'),
      t_i18n('General settings'),
      t_i18n('Entities selection'),
    ],
    THREAT_CUSTOM: [
      t_i18n('PIR Type'),
      t_i18n('General settings'),
      t_i18n('Criteria'),
      t_i18n('Review'),
    ],
  };

  return (
    <>
      <Stepper nonLinear activeStep={step} sx={{mb: step === 0 ? 0 : 2}}>
        {steps[type ?? 'none'].map((step, i) => (
          <Step key={step} disabled={!accessibleSteps.includes(i)}>
            <StepButton color="inherit" onClick={() => onClickStep(i)}>
              {step}
            </StepButton>
          </Step>
        ))}
      </Stepper>

      {step > 0 && <PirCreationFormRecap activeStep={step} />}
    </>
  );
};

export default PirCreationFormStepper;
