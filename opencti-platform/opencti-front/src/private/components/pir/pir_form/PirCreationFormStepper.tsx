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
import React from 'react';

interface PirCreationFormStepperProps {
  steps: string[];
  step: number;
  onClickStep: (step: number) => void;
}

/**
 * Steps of the PIR creation form, a step done can be opened again.
 *
 * @param props.steps The translated labels of the steps.
 * @param props.step The current step.
 * @param props.onClickStep Opens a step done.
 */
const PirCreationFormStepper = ({
  steps,
  step,
  onClickStep,
}: PirCreationFormStepperProps) => {
  return (
    <Stepper nonLinear activeStep={step}>
      {steps.map((label, index) => (
        <Step key={label} disabled={index > step} completed={index < step}>
          <StepButton color="inherit" onClick={() => onClickStep(index)}>
            {label}
          </StepButton>
        </Step>
      ))}
    </Stepper>
  );
};

export default PirCreationFormStepper;
