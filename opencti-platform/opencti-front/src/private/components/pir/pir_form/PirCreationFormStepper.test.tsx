import React from 'react';
import { screen } from '@testing-library/react';
import { Formik } from 'formik';
import { describe, expect, it } from 'vitest';
import testRender from '../../../../utils/tests/test-render';
import PirCreationFormStepper from './PirCreationFormStepper';
import { PirType } from './pir-form-utils';

/** Renders the stepper on its first step for the given PIR type. */
const renderStepper = (type?: PirType) => {
  testRender(
    <Formik
      initialValues={{}}
      onSubmit={() => {}}
    >
      <PirCreationFormStepper
        step={0}
        accessibleSteps={[0]}
        onClickStep={() => {}}
        type={type}
      />
    </Formik>,
  );
};

/** Labels of the steps currently displayed, without their numbers. */
const stepLabels = () => screen.getAllByRole('tab').map((button) => button.textContent?.replace(/^\d+/, ''));

describe('Component: PirCreationFormStepper', () => {
  it('only shows the type step until a type is chosen', () => {
    renderStepper();

    expect(stepLabels()).toEqual(['PIR Type']);
  });

  it('shows the steps of a threat landscape PIR', () => {
    renderStepper('THREAT_LANDSCAPE');

    expect(stepLabels()).toEqual(['PIR Type', 'General settings', 'Entities selection']);
  });

  it('shows the steps of a custom PIR', () => {
    renderStepper('THREAT_CUSTOM');

    expect(stepLabels()).toEqual(['PIR Type', 'General settings', 'Criteria', 'Review']);
  });
});
