import React from 'react';
import { screen } from '@testing-library/react';
import { Formik } from 'formik';
import { describe, expect, it } from 'vitest';
import testRender from '../../../../utils/tests/test-render';
import PirCreationFormRecap from './PirCreationFormRecap';
import { PirCreationFormData } from './pir-form-utils';

const values: PirCreationFormData = {
  pir_type: 'THREAT_CUSTOM',
  name: 'Ransomware',
  description: '',
  pir_rescan_days: 0,
  confidence: 60,
  locations: [],
  sectors: [],
  entity_types_to_flag: ['Malware', 'Report'],
  criteria: [
    { id: 'criterion-1', name: 'First', mode: 'and', rules: [] },
    { id: 'criterion-2', name: 'Second', mode: 'or', rules: [] },
  ],
};

/** Renders the recap shown on the given step. */
const renderRecap = (activeStep: number) => {
  testRender(
    <Formik<PirCreationFormData>
      initialValues={values}
      onSubmit={() => {}}
    >
      <PirCreationFormRecap activeStep={activeStep} />
    </Formik>,
  );
};

describe('Component: PirCreationFormRecap', () => {
  it('only recaps the choices made in the previous steps', () => {
    renderRecap(1);

    expect(screen.getByText('Custom PIR')).toBeInTheDocument();
    expect(screen.getByText('Chosen in step 1')).toBeInTheDocument();
    expect(screen.queryByText('Flagged types')).not.toBeInTheDocument();
  });

  it('adds the flagged types once their step is passed', () => {
    renderRecap(2);

    expect(screen.getByText('Flagged types')).toBeInTheDocument();
    expect(screen.getByText('Malware, Report')).toBeInTheDocument();
    expect(screen.getByText('Chosen in step 2')).toBeInTheDocument();
  });

  it('adds the number of criteria once their step is passed', () => {
    renderRecap(3);

    expect(screen.getByText('Criteria')).toBeInTheDocument();
    expect(screen.getByText('2')).toBeInTheDocument();
    expect(screen.getByText('Chosen in step 3')).toBeInTheDocument();
  });
});
