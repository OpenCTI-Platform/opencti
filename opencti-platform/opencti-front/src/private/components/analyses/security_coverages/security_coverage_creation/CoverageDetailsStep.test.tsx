import { describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import { Form, Formik } from 'formik';
import testRender, { createMockUserContext } from '../../../../../utils/tests/test-render';
import CoverageDetailsStep from './CoverageDetailsStep';

// Only the date field is tested here: the other fields, which load their own data, are tested separately.
vi.mock('@components/common/custom_fields/CustomFieldValuesCreation', () => ({ __esModule: true, default: () => null }));
vi.mock('src/components/fields/markdownField/MarkdownField', () => ({ __esModule: true, default: () => null }));
vi.mock('src/components/fields/PeriodicityField', () => ({ __esModule: true, default: () => null }));
vi.mock('../../../common/form/CoverageInformationField', () => ({ __esModule: true, default: () => null }));
vi.mock('src/private/components/common/form/CreatedByField', () => ({ __esModule: true, default: () => null }));
vi.mock('src/private/components/common/form/ObjectLabelField', () => ({ __esModule: true, default: () => null }));
vi.mock('src/private/components/common/form/ObjectMarkingField', () => ({ __esModule: true, default: () => null }));
vi.mock('src/private/components/common/form/ConfidenceField', () => ({ __esModule: true, default: () => null }));
vi.mock('src/private/components/common/form/OpenVocabField', () => ({ __esModule: true, default: () => null }));
import { SecurityCoverageFormValues, SecurityCoverageMode } from './SecurityCoverageCreation-types';

const values: SecurityCoverageFormValues = {
  name: 'Coverage',
  description: '',
  external_uri: '',
  auto_enrichment_disable: true,
  confidence: 100,
  objectMarking: [],
  objectLabel: [],
  coverage_information: [],
  coverage_last_result: new Date(2026, 11, 17, 9, 0),
  type_affinity: 'ENDPOINT',
  platforms_affinity: [],
};

describe('Component: CoverageDetailsStep', () => {
  const userContext = createMockUserContext({ entitySettings: { edges: [] } });

  const renderStep = (mode: SecurityCoverageMode) => testRender(
    <Formik initialValues={values} onSubmit={vi.fn()}>
      <Form>
        <CoverageDetailsStep
          values={values}
          mode={mode}
          setFieldValue={vi.fn()}
          onClose={vi.fn()}
          isSubmitting={false}
          registerMarkdownImagesController={vi.fn()}
        />
      </Form>
    </Formik>,
    { userContext },
  );

  it('should propose the last result date of the result of a manual coverage (#20949)', async () => {
    renderStep(SecurityCoverageMode.MANUAL);

    expect(await screen.findByRole('textbox', { name: 'Last result' })).not.toHaveValue('');
  });

  it('should not propose a last result date for an automated coverage', () => {
    renderStep(SecurityCoverageMode.AUTO);

    expect(screen.queryByRole('textbox', { name: 'Last result' })).not.toBeInTheDocument();
  });
});
