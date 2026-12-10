import { describe, it, expect, vi, beforeEach } from 'vitest';
import { Field, Form, Formik } from 'formik';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import testRender from '../../../../utils/tests/test-render';
import CoverageInformationField from './CoverageInformationField';
import { CoverageInformation } from '@components/analyses/security_coverages/SecurityCoverage-types';

const mocks = vi.hoisted(() => ({ commit: vi.fn() }));

vi.mock('../../../../utils/hooks/useApiMutation', () => ({ default: () => [mocks.commit, false] }));
// The vocabulary field loads its options from the API, it is not under test here.
vi.mock('@components/common/form/OpenVocabField', () => ({
  default: ({ name }: { name: string }) => <Field name={name} />,
}));

const renderEditionField = (coverage: CoverageInformation[]) => testRender(
  <Formik initialValues={{ coverage_information: coverage }} onSubmit={vi.fn()}>
    <Form>
      <Field component={CoverageInformationField} name="coverage_information" id="relationship-id" />
    </Form>
  </Formik>,
);

describe('Component: CoverageInformationField', () => {
  beforeEach(() => {
    mocks.commit.mockReset();
  });

  it('removes the last score of an edited relationship', async () => {
    renderEditionField([{ coverage_name: 'Detection', coverage_score: 80 }]);

    const deleteButton = screen.getByLabelText('Delete');
    expect(deleteButton).toBeEnabled();
    fireEvent.click(deleteButton);

    await waitFor(() => expect(mocks.commit).toHaveBeenCalledTimes(1));
    expect(mocks.commit).toHaveBeenCalledWith({
      variables: {
        id: 'relationship-id',
        input: [{ key: 'coverage_information', value: [], operation: 'replace' }],
      },
    });
  });

  it('sends the remaining score when one of two scores is removed', async () => {
    renderEditionField([
      { coverage_name: 'Detection', coverage_score: 80 },
      { coverage_name: 'Prevention', coverage_score: 40 },
    ]);

    fireEvent.click(screen.getAllByLabelText('Delete')[0]);

    await waitFor(() => expect(mocks.commit).toHaveBeenCalledTimes(1));
    expect(mocks.commit).toHaveBeenCalledWith({
      variables: {
        id: 'relationship-id',
        input: [{ key: 'coverage_information', value: [{ coverage_name: 'Prevention', coverage_score: 40 }], operation: 'replace' }],
      },
    });
  });

  it('does not mark the scores as required by default', () => {
    renderEditionField([]);

    expect(screen.getByText('Coverage Information')).not.toHaveTextContent('*');
  });

  it('marks the scores as required when asked to', () => {
    testRender(
      <Formik initialValues={{ coverage_information: [] }} onSubmit={vi.fn()}>
        <Form>
          <Field component={CoverageInformationField} name="coverage_information" required />
        </Form>
      </Formik>,
    );

    expect(screen.getByText('Coverage Information')).toHaveTextContent('*');
  });

  it('displays the remaining score after the first one is removed', async () => {
    renderEditionField([
      { coverage_name: 'Detection', coverage_score: 80 },
      { coverage_name: 'Prevention', coverage_score: 40 },
    ]);

    fireEvent.click(screen.getAllByLabelText('Delete')[0]);

    await waitFor(() => expect(screen.getAllByLabelText('Delete')).toHaveLength(1));
    expect(screen.getByDisplayValue('40')).toBeInTheDocument();
    expect(screen.queryByDisplayValue('80')).not.toBeInTheDocument();
  });
});
