import { describe, it, expect, vi, beforeEach } from 'vitest';
import { Field, Form, Formik } from 'formik';
import * as Yup from 'yup';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import testRender from '../../../../utils/tests/test-render';
import CoverageInformationField from './CoverageInformationField';
import { CoverageInformation } from '@components/analyses/security_coverages/SecurityCoverage-types';

const mocks = vi.hoisted(() => ({ commit: vi.fn() }));

vi.mock('../../../../utils/hooks/useApiMutation', () => ({ default: () => [mocks.commit, false] }));
// The vocabulary field loads its options from the API, it is not under test here:
// a plain input stands for it, and picking a name is typing it.
vi.mock('@components/common/form/OpenVocabField', () => ({
  default: ({ name, onChange }: { name: string; onChange: (name: string, value: string) => void }) => (
    <input aria-label={name} onChange={(event) => onChange(name, event.target.value)} />
  ),
}));

// Same rules as the relationship edition form (StixCoreRelationshipEditionOverview)
const coverageSchema = Yup.object().shape({
  coverage_information: Yup.array().of(
    Yup.object().shape({
      coverage_name: Yup.string().required(),
      coverage_score: Yup.number().required().min(0).max(100),
    }),
  ),
});

const wait = (ms: number) => new Promise((resolve) => {
  setTimeout(resolve, ms);
});

const renderEditionField = (coverage: CoverageInformation[]) => testRender(
  <Formik initialValues={{ coverage_information: coverage }} validationSchema={coverageSchema} onSubmit={vi.fn()}>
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

  describe('when a score is typed in an edited relationship', () => {
    const expectSentScores = (coverage: CoverageInformation[]) => expect(mocks.commit).toHaveBeenCalledWith({
      variables: {
        id: 'relationship-id',
        input: [{ key: 'coverage_information', value: coverage, operation: 'replace' }],
      },
    });

    it('does not send the partial values while typing', async () => {
      renderEditionField([{ coverage_name: 'Detection', coverage_score: 80 }]);
      const scoreInput = screen.getByDisplayValue('80');

      fireEvent.focus(scoreInput);
      fireEvent.change(scoreInput, { target: { value: '5' } });
      fireEvent.change(scoreInput, { target: { value: '58' } });
      await wait(300);

      expect(mocks.commit).not.toHaveBeenCalled();
    });

    it('sends the complete score once the field is left', async () => {
      renderEditionField([{ coverage_name: 'Detection', coverage_score: 80 }]);
      const scoreInput = screen.getByDisplayValue('80');

      fireEvent.focus(scoreInput);
      fireEvent.change(scoreInput, { target: { value: '5' } });
      fireEvent.change(scoreInput, { target: { value: '58' } });
      fireEvent.blur(scoreInput);

      await waitFor(() => expect(mocks.commit).toHaveBeenCalledTimes(1));
      expectSentScores([{ coverage_name: 'Detection', coverage_score: 58 }]);
    });

    it('sends the complete score on Enter', async () => {
      renderEditionField([{ coverage_name: 'Detection', coverage_score: 80 }]);
      const scoreInput = screen.getByDisplayValue('80');

      fireEvent.focus(scoreInput);
      fireEvent.change(scoreInput, { target: { value: '58' } });
      fireEvent.keyDown(scoreInput, { key: 'Enter' });

      await waitFor(() => expect(mocks.commit).toHaveBeenCalledTimes(1));
      expectSentScores([{ coverage_name: 'Detection', coverage_score: 58 }]);
    });

    it('does not send a score out of the 0-100 range', async () => {
      renderEditionField([{ coverage_name: 'Detection', coverage_score: 80 }]);
      const scoreInput = screen.getByDisplayValue('80');

      fireEvent.focus(scoreInput);
      fireEvent.change(scoreInput, { target: { value: '105' } });
      fireEvent.blur(scoreInput);

      await waitFor(() => expect(screen.getByDisplayValue('105')).toBeInTheDocument());
      await wait(100);
      expect(mocks.commit).not.toHaveBeenCalled();
    });

    it('sends the scores once a name is picked for a complete row', async () => {
      renderEditionField([{ coverage_name: 'Detection', coverage_score: 80 }]);

      fireEvent.change(screen.getByLabelText('coverage_information.0.coverage_name'), { target: { value: 'Prevention' } });

      await waitFor(() => expect(mocks.commit).toHaveBeenCalledTimes(1));
      expectSentScores([{ coverage_name: 'Prevention', coverage_score: 80 }]);
    });
  });
});
