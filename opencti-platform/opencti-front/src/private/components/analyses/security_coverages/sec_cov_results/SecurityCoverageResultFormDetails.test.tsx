import { describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import testRender, { createMockUserContext } from '../../../../../utils/tests/test-render';
import SecurityCoverageResultFormDetails from './SecurityCoverageResultFormDetails';

// Only the date fields are tested here: the other fields, which load their own data, are tested separately.
vi.mock('../../../common/form/CoverageInformationField', () => ({ __esModule: true, default: () => null }));
vi.mock('../../../common/form/CreatedByField', () => ({ __esModule: true, default: () => null }));
vi.mock('../../../common/form/ObjectLabelField', () => ({ __esModule: true, default: () => null }));
vi.mock('../../../common/form/ObjectMarkingField', () => ({ __esModule: true, default: () => null }));
vi.mock('../../../common/form/ConfidenceField', () => ({ __esModule: true, default: () => null }));
vi.mock('../../../../../components/SimpleMarkdownField', () => ({ __esModule: true, default: () => null }));

describe('Component: SecurityCoverageResultFormDetails', () => {
  const userContext = createMockUserContext({ entitySettings: { edges: [] } });

  const renderForm = () => testRender(
    <SecurityCoverageResultFormDetails onSubmit={vi.fn()} onNext={vi.fn()} onCancel={vi.fn()} />,
    { userContext },
  );

  it('should propose a last result date, filled with the current date, for a new result (#20949)', async () => {
    renderForm();

    expect(await screen.findByRole('textbox', { name: 'Last result' })).not.toHaveValue('');
  });

  it('should date the validity with the design system date picker', async () => {
    renderForm();

    expect(await screen.findByRole('textbox', { name: 'Valid from' })).toHaveValue('');
    expect(screen.getByRole('textbox', { name: 'Valid to' })).toHaveValue('');
  });
});
