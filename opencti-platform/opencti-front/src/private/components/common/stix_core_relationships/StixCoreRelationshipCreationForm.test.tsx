import { describe, it, expect, vi } from 'vitest';
import { screen } from '@testing-library/react';
import * as Yup from 'yup';
import { FormikConfig, FormikValues } from 'formik';
import testRender, { createMockUserContext } from '../../../../utils/tests/test-render';
import StixCoreRelationshipCreationForm from './StixCoreRelationshipCreationForm';

// Avoid the entitySettings context dependency, not relevant for these tests.
vi.mock('../../../../utils/hooks/useDefaultValues', () => ({
  __esModule: true,
  default: (_id: string, initialValues: unknown) => initialValues,
}));
vi.mock('../../../../utils/hooks/useEntitySettings', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../../utils/hooks/useEntitySettings')>();
  return {
    ...actual,
    useSchemaCreationValidation: (_id: string, shape: Yup.ObjectShape) => Yup.object().shape(shape),
  };
});

// Custom fields are tested separately: use the plain Formik, without the query of the custom field definitions.
vi.mock('../custom_fields/CustomFieldsFormik', async (importOriginal) => {
  const { Formik } = await import('formik');
  return {
    ...await importOriginal<typeof import('../custom_fields/CustomFieldsFormik')>(),
    default: ({ entityType: _entityType, enabled: _enabled, ...props }: FormikConfig<FormikValues> & { entityType?: string; enabled?: boolean }) => <Formik {...props} />,
  };
});
vi.mock('../custom_fields/CustomFieldValuesCreation', () => ({
  __esModule: true,
  default: () => null,
}));

describe('Component: StixCoreRelationshipCreationForm', () => {
  const userContext = createMockUserContext({
    entitySettings: { edges: [] },
  });

  const fromEntities = [{ id: 'from-id', entity_type: 'Security-Coverage-Result', name: 'My coverage result' }];

  const renderForm = (props: { toEntities: unknown[] | undefined; toEntityType?: string; isCoverage?: boolean }) => {
    testRender(
      <StixCoreRelationshipCreationForm
        fromEntities={fromEntities}
        relationshipTypes={['has-covered']}
        onSubmit={vi.fn()}
        handleClose={vi.fn()}
        handleReverseRelation={undefined}
        handleResetSelection={undefined}
        defaultConfidence={undefined}
        defaultStartTime={undefined}
        defaultStopTime={undefined}
        defaultCreatedBy={undefined}
        defaultMarkingDefinitions={undefined}
        {...props}
      />,
      { userContext },
    );
  };

  it('should display the given entity type when "to" entities are not provided', () => {
    renderForm({ toEntities: undefined, toEntityType: 'Vulnerability' });

    expect(screen.getByText('Multiple entities selected')).toBeInTheDocument();
    expect(screen.getByText('Vulnerability')).toBeInTheDocument();
  });

  it('should fallback on a generic entity type when "to" entities are empty and no type is given', () => {
    renderForm({ toEntities: [] });

    expect(screen.getByText('Multiple entities selected')).toBeInTheDocument();
    expect(screen.getByText('Entity and observable')).toBeInTheDocument();
  });

  it('should display the "to" entity when a single one is provided', () => {
    renderForm({
      toEntities: [{ id: 'to-id', entity_type: 'Vulnerability', name: 'CVE-2024-0001' }],
      toEntityType: 'Attack-Pattern',
    });

    expect(screen.getByText('CVE-2024-0001')).toBeInTheDocument();
    expect(screen.getByText('Vulnerability')).toBeInTheDocument();
    expect(screen.queryByText('Multiple entities selected')).not.toBeInTheDocument();
  });

  it('should date the start and stop times with the design system date picker', () => {
    renderForm({ toEntities: [] });

    expect(screen.getByRole('textbox', { name: 'Start time' })).toBeInTheDocument();
    expect(screen.getByRole('textbox', { name: 'Stop time' })).toBeInTheDocument();
  });

  it('should propose a last result date, filled with the current date, for a coverage (#20949)', () => {
    renderForm({ toEntities: [], isCoverage: true });

    expect(screen.getByRole('textbox', { name: 'Last result' })).not.toHaveValue('');
  });

  it('should not propose a last result date outside a coverage', () => {
    renderForm({ toEntities: [] });

    expect(screen.queryByRole('textbox', { name: 'Last result' })).not.toBeInTheDocument();
  });
});
