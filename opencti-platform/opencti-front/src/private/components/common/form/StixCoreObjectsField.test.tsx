import { fireEvent, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Formik, useFormikContext } from 'formik';
import { useContext } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import testRender from '../../../../utils/tests/test-render';
import { DeferredCreationContext, useDeferredCreation } from '../../../../utils/hooks/useDeferredCreation';
import { BulkCreationFeedback, CreationFeedbackContext } from '../../../../utils/hooks/useCreationFeedback';
import StixCoreObjectsField from './StixCoreObjectsField';
import searchQuery from './__generated__/StixCoreObjectsFieldSearchQuery.graphql';

vi.mock('../../../../utils/hooks/useAttributes', () => ({
  __esModule: true,
  default: () => ({ stixCoreObjectTypes: ['Attack-Pattern', 'Observed-Data'], stixDomainObjectTypes: ['Attack-Pattern', 'Observed-Data'], stixCyberObservableTypes: [] }),
}));

// A creation form submitted in deferred mode: the creation is captured, then the dialog closes twice,
// as the real forms do (resetForm calls onReset, then onCompleted, both bound to the close of the dialog)
vi.mock('../stix_domain_objects/StixDomainObjectCreation', () => ({
  __esModule: true,
  default: ({ open, handleClose }: { open: boolean; handleClose: () => void }) => {
    const { isDeferredMode, captureInput } = useDeferredCreation();
    const { bulkCreation } = useContext(CreationFeedbackContext);
    if (!open) return null;
    const submit = () => {
      // useApiMutation only captures the creation in deferred mode
      if (isDeferredMode) captureInput({ name: 'New TTP' });
      handleClose();
      handleClose();
    };
    return (
      <>
        <button type="button" onClick={submit}>Submit creation</button>
        <span data-testid="creation-feedback">{bulkCreation ? 'the view' : 'its own'}</span>
      </>
    );
  },
}));

vi.mock('../../observations/stix_cyber_observables/StixCyberObservableCreation', () => ({ __esModule: true, default: () => null }));

// The search of existing objects returns nothing, unless a test sets results
const search = vi.hoisted(() => ({ results: {} as Record<string, unknown> }));
vi.mock('../../../../relay/environment', async (importOriginal) => ({
  ...(await importOriginal<object>()),
  fetchQuery: () => ({ toPromise: () => Promise.resolve(search.results) }),
}));

const Values = () => {
  const { values } = useFormikContext<Record<string, unknown>>();
  return <pre data-testid="values">{JSON.stringify(values)}</pre>;
};

const renderField = (multiple: boolean) => testRender(
  <Formik initialValues={{ ttps: multiple ? [] : '' }} onSubmit={() => {}}>
    <>
      <StixCoreObjectsField name="ttps" types={['Attack-Pattern']} multiple={multiple} deferCreation />
      <Values />
    </>
  </Formik>,
);

// The field inside a creation dialog of a form, which is deferred already
const renderNestedField = () => testRender(
  <DeferredCreationContext.Provider value={{ isDeferredMode: true, captureInput: () => {}, registerPending: () => '', getPending: () => undefined }}>
    <Formik initialValues={{ ttps: [] }} onSubmit={() => {}}>
      <>
        <StixCoreObjectsField name="ttps" types={['Attack-Pattern']} multiple />
        <Values />
      </>
    </Formik>
  </DeferredCreationContext.Provider>,
);

const createInDialog = async () => {
  await userEvent.type(screen.getByRole('combobox'), 'New TTP');
  fireEvent.click(await screen.findByRole('option', { name: /Create/ }));
  fireEvent.click(screen.getByRole('button', { name: 'Submit creation' }));
};

const selection = () => JSON.parse(screen.getByTestId('values').textContent ?? '{}').ttps;

describe('StixCoreObjectsField - deferred creation', () => {
  it.each([true, false])('should keep the object created in the form selected when the dialog closes twice (multiple: %s)', async (multiple) => {
    renderField(multiple);
    // the creation option of the search, which restores the previous selection when the dialog is cancelled
    await createInDialog();
    const selected = [selection()].flat();
    expect(selected).toHaveLength(1);
    expect(selected[0]).toMatchObject({ label: 'New TTP', type: 'Attack-Pattern', isPendingCreation: true });
  });

  it('should defer the creation of a field inside a creation dialog of a form, without the prop', async () => {
    renderNestedField();
    await createInDialog();
    expect(selection()).toEqual([expect.objectContaining({ label: 'New TTP', type: 'Attack-Pattern', isPendingCreation: true })]);
  });

  // An Observed-Data needs its observed objects, which a form cannot create with it
  it.each([false, true])('should offer to create an Observed-Data outside a form only (form: %s)', async (deferCreation) => {
    testRender(
      <Formik initialValues={{ observed: [] }} onSubmit={() => {}}>
        <StixCoreObjectsField name="observed" types={['Observed-Data']} multiple deferCreation={deferCreation} />
      </Formik>,
    );
    await userEvent.type(screen.getByRole('combobox'), 'New observed data');
    const createOption = screen.findByRole('option', { name: /Create/ });
    if (deferCreation) await expect(createOption).rejects.toThrow();
    else expect(await createOption).toBeInTheDocument();
  });

  // The "+" opens a dialog with no type to create when every target type is uncreatable in a form
  it.each([
    { types: ['Observed-Data'], deferCreation: false, expected: true },
    { types: ['Observed-Data'], deferCreation: true, expected: false },
    { types: ['Attack-Pattern', 'Observed-Data'], deferCreation: true, expected: true },
  ])('should show the create button: $expected (types: $types, form: $deferCreation)', ({ types, deferCreation, expected }) => {
    testRender(
      <Formik initialValues={{ observed: [] }} onSubmit={() => {}}>
        <StixCoreObjectsField name="observed" types={types} multiple deferCreation={deferCreation} />
      </Formik>,
    );
    expect(!!screen.queryByRole('button', { name: 'Create' })).toBe(expected);
  });
});

describe('StixCoreObjectsField - creation feedback', () => {
  // E.g. an Observed-Data created from a container's add panel: the objects created from its field are not added to the container
  it('should give its own feedback to the creation opened from the field, not the one of the surrounding view', async () => {
    testRender(
      <CreationFeedbackContext.Provider value={{ bulkCreation: {} as BulkCreationFeedback }}>
        <Formik initialValues={{ ttps: [] }} onSubmit={() => {}}>
          <StixCoreObjectsField name="ttps" types={['Attack-Pattern']} multiple />
        </Formik>
      </CreationFeedbackContext.Provider>,
    );
    await userEvent.type(screen.getByRole('combobox'), 'New TTP');
    fireEvent.click(await screen.findByRole('option', { name: /Create/ }));

    expect(screen.getByTestId('creation-feedback')).toHaveTextContent('its own');
  });
});

describe('StixCoreObjectsField - search query', () => {
  type Selection = { kind: string; name?: string; selections?: Selection[] };
  const findField = (selections: readonly Selection[], name: string) => selections.find((s) => s.kind === 'LinkedField' && s.name === name);

  // The option label comes from getMainRepresentative, which falls back to 'Unknown' when the node
  // carries no name. The query only selects the name through one fragment per type, so any type
  // without its own fragment, present or future, relies on the representative for its label
  it('should select the representative of every object, whatever its type', () => {
    const connection = findField(searchQuery.operation.selections as Selection[], 'stixCoreObjects');
    const edges = findField(connection?.selections ?? [], 'edges');
    const node = findField(edges?.selections ?? [], 'node');
    const representative = findField(node?.selections ?? [], 'representative');
    expect(representative?.selections).toEqual([expect.objectContaining({ kind: 'ScalarField', name: 'main' })]);
  });
});

describe('StixCoreObjectsField - onChange', () => {
  afterEach(() => {
    search.results = {};
  });

  it('should call onChange with the new selection', async () => {
    search.results = { stixCoreObjects: { edges: [{ node: { id: 'attack-pattern-1', entity_type: 'Attack-Pattern', name: 'Phishing' } }] } };
    const onChange = vi.fn();
    testRender(
      <Formik initialValues={{ ttps: [] }} onSubmit={() => {}}>
        <StixCoreObjectsField name="ttps" types={['Attack-Pattern']} multiple onChange={onChange} />
      </Formik>,
    );
    await userEvent.type(screen.getByRole('combobox'), 'Phish');
    fireEvent.click(await screen.findByRole('option', { name: /Phishing/ }));
    expect(onChange).toHaveBeenCalledWith('ttps', [expect.objectContaining({ value: 'attack-pattern-1', type: 'Attack-Pattern' })]);
  });
});
