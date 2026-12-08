import { act, renderHook } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import type { FieldRef } from '@mui/x-date-pickers/models';
import useFieldSectionSelection from './useFieldSectionSelection';

// The hook only reads the value of each section. Rendered again once the field is mounted, as the
// picker does, so that the hook sees the sections it starts with.
const renderWithSectionsNotifying = (onEmptied: (() => void) | undefined, ...values: string[]) => {
  const rendered = renderHook(() => useFieldSectionSelection(onEmptied));
  rendered.result.current.fieldProps.fieldRef.current = {
    getSections: () => values.map((value) => ({ value })),
  } as unknown as FieldRef<Date | null>;
  rendered.rerender();
  return { ...rendered, values };
};
const renderWithSections = (...values: string[]) => renderWithSectionsNotifying(undefined, ...values);

describe('Hook: useFieldSectionSelection', () => {
  it('selects the first section instead of every section of an empty field', () => {
    const { result } = renderWithSections('', '', '');
    act(() => result.current.onSelectedSectionsChange('all'));
    expect(result.current.selectedSections).toBe(0);
  });

  it('keeps selecting every section of a partly typed field', () => {
    const { result } = renderWithSections('2023', '12', '');
    act(() => result.current.onSelectedSectionsChange('all'));
    expect(result.current.selectedSections).toBe('all');
  });

  it('keeps selecting every section of a field holding a date', () => {
    const { result } = renderWithSections('2023', '12', '05');
    act(() => result.current.onSelectedSectionsChange('all'));
    expect(result.current.selectedSections).toBe('all');
  });

  it('selects the first section once a field with every section selected has been emptied', () => {
    // Ctrl+A then Backspace: the picker selects every section before the sections are emptied.
    const { result, rerender, values } = renderWithSections('2023', '12', '05');
    act(() => result.current.onSelectedSectionsChange('all'));
    expect(result.current.selectedSections).toBe('all');
    values.fill('');
    rerender();
    expect(result.current.selectedSections).toBe(0);
  });

  it('selects the first section once a partly typed field has been emptied, though its value did not change', () => {
    // A partly typed field already has a null value: emptying it renders the picker again only
    // through the selection the picker requests, every section again.
    const { result, values } = renderWithSections('2023', '12', '');
    act(() => result.current.onSelectedSectionsChange('all'));
    expect(result.current.selectedSections).toBe('all');
    act(() => {
      result.current.onSelectedSectionsChange('all');
      values.fill('');
    });
    expect(result.current.selectedSections).toBe(0);
  });

  it('selects the first section once a partly typed field has been emptied with Delete', () => {
    // Delete requests no selection and only renders the field: checked once the key is released.
    const { result, values } = renderWithSections('2023', '12', '');
    act(() => result.current.onSelectedSectionsChange('all'));
    values.fill('');
    act(() => result.current.fieldProps.onKeyUpCapture());
    expect(result.current.selectedSections).toBe(0);
  });

  it('keeps selecting every section while the field is not mounted', () => {
    const { result } = renderHook(() => useFieldSectionSelection());
    act(() => result.current.onSelectedSectionsChange('all'));
    expect(result.current.selectedSections).toBe('all');
  });

  it('keeps any other selection', () => {
    const { result } = renderWithSections('', '', '');
    act(() => result.current.onSelectedSectionsChange(3));
    expect(result.current.selectedSections).toBe(3);
    act(() => result.current.onSelectedSectionsChange(null));
    expect(result.current.selectedSections).toBeNull();
  });

  it('notifies once the last section holding something has been erased', () => {
    const onEmptied = vi.fn();
    const { result, values } = renderWithSectionsNotifying(onEmptied, '2023', '12', '05');
    values.fill('');
    act(() => result.current.fieldProps.onKeyUpCapture());
    expect(onEmptied).toHaveBeenCalledTimes(1);
    act(() => result.current.fieldProps.onKeyUpCapture());
    expect(onEmptied).toHaveBeenCalledTimes(1);
  });

  it('does not notify while a section still holds something', () => {
    // Erasing one section publishes a null value: the other sections must be kept.
    const onEmptied = vi.fn();
    const { result, values } = renderWithSectionsNotifying(onEmptied, '2023', '12', '05');
    values[2] = '';
    act(() => result.current.fieldProps.onKeyUpCapture());
    expect(onEmptied).not.toHaveBeenCalled();
    values[0] = '';
    values[1] = '';
    act(() => result.current.fieldProps.onKeyUpCapture());
    expect(onEmptied).toHaveBeenCalledTimes(1);
  });

  it('does not notify for a field that was empty from the start', () => {
    const onEmptied = vi.fn();
    const { result, rerender } = renderWithSectionsNotifying(onEmptied, '', '', '');
    rerender();
    act(() => result.current.fieldProps.onKeyUpCapture());
    expect(onEmptied).not.toHaveBeenCalled();
  });
});
