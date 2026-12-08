import { useLayoutEffect, useRef, useState } from 'react';
import type { FieldRef, FieldSelectedSections } from '@mui/x-date-pickers/models';

/**
 * Section selection of a date field, spread on a picker by the wrappers of
 * `components/common/input/picker`, with `fieldProps` merged into the picker's field slot.
 *
 * While every section of an empty field is selected, x-date-pickers 9 edits the field as a whole
 * (mui/mui-x#19997): a date typed in one go fills the first section only, and typing it again can
 * leave a valid but different date (#19228); a click on a section is ignored, so the next key is
 * lost. Selecting the first section instead types the date section by section, as after a click
 * on the field. That covers the field emptied by Ctrl+A then Backspace or Delete too. Backspace
 * makes the picker select every section again while the sections still hold what was typed, so
 * the selection is checked again once the emptied field has rendered. A partly typed field has a
 * null value already, so emptying it changes no value: every request is stored as a new object,
 * which renders the picker again. Delete requests no selection at all and only renders the field,
 * so the selection is checked again once the key is released. That check runs in the capture
 * phase, which a picker's `slotProps.textField.onKeyUp` does not replace.
 *
 * As soon as one section holds something (a date, or a date partly typed, which the picker
 * reports as a null value), every section stays selected, so Backspace clears the whole field.
 *
 * `onEmptied` is called when the last section holding something is erased. A null value does not
 * tell it: the picker publishes one as soon as a single section is erased, and while it calls
 * `onChange` its sections are still the ones before the key. So the sections are checked at the
 * same times as the selection, once rendered and once the key is released.
 */
const useFieldSectionSelection = (onEmptied?: () => void) => {
  const fieldRef = useRef<FieldRef<Date | null>>(null);
  const [selection, setSelection] = useState<{ sections: FieldSelectedSections }>({ sections: null });
  const wasEmpty = useRef<boolean | null>(null);
  const isEmpty = () => fieldRef.current?.getSections().every((section) => section.value === '') ?? false;
  const onSelectedSectionsChange = (newSelectedSections: FieldSelectedSections) => {
    setSelection({ sections: newSelectedSections === 'all' && isEmpty() ? 0 : newSelectedSections });
  };
  const selectFirstSectionOnceEmptied = () => {
    if (selection.sections === 'all' && isEmpty()) {
      setSelection({ sections: 0 });
    }
  };
  const notifyOnceEmptied = () => {
    if (!fieldRef.current) {
      return;
    }
    const empty = isEmpty();
    if (empty && wasEmpty.current === false) {
      onEmptied?.();
    }
    wasEmpty.current = empty;
  };
  const checkSections = () => {
    selectFirstSectionOnceEmptied();
    notifyOnceEmptied();
  };
  useLayoutEffect(checkSections);
  return {
    selectedSections: selection.sections,
    onSelectedSectionsChange,
    fieldProps: { fieldRef, onKeyUpCapture: checkSections },
  };
};

export default useFieldSectionSelection;
