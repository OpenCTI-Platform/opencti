import React, { FunctionComponent, useEffect, useRef, useState } from 'react';
import TextField from '@mui/material/TextField';
import { IconButton } from '@filigran/design-system';
import DateTimePicker from '../common/input/picker/BaseDateTimePicker';
import { CalendarIcon, ClearIcon } from '@mui/x-date-pickers/icons';
import { Link } from 'react-router';
import { useFormatter } from '../i18n';
import { isValidDate, RELATIVE_DATE_REGEX } from '../../utils/String';
import { isAcceptedFromView } from '../../utils/Time';
import { isImeComposing } from '../../utils/domEvent';
import { Filter, handleFilterHelpers } from '../../utils/filters/filtersHelpers-types';

interface RelativeDateInputProps {
  filter?: Filter;
  filterKey: string;
  helpers?: handleFilterHelpers;
  label: string;
  valueOrder: number;
  dateInput: string[];
  setDateInput: (value: string[]) => void;
}

interface DateFieldEndButtonsProps {
  onClear?: () => void;
  onOpenPicker: () => void;
}

/**
 * The end of the field in both modes: a clear button (when there is something to clear) and the
 * calendar button. The native date field gets this very adornment instead of MUI's own buttons,
 * whose wrapper, size and edge margin put the icons elsewhere: the From and To icons then line up
 * whichever mode each field is in. Small buttons, the size of their icon: in the free-text field
 * the <input> takes the whole row (`width: 100%`) and squeezes any larger button down to its icon,
 * while the native field does not.
 */
const DateFieldEndButtons: FunctionComponent<DateFieldEndButtonsProps> = ({ onClear, onOpenPicker }) => {
  const { t_i18n } = useFormatter();
  return (
    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
      {onClear && (
        <IconButton
          size="sm"
          priority="tertiary"
          tabIndex={-1}
          title={t_i18n('Clear')}
          aria-label={t_i18n('Clear')}
          // Keeps the focus in the field: taking it would blur the field first, which saves the
          // value typed in it, the very one being discarded.
          onMouseDown={(event: React.MouseEvent) => event.preventDefault()}
          onClick={onClear}
          icon={<ClearIcon fontSize="small" />}
        />
      )}
      <IconButton
        size="sm"
        priority="tertiary"
        onClick={onOpenPicker}
        aria-label={t_i18n('Open date picker')}
        icon={<CalendarIcon fontSize="medium" />}
      />
    </span>
  );
};

const RelativeDateInput: FunctionComponent<RelativeDateInputProps> = ({
  filter,
  filterKey,
  helpers,
  label,
  valueOrder,
  dateInput,
  setDateInput,
}) => {
  const { t_i18n, smhd } = useFormatter();
  const [isDatePickerOpen, setIsDatePickerOpen] = useState(false);
  // Local typed-text buffer, decoupled from the `dateInput` prop so that fast typing isn't
  // clobbered by the parent's own re-render cycle (`dateInput`/`setDateInput` is a shared array
  // covering both From/To fields). Re-synced from the prop whenever it changes externally
  // (calendar pick, initial value, or the sibling field's edits).
  const [draft, setDraft] = useState(dateInput[valueOrder]);
  // While the user is actively typing in free-text mode, show the raw value (so they can type/edit
  // a date-math expression like 'now-7d'). While not focused, show a locale-formatted date when
  // the stored value is a real absolute date, same as the other date pickers in the app.
  const [isEditing, setIsEditing] = useState(false);
  // Anchor the free-text mode's calendar/shortcuts popovers to the whole field container (not
  // just the small icon), so they open at the same position as the native mode's own popper
  // (start of the input), keeping the two modes visually consistent.
  const fieldContainerRef = useRef<HTMLDivElement | null>(null);
  // Valid date typed in the native field but not accepted yet; saved when the field loses focus.
  const pendingDate = useRef<Date | null>(null);

  // Value shown by the native date field: follows each keystroke, so that a typed date shows at
  // once, while the filter itself is only saved when the field loses focus or a date is picked.
  const toFieldValue = (value: string) => (isValidDate(value) ? new Date(value) : null);
  const [fieldValue, setFieldValue] = useState<Date | null>(toFieldValue(dateInput[valueOrder]));

  useEffect(() => {
    setDraft(dateInput[valueOrder]);
    setFieldValue(toFieldValue(dateInput[valueOrder]));
  }, [dateInput[valueOrder]]);

  const inputRef = useRef<HTMLInputElement | null>(null);
  const hasMounted = useRef(false);
  const isAbsoluteMode = isValidDate(dateInput[valueOrder]);

  // The operator select is rendered before this field, so removing autoFocus
  // made it take an extra Tab to reach the value. Only the first field
  // ("From") should claim focus on open; the second ("To") is reached
  // naturally via Tab from the first.
  // Switching between the free-text field and the native one remounts the
  // input, so the focus is put back on it when that left it on <body>.
  useEffect(() => {
    if (!hasMounted.current) {
      hasMounted.current = true;
      if (valueOrder === 0) {
        inputRef.current?.focus();
      }
    } else if (document.activeElement === document.body) {
      inputRef.current?.focus();
    }
  }, [isAbsoluteMode]);

  const generateErrorMessage = (values: string[]) => {
    const newValue = values[valueOrder];
    if (!newValue) {
      return t_i18n('The value must not be empty');
    }
    if (values[0] === values[1]) {
      return t_i18n('The values must be different.');
    }
    if (!RELATIVE_DATE_REGEX.test(newValue) && !isValidDate(newValue)) {
      return t_i18n('The value must be a datetime or a relative date expressed in date math. See {link} for more information.', {
        values: {
          link: (
            <Link target="_blank" to="https://filigran.io/docs/develop/apis/filters/#operators">
              {t_i18n('our documentation')}
            </Link>
          ),
        },
      });
    }
    return undefined;
  };
  const isValuesIntervalValid = (values: string[]) => {
    const isValidString = values.every((v) => RELATIVE_DATE_REGEX.test(v) || isValidDate(v));
    if (values.length === 2 && values[0] !== values[1] && isValidString) {
      return true;
    }
    return false;
  };
  const handleChangeRangeDateFilter = (value: string) => {
    const newValues = [...dateInput];
    newValues[valueOrder] = value;
    setDateInput(newValues);
    if (isValuesIntervalValid(newValues)) {
      helpers?.handleReplaceFilterValues(
        filter?.id ?? '',
        newValues,
      );
    }
  };
  const handleChangeValue = (value: string) => {
    const newValues = [...dateInput];
    newValues[valueOrder] = value;
    setDateInput(newValues);
  };
  const handleChangeAbsoluteDateFilter = (value: Date | null) => {
    if (value) {
      const iso = value.toISOString();
      setDraft(iso);
      handleChangeRangeDateFilter(iso);
    }
    setIsDatePickerOpen(false);
  };

  // Saves the date typed in the native field, if it is complete and not saved yet.
  const savePendingDate = () => {
    if (pendingDate.current) {
      handleChangeRangeDateFilter(pendingDate.current.toISOString());
      pendingDate.current = null;
    }
  };

  // Empties the field without committing, so that a relative date such as 'now' can be typed in
  // its place. From an absolute date, the empty value switches to the free-text field, and the
  // mode-switch effect puts the focus back on it.
  const clearField = () => {
    // An open calendar would otherwise open again over the free-text field and take its focus.
    setIsDatePickerOpen(false);
    pendingDate.current = null;
    setDraft('');
    handleChangeValue('');
    inputRef.current?.focus();
  };

  // The same end of field in both modes; an absolute date always has something to clear.
  const endButtons = (
    <DateFieldEndButtons
      onClear={draft ? clearField : undefined}
      onOpenPicker={() => setIsDatePickerOpen(true)}
    />
  );

  const errorMessage = generateErrorMessage(dateInput);

  // Same alternating behavior everywhere (root popover and nested-group row alike): once the
  // committed value is a real absolute date, use the real native MUI field (locale-correct
  // segmented month/day/year, arrow-key navigable, MUI's own standard behavior, built-in
  // calendar affordance). Only free text (needed to type a date-math expression like 'now-7d')
  // falls back to a plain TextField + a calendar icon (MUI's own `CalendarIcon`, same as the
  // native mode's built-in one, for visual consistency) that opens an anchored picker overlay to
  // go back to picking a real date.
  if (isAbsoluteMode) {
    return (
      <div style={{ display: 'flex', flex: 1, minWidth: 0, alignItems: 'center' }}>
        <DateTimePicker
          label={label}
          value={fieldValue}
          open={isDatePickerOpen}
          onOpen={() => setIsDatePickerOpen(true)}
          onClose={() => setIsDatePickerOpen(false)}
          onChange={(value) => {
            setFieldValue(value);
            pendingDate.current = value && !Number.isNaN(value.getTime()) ? value : null;
          }}
          onAccept={(value, context) => {
            if (!isAcceptedFromView(context)) {
              return;
            }
            pendingDate.current = null;
            if (value) {
              handleChangeRangeDateFilter(value.toISOString());
            }
          }}
          slotProps={{
            field: {
              // Every section erased (select all, then Delete or Backspace, or one section after
              // the other): the date field only takes digits, so hand over to the empty free-text
              // field. A single section erased stays in the date field, to type that section
              // again. Checked once the key is released, whatever the value: the field reports a
              // null value as soon as one section is empty, and nothing more when the others are
              // erased after it. Its hidden input is empty only when every section is.
              onKeyUp: (event: React.KeyboardEvent) => {
                if ((event.key === 'Backspace' || event.key === 'Delete') && inputRef.current?.value === '') {
                  clearField();
                }
              },
            },
            textField: {
              // Given here, the adornment replaces MUI's own open button: both modes then end
              // with the same buttons.
              slotProps: {
                input: {
                  endAdornment: endButtons,
                },
              },
              // A typed date is saved when the field loses focus, or on Enter as in the
              // free-text field.
              onKeyDown: (event: React.KeyboardEvent) => {
                if (event.key === 'Enter' && !isImeComposing(event)) {
                  savePendingDate();
                }
              },
              onBlur: savePendingDate,
              id: filter?.id ?? `${filterKey}-id`,
              inputRef,
              size: 'small',
              variant: 'outlined',
              fullWidth: true,
              error: errorMessage !== undefined,
              helperText: errorMessage,
            },
          }}
        />
      </div>
    );
  }

  const displayValue = !isEditing && isValidDate(draft) ? smhd(draft) : draft;

  return (
    <div ref={fieldContainerRef} style={{ display: 'flex', flex: 1, minWidth: 0, alignItems: 'center' }}>
      <TextField
        variant="outlined"
        size="small"
        fullWidth={true}
        id={filter?.id ?? `${filterKey}-id`}
        label={label}
        inputRef={inputRef}
        value={displayValue}
        onChange={(event) => {
          setDraft(event.target.value);
          handleChangeValue(event.target.value);
        }}
        onFocus={() => setIsEditing(true)}
        onKeyDown={(event) => {
          if (event.key === 'Enter' && !isImeComposing(event)) {
            handleChangeRangeDateFilter(draft);
          }
        }}
        onBlur={() => {
          handleChangeRangeDateFilter(draft);
          setIsEditing(false);
        }}
        error={errorMessage !== undefined}
        helperText={errorMessage}
        slotProps={{
          input: {
            endAdornment: endButtons,
          },
        }}
      />
      {isDatePickerOpen && (
        <div style={{ position: 'absolute', width: 0, height: 0, overflow: 'hidden' }} aria-hidden>
          <DateTimePicker
            open={isDatePickerOpen}
            onClose={() => setIsDatePickerOpen(false)}
            onAccept={handleChangeAbsoluteDateFilter}
            // Uncontrolled: a controlled value without onChange would discard the picked day.
            defaultValue={isValidDate(draft) ? new Date(draft) : null}
            slotProps={{
              textField: { tabIndex: -1 },
              popper: { anchorEl: fieldContainerRef.current },
            }}
          />
        </div>
      )}
    </div>
  );
};

export default RelativeDateInput;
