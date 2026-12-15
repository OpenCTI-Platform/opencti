import React from 'react';
import { FieldProps, useField } from 'formik';
import { isNil } from 'ramda';
import { PickerChangeHandlerContext } from '@mui/x-date-pickers/models';
import { PickersTextFieldProps } from '@mui/x-date-pickers/PickersTextField';
import DatePicker from './common/input/picker/BaseDatePicker';
import { buildCalendarDate, calendarDateToISOString, isAcceptedFromView } from '../utils/Time';

type DatePickerFieldProps = FieldProps<Date | string | null> & {
  onFocus?: (name: string) => void;
  onChange?: (name: string, value: Date | null) => void;
  onSubmit?: (name: string, value: string | null) => void;
  textFieldProps: Partial<PickersTextFieldProps>;
  required?: boolean;
};

const DatePickerField = (props: DatePickerFieldProps) => {
  const {
    form: { setFieldValue, setFieldTouched, submitCount },
    field: { name, value },
    onChange,
    onFocus,
    onSubmit,
    textFieldProps,
    required = false,
  } = props;
  const [, meta] = useField(name);
  const parsedValue = value instanceof Date ? value : buildCalendarDate(value);
  const partlyTypedRef = React.useRef(false);
  const isInvalidDate = parsedValue instanceof Date && Number.isNaN(parsedValue.getTime());
  const pickerValue = partlyTypedRef.current && isInvalidDate ? null : parsedValue;

  const internalOnAccept = React.useCallback(
    (date: Date | null, context: PickerChangeHandlerContext<unknown>) => {
      if (!date || !isAcceptedFromView(context)) {
        return;
      }
      setFieldTouched(name, true);
      onSubmit?.(name, calendarDateToISOString(date));
    },
    [setFieldTouched, onSubmit, name],
  );
  const internalOnChange = React.useCallback(
    (date: Date | null) => {
      partlyTypedRef.current = false;
      setFieldValue(name, calendarDateToISOString(date));
      onChange?.(name, date);
    },
    [setFieldValue, onChange, name],
  );
  const internalOnFocus = React.useCallback(() => {
    onFocus?.(name);
  }, [onFocus, name]);
  const internalOnBlur = React.useCallback((event: React.FocusEvent<HTMLElement>) => {
    const isPartlyTyped = !value && !!event.currentTarget.querySelector('[role="spinbutton"][aria-valuenow]');
    setFieldTouched(name, true, !isPartlyTyped);
    if (isPartlyTyped) {
      partlyTypedRef.current = true;
      setFieldValue(name, new Date(NaN));
    }
    if (value instanceof Date && !Number.isNaN(value.getTime())) {
      onSubmit?.(name, calendarDateToISOString(value));
    } else if (typeof value === 'string') {
      onSubmit?.(name, calendarDateToISOString(buildCalendarDate(value)));
    } else if (!value && !isPartlyTyped) {
      onSubmit?.(name, null);
    }
  }, [setFieldValue, setFieldTouched, onSubmit, name, value]);
  const showError = !isNil(meta.error) && (meta.touched || submitCount > 0);
  const internalOnClear = React.useCallback(() => {
    partlyTypedRef.current = false;
    setFieldValue(name, null);
    onChange?.(name, null);
  }, [setFieldValue, onChange, name]);

  return (
    <DatePicker
      value={pickerValue}
      onAccept={internalOnAccept}
      onChange={internalOnChange}
      slotProps={{
        field: { clearable: true, onClear: internalOnClear },
        textField: {
          ...textFieldProps,
          required,
          onFocus: internalOnFocus,
          onBlur: internalOnBlur,
          error: showError,
          helperText: showError ? meta.error : (textFieldProps.helperText ?? ''),
        },
      }}
    />
  );
};

export default DatePickerField;
