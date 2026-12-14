import React from 'react';
import { TextFieldProps } from '@mui/material/TextField';
import { fieldToTimePicker } from 'formik-mui-lab';
import { FieldProps, useField } from 'formik';
import { isNil } from 'ramda';
import { useIntl } from 'react-intl';
import { PickerChangeHandlerContext, TimeView } from '@mui/x-date-pickers/models';
import { isAcceptedFromView, parse } from '../utils/Time';
import TimePicker from './common/input/picker/BaseTimePicker';
import { pickerTimeFormat } from '../utils/pickerFormats';
import { displayClock } from '../utils/dateDisplay';
import { useDateDisplay } from './i18n';

type TimePickerFieldProps = FieldProps<string> & {
  onFocus?: (name: string) => void;
  onChange?: (name: string, value: Date | null) => void;
  onSubmit?: (name: string, value: string | null) => void;
  textFieldProps: TextFieldProps;
  withMinutes?: boolean;
  withSeconds?: boolean;
};

const TimePickerField = (props: TimePickerFieldProps) => {
  const {
    form: { setFieldValue, setFieldTouched },
    field: { name, value },
    onChange,
    onFocus,
    onSubmit,
    textFieldProps,
    withMinutes = false,
    withSeconds = false,
  } = props;
  const intl = useIntl();
  const dateDisplay = useDateDisplay();
  const [, meta] = useField(name);
  const parsedValue = typeof value === 'string' ? new Date(value) : value; // Convert string to Date (MUI v6)
  const internalOnAccept = React.useCallback(
    (date: Date | null, context: PickerChangeHandlerContext<unknown>) => {
      if (!date || !isAcceptedFromView(context)) {
        return;
      }
      setFieldTouched(name, true);
      if (typeof onSubmit === 'function') {
        onSubmit(name, date.toISOString());
      }
    },
    [setFieldTouched, onSubmit, name],
  );
  const internalOnChange = React.useCallback(
    (date: Date | null) => {
      setFieldValue(name, date);
      if (typeof onChange === 'function') {
        onChange(name, date || null);
      }
    },
    [setFieldValue, onChange, name],
  );
  const internalOnFocus = React.useCallback(() => {
    if (typeof onFocus === 'function') {
      onFocus(name);
    }
  }, [onFocus, name]);
  const internalOnBlur = React.useCallback(() => {
    setFieldTouched(name, true);
    if (typeof onSubmit === 'function') {
      onSubmit(name, value ? parse(value).toISOString() : null);
    }
  }, [setFieldTouched, onSubmit, name, value]);
  const views: TimeView[] = ['hours'];
  if (withSeconds) {
    views.push('minutes', 'seconds');
  } else if (withMinutes) {
    views.push('minutes');
  }
  const inputFormat = pickerTimeFormat(intl.locale, withSeconds, dateDisplay);
  const hasError = !isNil(meta.error);
  return (
    <TimePicker
      {...fieldToTimePicker(props)}
      value={parsedValue}
      disableToolbar={false}
      autoOk={true}
      allowKeyboardControl={true}
      onAccept={internalOnAccept}
      onChange={internalOnChange}
      views={views}
      format={inputFormat}
      ampm={displayClock(dateDisplay)}
      slotProps={{
        textField: {
          ...textFieldProps,
          onFocus: internalOnFocus,
          onBlur: internalOnBlur,
          error: hasError,
          helperText: (hasError && meta.error) || textFieldProps.helperText,
        },
      }}
    />
  );
};

export default TimePickerField;
