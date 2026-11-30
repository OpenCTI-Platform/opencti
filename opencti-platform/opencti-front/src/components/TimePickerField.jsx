import React from 'react';
import { fieldToTimePicker } from 'formik-mui-lab';
import { useField } from 'formik';
import * as R from 'ramda';
import { useIntl } from 'react-intl';
import { isAcceptedFromView, parse } from '../utils/Time';
import TimePicker from './common/input/picker/BaseTimePicker';
import { pickerTimeFormat } from '../utils/pickerFormats';

const TimePickerField = (props) => {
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
  const [_field, meta] = useField(name);
  const parsedValue = typeof value === 'string' ? new Date(value) : value; // Convert string to Date (MUI v6)
  const internalOnAccept = React.useCallback(
    (date, context) => {
      if (!isAcceptedFromView(context)) {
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
    (date) => {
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
  }, [setFieldTouched, onSubmit, name]);
  const views = ['hours'];
  if (withSeconds) { // 'hours', 'minutes', 'seconds'
    views.push('minutes');
    views.push('seconds');
  } else if (withMinutes) { // 'hours', 'minutes'
    views.push('minutes');
  }
  // The pattern shows the seconds as soon as the minutes are asked, as it always did.
  const inputFormat = pickerTimeFormat(intl.locale, withMinutes || withSeconds);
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
      slotProps={{
        textField: {
          ...textFieldProps,
          onFocus: internalOnFocus,
          onBlur: internalOnBlur,
          error: !R.isNil(meta.error),
          helperText: (!R.isNil(meta.error) && meta.error) || textFieldProps.helperText,
        },
      }}
    />
  );
};

export default TimePickerField;
