import React from 'react';
import { DatePicker as MuiDatePicker, DatePickerProps as MuiDatePickerProps } from '@mui/x-date-pickers/DatePicker';
import useFieldSectionSelection from '../../../../utils/hooks/useFieldSectionSelection';
import type { WithSectionSelection } from './pickerProps';
import { useDateDisplay } from '../../../i18n';
import { pickerDateFormat } from '../../../../utils/pickerFormats';

export type BaseDatePickerProps = WithSectionSelection<MuiDatePickerProps>;

/**
 * The x-date-pickers `DatePicker`, unstyled, with the section selection of `useFieldSectionSelection`.
 * It writes the date with the chosen date pattern of the user, never with a time: it selects whole days.
 */
const BaseDatePicker = ({ slotProps, format, ...props }: BaseDatePickerProps) => {
  const { fieldProps, ...sectionSelection } = useFieldSectionSelection();
  const dateDisplay = useDateDisplay();
  return (
    <MuiDatePicker
      {...props}
      format={format ?? pickerDateFormat(dateDisplay)}
      {...sectionSelection}
      slotProps={{ ...slotProps, field: { ...slotProps?.field, ...fieldProps } }}
    />
  );
};

export default BaseDatePicker;
