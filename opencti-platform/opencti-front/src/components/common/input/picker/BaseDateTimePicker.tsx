import React from 'react';
import { useIntl } from 'react-intl';
import { DateTimePicker as MuiDateTimePicker, DateTimePickerProps as MuiDateTimePickerProps } from '@mui/x-date-pickers/DateTimePicker';
import useFieldSectionSelection from '../../../../utils/hooks/useFieldSectionSelection';
import type { WithSectionSelection } from './pickerProps';
import { useDateDisplay } from '../../../i18n';
import { pickerDateTimeFormat } from '../../../../utils/pickerFormats';
import { displayClock } from '../../../../utils/dateDisplay';

export type BaseDateTimePickerProps = WithSectionSelection<MuiDateTimePickerProps>;

/**
 * The x-date-pickers `DateTimePicker`, unstyled, with the section selection of `useFieldSectionSelection`.
 * Unless its caller gives a format, it writes the date and time with the date display of the user, with seconds
 * when its views offer them.
 */
const BaseDateTimePicker = ({ slotProps, format, ampm, ...props }: BaseDateTimePickerProps) => {
  const { fieldProps, ...sectionSelection } = useFieldSectionSelection();
  const intl = useIntl();
  const dateDisplay = useDateDisplay();
  const withSeconds = props.views?.includes('seconds') ?? false;
  return (
    <MuiDateTimePicker
      {...props}
      format={format ?? pickerDateTimeFormat(intl.locale, withSeconds, dateDisplay)}
      ampm={ampm ?? displayClock(dateDisplay)}
      {...sectionSelection}
      slotProps={{ ...slotProps, field: { ...slotProps?.field, ...fieldProps } }}
    />
  );
};

export default BaseDateTimePicker;
