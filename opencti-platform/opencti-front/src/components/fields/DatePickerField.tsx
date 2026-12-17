import React, { CSSProperties, ReactNode, useCallback } from 'react';
import { DatePicker } from '@filigran/design-system';
import { FieldProps, useField } from 'formik';
import { useIntl } from 'react-intl';
import { useDateDisplay, useFormatter } from '../i18n';
import { pickerDateTimeFormat } from '../../utils/pickerFormats';
import { isNilField } from '../../utils/utils';

export type DatePickerFieldProps = FieldProps<Date | string | null> & {
  label: string;
  required?: boolean;
  disabled?: boolean;
  /** Asks for the seconds as well as the hours and minutes. */
  withSeconds?: boolean;
  helperText?: ReactNode;
  style?: CSSProperties;
  /** OpenCTI publishes the collaborative editing context on focus. */
  onFocus?: (name: string) => void;
  onChange?: (name: string, value: Date | null) => void;
  /** Called with the committed date as an ISO string, or null once cleared. */
  onSubmit?: (name: string, value: string | null) => void;
};

const toDate = (value: Date | string | null | undefined) => {
  if (value === null || value === undefined || value === '') return null;
  return value instanceof Date ? value : new Date(value);
};

/**
 * Formik date and time field on the design system `DatePicker`, written with the date display of the user.
 * The Formik value is a `Date` (an invalid one while the typed text cannot be read, so validation reports its format),
 * and `onSubmit` receives the date committed by the picker (calendar, OK, Enter, blur after typing, clear).
 */
const DatePickerField = ({
  form: { setFieldValue, setFieldTouched, submitCount },
  field: { name, value },
  label,
  required = false,
  disabled,
  withSeconds = false,
  helperText,
  style,
  onFocus,
  onChange,
  onSubmit,
}: DatePickerFieldProps) => {
  const { t_i18n } = useFormatter();
  const { locale } = useIntl();
  const dateDisplay = useDateDisplay();
  const [, meta] = useField(name);
  const showError = !isNilField(meta.error) && (meta.touched || submitCount > 0);
  const date = toDate(value);

  const handleChange = useCallback((next: Date | null, { validationError }: { validationError: string | null }) => {
    const nextValue = validationError === 'invalidDate' ? new Date(NaN) : next;
    setFieldValue(name, nextValue);
    onChange?.(name, nextValue);
  }, [name, onChange, setFieldValue]);

  const handleAccept = useCallback((next: Date | null) => {
    setFieldTouched(name, true);
    if (next === null || !Number.isNaN(next.getTime())) {
      onSubmit?.(name, next ? next.toISOString() : null);
    }
  }, [name, onSubmit, setFieldTouched]);

  return (
    <div style={style}>
      <DatePicker
        name={name}
        label={label}
        required={required}
        disabled={disabled}
        withTime
        clearable
        className="w-full"
        locale={locale}
        format={pickerDateTimeFormat(locale, withSeconds, dateDisplay)}
        // An unreadable text is kept by the picker: it only shows a valid date coming from the form
        value={date && !Number.isNaN(date.getTime()) ? date : null}
        onChange={handleChange}
        onAccept={handleAccept}
        onFocus={() => onFocus?.(name)}
        onBlur={() => setFieldTouched(name, true)}
        error={showError ? String(meta.error) : undefined}
        helperText={helperText}
        openCalendarLabel={t_i18n('Open calendar')}
        clearLabel={t_i18n('Clear date')}
        calendarLabel={label}
        previousMonthLabel={t_i18n('Previous month')}
        nextMonthLabel={t_i18n('Next month')}
        monthSelectLabel={t_i18n('Month')}
        yearSelectLabel={t_i18n('Year')}
        hoursLabel={t_i18n('Hours')}
        minutesLabel={t_i18n('Minutes')}
        secondsLabel={t_i18n('Seconds')}
        periodLabel={t_i18n('AM/PM')}
        confirmLabel={t_i18n('OK')}
      />
    </div>
  );
};

export default DatePickerField;
