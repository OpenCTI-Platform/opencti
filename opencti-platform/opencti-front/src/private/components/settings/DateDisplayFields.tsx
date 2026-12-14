// The "Date format" and "Time format" fields of the platform settings and of the user profile, with their
// helper texts and an example of the result, updated as soon as a value changes.
import React, { ReactNode } from 'react';
import { Field, useFormikContext } from 'formik';
import { useIntl } from 'react-intl';
import { Text } from '@filigran/design-system';
import { useTheme } from '@mui/material/styles';
import SelectFieldFds, { SelectItem } from '../../../components/fields/SelectFieldFds';
import { useFormatter } from '../../../components/i18n';
import { fieldSpacingContainerStyle } from '../../../utils/field';
import { dateFormatOptions, type DateDisplay, isIsoWithTwelveHours, resolveDateDisplay, timeFormatOptions } from '../../../utils/dateDisplay';
import { formatDateDisplayExample } from '../../../utils/dateDisplayFormat';
import type { Theme } from '../../../components/Theme';

type Scope = 'platform' | 'user';

interface DateDisplayFieldsProps {
  /** The platform settings, where "auto" keeps the language, or the user profile, where it follows the platform. */
  scope: Scope;
  dateName: string;
  timeName: string;
  /** The platform values, which the user values override. */
  platform?: { platform_date_format?: string | null; platform_time_format?: string | null };
  onFocus?: (name: string) => void;
  onSubmitField: (name: string, value: string) => void;
  focusHelper?: (name: string) => ReactNode;
}

const DateDisplayFields = ({ scope, dateName, timeName, platform = {}, onFocus, onSubmitField, focusHelper }: DateDisplayFieldsProps) => {
  const { t_i18n } = useFormatter();
  const intl = useIntl();
  const theme = useTheme<Theme>();
  // The current values, not the saved ones, so that the example follows the selects at once.
  const { values } = useFormikContext<Record<string, string | null | undefined>>();
  const dateValue = values[dateName];
  const timeValue = values[timeName];

  const display: DateDisplay = scope === 'user'
    ? resolveDateDisplay({ date_format: dateValue, time_format: timeValue }, platform)
    : resolveDateDisplay({}, { platform_date_format: dateValue, platform_time_format: timeValue });

  // Whether a user value follows the platform, with the platform value named as the platform settings name it
  // (an unset or unknown platform value is its "Default").
  const platformHelper = (value: string | null | undefined, platformValue: string | null | undefined, options: { value: string; label: string }[]) => {
    const platformLabel = options.find((option) => option.value === platformValue)?.label
      ?? options.find((option) => option.value === 'auto')?.label;
    const followsPlatform = !value || value === 'auto';
    return followsPlatform
      ? t_i18n('Follows the platform: {value}', { values: { value: platformLabel } })
      : t_i18n('Overrides the platform ({value})', { values: { value: platformLabel } });
  };

  const helperText = (name: string, value: string | null | undefined, platformValue: string | null | undefined, platformOptions: { value: string; label: string }[]) => {
    const focus = focusHelper?.(name);
    if (focus) return focus;
    return scope === 'user' ? platformHelper(value, platformValue, platformOptions) : undefined;
  };

  return (
    <>
      <Field
        component={SelectFieldFds}
        name={dateName}
        label={t_i18n('Date format')}
        fullWidth
        containerstyle={fieldSpacingContainerStyle}
        onFocus={onFocus}
        onChange={onSubmitField}
        helpertext={helperText(dateName, dateValue, platform.platform_date_format, dateFormatOptions(t_i18n, 'platform'))}
      >
        {dateFormatOptions(t_i18n, scope).map(({ value, label }) => <SelectItem key={value} value={value}>{label}</SelectItem>)}
      </Field>
      <Field
        component={SelectFieldFds}
        name={timeName}
        label={t_i18n('Time format')}
        fullWidth
        containerstyle={fieldSpacingContainerStyle}
        onFocus={onFocus}
        onChange={onSubmitField}
        helpertext={helperText(timeName, timeValue, platform.platform_time_format, timeFormatOptions(t_i18n, 'platform'))}
      >
        {timeFormatOptions(t_i18n, scope).map(({ value, label }) => <SelectItem key={value} value={value}>{label}</SelectItem>)}
      </Field>
      <div style={{ marginTop: theme.spacing(1), display: 'flex', flexDirection: 'column' }}>
        <Text variant="content-compact" as="span" style={{ color: theme.palette.text.secondary }}>
          {t_i18n('Example: {example}', { values: { example: formatDateDisplayExample(intl, display) } })}
        </Text>
        {isIsoWithTwelveHours(display) && (
          <Text variant="content-compact" as="span" style={{ color: theme.palette.text.secondary }}>
            {t_i18n('ISO 8601 always shows times on 24 hours.')}
          </Text>
        )}
      </div>
    </>
  );
};

export default DateDisplayFields;
