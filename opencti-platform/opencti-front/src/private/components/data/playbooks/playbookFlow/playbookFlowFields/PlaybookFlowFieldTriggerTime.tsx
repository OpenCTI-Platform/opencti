/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import { Field, useFormikContext } from 'formik';
import SelectFieldFds, { SelectItem } from '../../../../../../components/fields/SelectFieldFds';
import TimePickerField from '../../../../../../components/TimePickerField';
import { fieldSpacingContainerStyle } from '../../../../../../utils/field';
import { useFormatter } from '../../../../../../components/i18n';

interface TriggerTimeForm {
  period: string;
}

const PlaybookFlowFieldTriggerTime = ({ required = false }: { required?: boolean }) => {
  const { t_i18n } = useFormatter();
  const { values } = useFormikContext<TriggerTimeForm>();

  return (
    <div>
      {values.period === 'week' && (
        <Field
          fullWidth
          name="day"
          variant="outlined"
          component={SelectFieldFds}
          label={t_i18n('Week day')}
          required={required}
          containerstyle={fieldSpacingContainerStyle}
        >
          <SelectItem value="1">{t_i18n('Monday')}</SelectItem>
          <SelectItem value="2">{t_i18n('Tuesday')}</SelectItem>
          <SelectItem value="3">{t_i18n('Wednesday')}</SelectItem>
          <SelectItem value="4">{t_i18n('Thursday')}</SelectItem>
          <SelectItem value="5">{t_i18n('Friday')}</SelectItem>
          <SelectItem value="6">{t_i18n('Saturday')}</SelectItem>
          <SelectItem value="7">{t_i18n('Sunday')}</SelectItem>
        </Field>
      )}

      {values.period === 'month' && (
        <Field
          fullWidth
          name="day"
          variant="outlined"
          component={SelectFieldFds}
          label={t_i18n('Month day')}
          required={required}
          containerstyle={fieldSpacingContainerStyle}
        >
          {Array.from(Array(31).keys()).map((idx) => (
            <SelectItem key={idx} value={(idx + 1).toString()}>
              {(idx + 1).toString()}
            </SelectItem>
          ))}
        </Field>
      )}

      {values.period !== 'minute' && values.period !== 'hour' && (
        <Field
          name="time"
          withMinutes
          component={TimePickerField}
          textFieldProps={{
            label: t_i18n('Time'),
            required,
            variant: 'outlined',
            fullWidth: true,
            style: fieldSpacingContainerStyle,
          }}
        />
      )}
    </div>
  );
};

export default PlaybookFlowFieldTriggerTime;
