/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import { Field } from 'formik';
import SelectFieldFds, { SelectItem } from '../../../../../../components/fields/SelectFieldFds';
import { fieldSpacingContainerStyle } from '../../../../../../utils/field';
import { useFormatter } from '../../../../../../components/i18n';

const PlaybookFlowFieldPeriod = ({ required = false }: { required?: boolean }) => {
  const { t_i18n } = useFormatter();

  return (
    <Field
      fullWidth
      component={SelectFieldFds}
      variant="outlined"
      name="period"
      label={t_i18n('Period')}
      required={required}
      containerstyle={fieldSpacingContainerStyle}
    >
      <SelectItem value="hour">{t_i18n('hour')}</SelectItem>
      <SelectItem value="day">{t_i18n('day')}</SelectItem>
      <SelectItem value="week">{t_i18n('week')}</SelectItem>
      <SelectItem value="month">{t_i18n('month')}</SelectItem>
    </Field>
  );
};

export default PlaybookFlowFieldPeriod;
