/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import { Field } from 'formik';
import SwitchField from '../../../../../../components/fields/SwitchField';
import { fieldSpacingContainerStyle } from '../../../../../../utils/field';

interface PlaybookFlowFieldBooleanProps {
  name: string;
  label: string;
  helperText?: string;
  disabled?: boolean;
}

const PlaybookFlowFieldBoolean = ({
  name,
  label,
  helperText,
  disabled,
}: PlaybookFlowFieldBooleanProps) => {
  return (
    <Field
      type="checkbox"
      name={name}
      label={label}
      helpertext={helperText}
      component={SwitchField}
      containerstyle={fieldSpacingContainerStyle}
      disabled={disabled}
    />
  );
};

export default PlaybookFlowFieldBoolean;
