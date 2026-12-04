/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import { Field } from 'formik';
import TextField from '../../../../../../components/TextField';
import { fieldSpacingContainerStyle } from '../../../../../../utils/field';

interface PlaybookFlowFieldStringProps {
  name: string;
  label: string;
  multiline?: boolean;
  rows?: number;
  required?: boolean;
}

const PlaybookFlowFieldString = ({
  name,
  label,
  multiline,
  rows,
  required = false,
}: PlaybookFlowFieldStringProps) => {
  return (
    <Field
      fullWidth
      name={name}
      label={label}
      variant="outlined"
      component={TextField}
      style={fieldSpacingContainerStyle}
      multiline={multiline}
      rows={rows}
      required={required}
    />
  );
};

export default PlaybookFlowFieldString;
