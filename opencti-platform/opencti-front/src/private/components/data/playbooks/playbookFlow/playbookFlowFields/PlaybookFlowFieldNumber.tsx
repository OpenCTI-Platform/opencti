/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import { Field } from 'formik';
import TextField from '../../../../../../components/TextField';

interface PlaybookFlowFieldNumberProps {
  name: string;
  label: string;
  required?: boolean;
}

const PlaybookFlowFieldNumber = ({
  name,
  label,
  required = false,
}: PlaybookFlowFieldNumberProps) => {
  return (
    <Field
      fullWidth
      variant="outlined"
      type="number"
      name={name}
      label={label}
      required={required}
      component={TextField}
      className="mt-5"
    />
  );
};

export default PlaybookFlowFieldNumber;
