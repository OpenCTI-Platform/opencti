/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import { useFormikContext } from 'formik';
import CaseTemplateField from '../../../../common/form/CaseTemplateField';
import { fieldSpacingContainerStyle } from '../../../../../../utils/field';

interface CaseTemplateForm {
  container_type: string;
  caseTemplates: unknown[];
}

const CASES = ['Case-Incident', 'Case-Rfi', 'Case-Rft'];

const PlaybookFlowFieldCaseTemplates = ({ required = false }: { required?: boolean }) => {
  const { values, setFieldValue } = useFormikContext<CaseTemplateForm>();
  const { container_type } = values;

  const isCaseContainer = CASES.includes(container_type);
  // Clear case templates if new container type is not a case.
  if (values?.caseTemplates && values?.caseTemplates.length > 0 && !isCaseContainer) {
    setFieldValue('caseTemplates', []);
  }

  return (
    <CaseTemplateField
      label="Case templates"
      isDisabled={!isCaseContainer}
      required={required}
      containerStyle={fieldSpacingContainerStyle}
    />
  );
};

export default PlaybookFlowFieldCaseTemplates;
