/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import { useField } from 'formik';
import { fieldSpacingContainerStyle } from '../../../../../../utils/field';
import ObjectOrganizationField from '../../../../common/form/ObjectOrganizationField';
import { useFormatter } from '../../../../../../components/i18n';
import { isDeletedReference } from '../../utils/playbookNodeSummary';

interface OrganizationOption {
  label?: string;
  value: string;
  deleted?: boolean;
}

const PlaybookFlowFieldOrganizations = ({ required = false }: { required?: boolean }) => {
  const { t_i18n } = useFormatter();
  const [{ value }] = useField<OrganizationOption[] | undefined>('organizations');
  // The server flags an organization that no longer exists on this platform (deleted, or a
  // playbook imported from another one, #15762): it is named "<label> - deleted" until replaced.
  const hasDeleted = (value ?? []).some(isDeletedReference);
  return (
    <ObjectOrganizationField
      multiple
      alert={false}
      name="organizations"
      label="Target organizations"
      required={required}
      style={fieldSpacingContainerStyle}
      helpertext={hasDeleted ? t_i18n('A selected item no longer exists: remove it and pick another') : undefined}
      getOptionLabel={(option: OrganizationOption) => (isDeletedReference(option)
        ? `${option.label ?? t_i18n('Unknown')} - ${t_i18n('deleted')}`
        : option.label ?? '')}
    />
  );
};

export default PlaybookFlowFieldOrganizations;
