/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import { useFormatter } from '../../../../../../components/i18n';
import { fieldSpacingContainerStyle } from '../../../../../../utils/field';
import ObjectMembersField from '../../../../common/form/ObjectMembersField';

const PlaybookFlowFieldAuthorizedMembers = ({ required = false }: { required?: boolean }) => {
  const { t_i18n } = useFormatter();

  return (
    <ObjectMembersField
      multiple
      name="authorized_members"
      label={t_i18n('Targets')}
      style={fieldSpacingContainerStyle}
      withDynamicKeys
      required={required}
    />
  );
};

export default PlaybookFlowFieldAuthorizedMembers;
