/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import { Field } from 'formik';
import { useFormatter } from '../../../../../../components/i18n';
import AuthorizedMembersField from '../../../../common/form/AuthorizedMembersField';

const PlaybookFlowFieldAccessRestrictions = () => {
  const { t_i18n } = useFormatter();

  return (
    <Field
      hideInfo
      adminDefault
      enableAccesses
      showAllMembersLine
      withDynamicKeys
      name="access_restrictions"
      label={t_i18n('Access restrictions')}
      component={AuthorizedMembersField}
    />
  );
};

export default PlaybookFlowFieldAccessRestrictions;
