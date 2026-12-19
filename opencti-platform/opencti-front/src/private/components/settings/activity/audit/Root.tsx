/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import React from 'react';
import Audit from './Audit';
import EnterpriseEdition from '../../../common/entreprise_edition/EnterpriseEdition';
import useEnterpriseEdition from '../../../../../utils/hooks/useEnterpriseEdition';
import { useFormatter } from '../../../../../components/i18n';
import Security from '../../../../../utils/Security';
import { SETTINGS_SECURITYACTIVITY } from '../../../../../utils/hooks/useGranted';

const Root = () => {
  const isEnterpriseEdition = useEnterpriseEdition();
  const { t_i18n } = useFormatter();

  if (!isEnterpriseEdition) {
    return <EnterpriseEdition feature={t_i18n('Activity')} />;
  }
  return (
    <Security
      needs={[SETTINGS_SECURITYACTIVITY]}
      placeholder={(
        <span>{t_i18n(
          'You do not have any access to the audit activity of this OpenCTI instance.',
        )}
        </span>
      )}
    >
      <Audit />
    </Security>

  );
};

export default Root;
