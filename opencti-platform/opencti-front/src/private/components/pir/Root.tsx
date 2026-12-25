/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import React, { Suspense } from 'react';
import { Route, Routes } from 'react-router';
import { boundaryWrapper } from '@components/Error';
import EnterpriseEdition from '@components/common/entreprise_edition/EnterpriseEdition';
import Pirs from './Pirs';
import Pir from './Pir';
import Loader from '../../../components/Loader';
import useEnterpriseEdition from '../../../utils/hooks/useEnterpriseEdition';
import { useFormatter } from '../../../components/i18n';
import EntryGuard from '../nav/EntryGuard';

const PirRoot = () => {
  const isEnterpriseEdition = useEnterpriseEdition();
  const { t_i18n } = useFormatter();
  return (
    <Suspense fallback={<Loader />}>
      {isEnterpriseEdition
        ? (
            <EntryGuard path="/dashboard/pirs">
              <Routes>
                <Route path="/" element={boundaryWrapper(Pirs)} />
                <Route path="/:pirId/*" element={boundaryWrapper(Pir)} />
              </Routes>
            </EntryGuard>
          )
        : <EnterpriseEdition feature={t_i18n('PIR')} />}
    </Suspense>
  );
};

export default PirRoot;
