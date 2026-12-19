/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import React from 'react';
import PlaybookEditionForm, { playbookEditionFormQuery } from '@components/data/playbooks/PlaybookEditionForm';
import Drawer from '@components/common/drawer/Drawer';
import { PlaybookEditionFormQuery } from '@components/data/playbooks/__generated__/PlaybookEditionFormQuery.graphql';
import useQueryLoading from '../../../../utils/hooks/useQueryLoading';
import EditEntityControlledDial from '../../../../components/EditEntityControlledDial';
import { useFormatter } from '../../../../components/i18n';

const PlaybookEdition = ({ id }: { id: string }) => {
  const queryRef = useQueryLoading<PlaybookEditionFormQuery>(playbookEditionFormQuery, { id });
  const { t_i18n } = useFormatter();

  return (
    <Drawer
      title={t_i18n('Update a playbook')}
      controlledDial={EditEntityControlledDial}
    >
      {queryRef && (
        <React.Suspense fallback={<div />}>
          <PlaybookEditionForm
            queryRef={queryRef}
          />
        </React.Suspense>
      )}
    </Drawer>
  );
};

export default PlaybookEdition;
