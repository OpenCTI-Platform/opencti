/*
Copyright (c) 2021-2025 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is
licensed under the OpenCTI Enterprise Edition License (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

https://github.com/OpenCTI-Platform/opencti/blob/master/LICENSE

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
*/

import Drawer from '@components/common/drawer/Drawer';
import { Button, Dialog, DialogBody, DialogContent, DialogFooter, DialogTitle, Paper } from '@filigran/design-system';
import { FormikHelpers } from 'formik';
import { useState } from 'react';
import { graphql } from 'react-relay';
import { RecordSourceSelectorProxy } from 'relay-runtime';
import CreateEntityControlledDial from '../../../../components/CreateEntityControlledDial';
import { useFormatter } from '../../../../components/i18n';
import useApiMutation from '../../../../utils/hooks/useApiMutation';
import { insertNode } from '../../../../utils/store';
import { PirsListQuery$variables } from '../__generated__/PirsListQuery.graphql';
import { PirCreationMutation } from './__generated__/PirCreationMutation.graphql';
import { PirCreationFormData, PirFormType, pirFormDataToMutationInput } from './pir-form-utils';
import PirCreationForm from './PirCreationForm';
import PirTypeChoice from './PirTypeChoice';

const pirCreateMutation = graphql`
  mutation PirCreationMutation($input: PirAddInput!) {
    pirAdd(input: $input) {
      ...Pirs_PirFragment
    }
  }
`;

interface PirCreationProps {
  paginationOptions: PirsListQuery$variables;
}

const PirCreation = ({ paginationOptions }: PirCreationProps) => {
  const { t_i18n } = useFormatter();
  // The creation opens on a dialog choosing the type of PIR; Next opens the steps, in a drawer.
  const [typeDialogOpen, setTypeDialogOpen] = useState(false);
  const [pirType, setPirType] = useState<PirFormType>('THREAT_CUSTOM');
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [createMutation] = useApiMutation<PirCreationMutation>(
    pirCreateMutation,
    undefined,
    { successMessage: `${t_i18n('entity_Pir')} ${t_i18n('successfully created')}` },
  );

  const handleOpenTypeDialog = () => {
    setPirType('THREAT_CUSTOM');
    setTypeDialogOpen(true);
  };
  const handleOpenDrawer = () => {
    setTypeDialogOpen(false);
    setDrawerOpen(true);
  };
  const handleCloseDrawer = () => setDrawerOpen(false);

  const submit = (data: PirCreationFormData, { setSubmitting }: FormikHelpers<PirCreationFormData>) => {
    const input = pirFormDataToMutationInput(data);
    createMutation({
      variables: { input },
      onCompleted: () => {
        setSubmitting(false);
        setDrawerOpen(false);
      },
      // The error is notified by useApiMutation: the drawer stays open with the input, Create can be tried again.
      onError: () => {
        setSubmitting(false);
      },
      updater: (store: RecordSourceSelectorProxy) => insertNode(
        store,
        'Pagination_pirs',
        paginationOptions,
        'pirAdd',
      ),
    });
  };

  return (
    <>
      <CreateEntityControlledDial
        entityType="Pir"
        onOpen={handleOpenTypeDialog}
      />

      <Dialog open={typeDialogOpen} onOpenChange={setTypeDialogOpen}>
        <DialogContent size="md">
          <DialogTitle>{t_i18n('Create a requirement')}</DialogTitle>
          <DialogBody>
            <Paper padding={24}>
              <PirTypeChoice value={pirType} onChange={setPirType} />
            </Paper>
          </DialogBody>
          <DialogFooter>
            <Button onClick={handleOpenDrawer}>{t_i18n('Next')}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Drawer
        open={drawerOpen}
        onClose={handleCloseDrawer}
        size="large"
        title={t_i18n('Create a requirement')}
        disableBackdropClose
      >
        {({ onClose }) => (
          <PirCreationForm
            pirType={pirType}
            onCancel={onClose}
            onSubmit={submit}
          />
        )}
      </Drawer>
    </>
  );
};

export default PirCreation;
