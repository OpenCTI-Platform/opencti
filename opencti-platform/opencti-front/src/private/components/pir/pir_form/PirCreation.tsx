/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import Dialog from '@common/dialog/Dialog';
import { useState } from 'react';
import { graphql } from 'react-relay';
import { RecordSourceSelectorProxy } from 'relay-runtime';
import CreateEntityControlledDial from '../../../../components/CreateEntityControlledDial';
import { useFormatter } from '../../../../components/i18n';
import useApiMutation from '../../../../utils/hooks/useApiMutation';
import { insertNode } from '../../../../utils/store';
import { PirsListQuery$variables } from '../__generated__/PirsListQuery.graphql';
import { PirCreationMutation } from './__generated__/PirCreationMutation.graphql';
import { PirCreationFormData, pirFormDataToMutationInput } from './pir-form-utils';
import PirCreationForm from './PirCreationForm';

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
  const [dialogOpen, setDialogOpen] = useState(false);
  const [createMutation] = useApiMutation<PirCreationMutation>(
    pirCreateMutation,
    undefined,
    { successMessage: `${t_i18n('entity_Pir')} ${t_i18n('successfully created')}` },
  );

  const handleOpenDialog = () => setDialogOpen(true);
  const handleCloseDialog = () => setDialogOpen(false);

  const submit = (data: PirCreationFormData) => {
    const input = pirFormDataToMutationInput(data);
    createMutation({
      variables: { input },
      onCompleted: () => {
        setDialogOpen(false);
      },
      onError: () => {
        setDialogOpen(false);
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
        onOpen={handleOpenDialog}
      />

      <Dialog
        open={dialogOpen}
        onClose={handleCloseDialog}
        size="large"
        title={t_i18n('Create priority intelligence requirement')}
      >
        <PirCreationForm
          onCancel={handleCloseDialog}
          onSubmit={submit}
        />
      </Dialog>
    </>
  );
};

export default PirCreation;
