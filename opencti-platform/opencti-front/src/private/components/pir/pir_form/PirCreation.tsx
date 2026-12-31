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

import Button from '@common/button/Button';
import { Drawer, DrawerContent, DrawerHeader, DrawerTrigger } from '@filigran/design-system';
import { ComponentProps, ComponentType, CSSProperties, useState } from 'react';
import { useTheme } from '@mui/material/styles';
import Backdrop from '@mui/material/Backdrop';
import { graphql } from 'react-relay';
import { RecordSourceSelectorProxy } from 'relay-runtime';
import { useFormatter } from '../../../../components/i18n';
import useApiMutation from '../../../../utils/hooks/useApiMutation';
import { insertNode } from '../../../../utils/store';
import useDraftContext from '../../../../utils/hooks/useDraftContext';
import { useGetCurrentUserAccessRight } from '../../../../utils/authorizedMembers';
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

// FDS-WORKAROUND #71: the library types leave `modal` out, the component forwards it to Radix.
const NonModalDrawer = Drawer as ComponentType<ComponentProps<typeof Drawer> & { modal: false }>;

// The popups of the filter editor that close themselves on Escape, the date pickers included.
const MUI_POPUPS = '.MuiPopover-root, .MuiPopper-root, .MuiDialog-root';

interface PirCreationProps {
  paginationOptions: PirsListQuery$variables;
}

/**
 * Button that opens the creation of a PIR in a drawer, and the mutation that creates it.
 */
const PirCreation = ({ paginationOptions }: PirCreationProps) => {
  const { t_i18n } = useFormatter();
  // The app layers the library overlays above the MUI ones, which would open the popups of the
  // filter editor behind the drawer: this drawer goes just under them.
  const drawerZIndex = useTheme().zIndex.modal - 1;
  const [drawerOpen, setDrawerOpen] = useState(false);
  // In a draft, creating needs the right to edit it.
  const draftContext = useDraftContext();
  const { canEdit } = useGetCurrentUserAccessRight(draftContext?.currentUserAccessRight);
  const [createMutation, creating] = useApiMutation<PirCreationMutation>(
    pirCreateMutation,
    undefined,
    { successMessage: `${t_i18n('entity_Pir')} ${t_i18n('successfully created')}` },
  );

  /**
   * Creates the PIR, adds it to the list and closes the drawer.
   */
  const submit = (data: PirCreationFormData) => {
    const input = pirFormDataToMutationInput(data);
    createMutation({
      variables: { input },
      onCompleted: () => {
        setDrawerOpen(false);
      },
      updater: (store: RecordSourceSelectorProxy) => insertNode(
        store,
        'Pagination_pirs',
        paginationOptions,
        'pirAdd',
      ),
    });
  };

  if (draftContext && !canEdit) return null;

  // FDS-WORKAROUND #71: a modal drawer blocks the MUI popups of the filter editor.
  return (
    <NonModalDrawer
      modal={false}
      open={drawerOpen}
      onOpenChange={setDrawerOpen}
    >
      <DrawerTrigger asChild>
        <Button data-testid="create-pir-button">
          {t_i18n('Create {entity_type}', { values: { entity_type: t_i18n('entity_Pir') } })}
        </Button>
      </DrawerTrigger>

      {/* A non-modal drawer has no scrim of its own. */}
      <Backdrop
        open={drawerOpen}
        onClick={() => !creating && setDrawerOpen(false)}
        sx={{ zIndex: drawerZIndex - 1 }}
      />

      <DrawerContent
        busy={creating}
        style={{ '--fds-z-overlay': drawerZIndex } as CSSProperties}
        // The popups of the filter editor are outside of the drawer: using them must not close it.
        onInteractOutside={(event) => event.preventDefault()}
        onEscapeKeyDown={(event) => {
          const target = event.target as HTMLElement;
          if (target.closest(MUI_POPUPS) || target.getAttribute('aria-expanded') === 'true') {
            event.preventDefault();
          }
        }}
      >
        <DrawerHeader
          title={t_i18n('Create priority intelligence requirement')}
          closeLabel={t_i18n('Close')}
        />
        <PirCreationForm
          submitting={creating}
          onSubmit={submit}
        />
      </DrawerContent>
    </NonModalDrawer>
  );
};

export default PirCreation;
