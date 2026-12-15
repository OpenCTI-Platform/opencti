import React, { Suspense, useRef, useState } from 'react';
import { graphql, useLazyLoadQuery } from 'react-relay';
import { Checkbox } from '@filigran/design-system';
import { Add } from '@mui/icons-material';
import { Stack } from '@mui/material';
import Button from '@common/button/Button';
import IconButton from '@common/button/IconButton';
import {
  ExternalReferencesLinesPaginationQuery,
  ExternalReferencesLinesPaginationQuery$variables,
} from '@components/analyses/__generated__/ExternalReferencesLinesPaginationQuery.graphql';
import { ExternalReferencesLines_data$data } from '@components/analyses/__generated__/ExternalReferencesLines_data.graphql';
import { ExternalReferencesLine_node$data } from '@components/analyses/__generated__/ExternalReferencesLine_node.graphql';
import SearchInput from '../../../../components/SearchInput';
import DataTable from '../../../../components/dataGrid/DataTable';
import { DataTableProps, DataTableVariant } from '../../../../components/dataGrid/dataTableTypes';
import ItemIcon from '../../../../components/ItemIcon';
import { useFormatter } from '../../../../components/i18n';
import Loader, { LoaderVariant } from '../../../../components/Loader';
import useApiMutation from '../../../../utils/hooks/useApiMutation';
import { usePaginationLocalStorage } from '../../../../utils/hooks/useLocalStorage';
import { deleteNodeFromId, insertNode } from '../../../../utils/store';
import useQueryLoading from '../../../../utils/hooks/useQueryLoading';
import { UsePreloadedPaginationFragment } from '../../../../utils/hooks/usePreloadedPaginationFragment';
import Drawer from '../../common/drawer/Drawer';
import { externalReferencesLineFragment, externalReferencesLinesFragment, externalReferencesLinesQuery } from '../ExternalReferences';
import ExternalReferenceCreation from './ExternalReferenceCreation';
import { AddExternalReferencesAttachedQuery } from './__generated__/AddExternalReferencesAttachedQuery.graphql';
import { ExternalReferenceAddInput } from './__generated__/ExternalReferenceCreationMutation.graphql';
import { AddExternalReferencesRelationAddMutation } from './__generated__/AddExternalReferencesRelationAddMutation.graphql';
import { AddExternalReferencesRelationDeleteMutation } from './__generated__/AddExternalReferencesRelationDeleteMutation.graphql';

const LOCAL_STORAGE_KEY = 'addExternalReferences';

export const externalReferenceMutationRelationAdd = graphql`
  mutation AddExternalReferencesRelationAddMutation(
    $id: ID!
    $input: StixRefRelationshipAddInput!
  ) {
    externalReferenceEdit(id: $id) {
      relationAdd(input: $input) {
        id
        to {
          ... on ExternalReference {
            id
            ...ExternalReferenceLine_externalReference
          }
        }
      }
    }
  }
`;

export const externalReferenceMutationRelationDelete = graphql`
  mutation AddExternalReferencesRelationDeleteMutation(
    $id: ID!
    $fromId: StixRef!
    $relationship_type: String!
  ) {
    externalReferenceEdit(id: $id) {
      relationDelete(fromId: $fromId, relationship_type: $relationship_type) {
        id
      }
    }
  }
`;

// The panels only load their first references: the picker asks the server which references are attached,
// to tick them whatever the panel has loaded. Ids only, up to the maximum page size of the platform.
const addExternalReferencesAttachedQuery = graphql`
  query AddExternalReferencesAttachedQuery($id: String!) {
    stixObjectOrStixRelationship(id: $id) {
      ... on StixCoreObject {
        id
        externalReferences(first: 5000) {
          edges {
            node {
              id
            }
          }
        }
      }
      ... on StixCoreRelationship {
        id
        externalReferences(first: 5000) {
          edges {
            node {
              id
            }
          }
        }
      }
      ... on StixSightingRelationship {
        id
        externalReferences(first: 5000) {
          edges {
            node {
              id
            }
          }
        }
      }
    }
  }
`;

const dataColumns: DataTableProps['dataColumns'] = {
  source_name: { percentWidth: 30 },
  external_id: { percentWidth: 20 },
  url: { percentWidth: 30 },
  created: { percentWidth: 20 },
};

interface AddExternalReferencesTableProps {
  objectId: string;
  paginationOptions: ExternalReferencesLinesPaginationQuery$variables;
  initialValues: Record<string, unknown>;
  // References attached (true) or detached (false) since the picker was opened
  toggled: Record<string, boolean>;
  onToggle: (externalReferenceId: string, attach: boolean) => void;
}

// The references to pick from, ticked when attached to the object
const AddExternalReferencesTable = ({
  objectId,
  paginationOptions,
  initialValues,
  toggled,
  onToggle,
}: AddExternalReferencesTableProps) => {
  const [tableRootRef, setTableRootRef] = useState<HTMLDivElement | null>(null);
  // Not from the cache: references may have been attached or removed elsewhere since the last opening
  const attached = useLazyLoadQuery<AddExternalReferencesAttachedQuery>(
    addExternalReferencesAttachedQuery,
    { id: objectId },
    { fetchPolicy: 'network-only' },
  );
  const attachedIds = (attached.stixObjectOrStixRelationship?.externalReferences?.edges ?? [])
    .map((edge) => edge?.node.id);
  const isAttached = (externalReferenceId: string) => toggled[externalReferenceId] ?? attachedIds.includes(externalReferenceId);

  const queryRef = useQueryLoading<ExternalReferencesLinesPaginationQuery>(
    externalReferencesLinesQuery,
    { ...paginationOptions, count: 25 },
  );
  const preloadedPaginationProps = {
    linesQuery: externalReferencesLinesQuery,
    linesFragment: externalReferencesLinesFragment,
    queryRef,
  } as UsePreloadedPaginationFragment<ExternalReferencesLinesPaginationQuery>;

  return (
    <div style={{ flex: '1 0 0', overflow: 'hidden' }} ref={setTableRootRef}>
      {queryRef && (
        <DataTable
          disableToolBar
          disableNavigation
          // The checkbox tells whether the reference is attached
          disableLineSelection
          hideSearch
          hideFilters
          variant={DataTableVariant.inline}
          enableInfiniteScroll
          rootRef={tableRootRef ?? undefined}
          dataColumns={dataColumns}
          resolvePath={(data: ExternalReferencesLines_data$data) => data.externalReferences?.edges?.map((n) => n?.node)}
          storageKey={LOCAL_STORAGE_KEY}
          initialValues={initialValues}
          preloadedPaginationProps={preloadedPaginationProps}
          lineFragment={externalReferencesLineFragment}
          entityTypes={['External-Reference']}
          // The row is not focusable without navigation, so the checkbox is the keyboard entry point and needs the reference name
          icon={(externalReference: ExternalReferencesLine_node$data) => (
            <Stack direction="row" sx={{ gap: 1, alignItems: 'center' }}>
              <Checkbox checked={isAttached(externalReference.id)} aria-label={externalReference.source_name} />
              <ItemIcon type="External-Reference" size="small" />
            </Stack>
          )}
          onLineClick={(externalReference: ExternalReferencesLine_node$data) => onToggle(
            externalReference.id,
            !isAttached(externalReference.id),
          )}
        />
      )}
    </div>
  );
};

interface AddExternalReferencesProps {
  // The entity, relationship or sighting the references are attached to
  stixCoreObjectOrStixCoreRelationshipId: string;
}

// The "+" of the external references panel: attaches existing references, or a new one, to the object
const AddExternalReferences = ({ stixCoreObjectOrStixCoreRelationshipId: objectId }: AddExternalReferencesProps) => {
  const { t_i18n } = useFormatter();
  const [open, setOpen] = useState(false);
  const [creationOpen, setCreationOpen] = useState(false);
  // References attached (true) or detached (false) since the picker was opened.
  // Kept here, not in the table, so that a new search does not lose them.
  const [toggled, setToggled] = useState<Record<string, boolean>>({});
  // References being attached or detached: a second click before the server answers is ignored,
  // otherwise a double-click sends two detaches and the panel total is lowered twice
  const inFlight = useRef(new Set<string>());

  const initialValues = {
    searchTerm: '',
    sortBy: 'created',
    orderAsc: false,
  };
  const { viewStorage, paginationOptions, helpers } = usePaginationLocalStorage<ExternalReferencesLinesPaginationQuery$variables>(
    LOCAL_STORAGE_KEY,
    initialValues,
    true, // the picker lives in a drawer: keep its search and sort out of the overview URL
  );

  const [commitAdd] = useApiMutation<AddExternalReferencesRelationAddMutation>(externalReferenceMutationRelationAdd);
  const [commitDelete] = useApiMutation<AddExternalReferencesRelationDeleteMutation>(externalReferenceMutationRelationDelete);

  const handleOpen = () => {
    // The attached references are read again from the server at each opening
    setToggled({});
    setOpen(true);
  };
  const handleClose = () => {
    setOpen(false);
    // Each opening starts from an empty search, as before
    helpers.handleSearch('');
  };
  const markToggled = (externalReferenceId: string, attached: boolean) => {
    setToggled((current) => ({ ...current, [externalReferenceId]: attached }));
  };

  const handleToggle = (externalReferenceId: string, attach: boolean) => {
    if (inFlight.current.has(externalReferenceId)) return;
    inFlight.current.add(externalReferenceId);
    const release = () => {
      inFlight.current.delete(externalReferenceId);
    };
    if (!attach) {
      commitDelete({
        variables: {
          id: externalReferenceId,
          fromId: objectId,
          relationship_type: 'external-reference',
        },
        // The reference leaves the panel, and its total, even if the panel has not loaded it: the "Show more" count stays right
        updater: (store) => deleteNodeFromId(
          store,
          objectId,
          'Pagination_externalReferences',
          undefined,
          externalReferenceId,
          { decrementWhenNotLoaded: true },
        ),
        onCompleted: () => {
          release();
          markToggled(externalReferenceId, false);
        },
        onError: release,
      });
      return;
    }
    const input = {
      fromId: objectId,
      relationship_type: 'external-reference',
    };
    commitAdd({
      variables: { id: externalReferenceId, input },
      // The reference attached goes at the top of the panel list, when the panel is mounted
      updater: (store) => insertNode(
        store,
        'Pagination_externalReferences',
        undefined,
        'externalReferenceEdit',
        objectId,
        'relationAdd',
        { input },
        'to',
      ),
      onCompleted: () => {
        release();
        markToggled(externalReferenceId, true);
      },
      onError: release,
    });
  };

  // A reference created from the picker is attached to the object.
  // The creation gives the reference created, typed as its input: its id is only there once created.
  const handleCreate = (externalReference: ExternalReferenceAddInput | null | undefined) => {
    const createdId = (externalReference as { id?: string } | null | undefined)?.id;
    if (createdId) {
      handleToggle(createdId, true);
    }
  };

  return (
    <>
      <IconButton
        variant="tertiary"
        size="small"
        aria-label={t_i18n('Add')}
        onClick={handleOpen}
      >
        <Add />
      </IconButton>
      <Drawer
        title={t_i18n('Add external references')}
        open={open}
        onClose={handleClose}
        subHeader={{
          left: [(
            <SearchInput
              variant="inDrawer"
              keyword={viewStorage.searchTerm}
              onSubmit={helpers.handleSearch}
              key="leftInput"
            />
          )],
          right: [(
            <Button onClick={() => setCreationOpen(true)} key="rightButton">
              {t_i18n('Create')} {t_i18n('entity_External-Reference')}
            </Button>
          )],
        }}
      >
        <>
          {open && (
            <Suspense fallback={<Loader variant={LoaderVariant.inElement} />}>
              <AddExternalReferencesTable
                objectId={objectId}
                paginationOptions={paginationOptions}
                initialValues={initialValues}
                toggled={toggled}
                onToggle={handleToggle}
              />
            </Suspense>
          )}
          <ExternalReferenceCreation
            display={false}
            contextual={true}
            openContextual={creationOpen}
            handleCloseContextual={() => setCreationOpen(false)}
            inputValue={viewStorage.searchTerm}
            paginationOptions={{ ...paginationOptions, count: 25 }}
            onCreate={handleCreate}
          />
        </>
      </Drawer>
    </>
  );
};

export default AddExternalReferences;
