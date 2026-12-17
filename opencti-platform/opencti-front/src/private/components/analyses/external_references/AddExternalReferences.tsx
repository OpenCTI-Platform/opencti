import React, { Suspense, useEffect, useMemo, useRef, useState } from 'react';
import { graphql, PreloadedQuery, usePreloadedQuery, useQueryLoader } from 'react-relay';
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
import { MESSAGING$ } from '../../../../relay/environment';
import Drawer from '../../common/drawer/Drawer';
import { externalReferencesLineFragment, externalReferencesLinesFragment, externalReferencesLinesQuery } from '../ExternalReferences';
import ExternalReferenceCreation from './ExternalReferenceCreation';
import { AddExternalReferencesAttachedQuery } from './__generated__/AddExternalReferencesAttachedQuery.graphql';
import { ExternalReferenceCreationMutation$data } from './__generated__/ExternalReferenceCreationMutation.graphql';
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
  // Opens the creation of a new reference
  onOpenCreation: () => void;
}

interface AddExternalReferencesTableContentProps extends Omit<AddExternalReferencesTableProps, 'objectId' | 'paginationOptions'> {
  attachedQueryRef: PreloadedQuery<AddExternalReferencesAttachedQuery>;
  preloadedPaginationProps: UsePreloadedPaginationFragment<ExternalReferencesLinesPaginationQuery>;
}

// The table, once the attached references are known
const AddExternalReferencesTableContent = ({
  attachedQueryRef,
  preloadedPaginationProps,
  initialValues,
  toggled,
  onToggle,
  onOpenCreation,
}: AddExternalReferencesTableContentProps) => {
  const { t_i18n } = useFormatter();
  const [tableRootRef, setTableRootRef] = useState<HTMLDivElement | null>(null);
  const attached = usePreloadedQuery(addExternalReferencesAttachedQuery, attachedQueryRef);
  // Read for every row at each render: a Set, built once per answer
  const attachedIds = useMemo(
    () => new Set((attached.stixObjectOrStixRelationship?.externalReferences?.edges ?? []).map((edge) => edge?.node.id)),
    [attached],
  );
  const isAttached = (externalReferenceId: string) => toggled[externalReferenceId] ?? attachedIds.has(externalReferenceId);

  return (
    <div style={{ flex: '1 0 0', overflow: 'hidden' }} ref={setTableRootRef}>
      <DataTable
        disableToolBar
        disableNavigation
        // The checkbox tells whether the reference is attached
        disableLineSelection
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
        createButton={(
          <Button onClick={onOpenCreation}>
            {t_i18n('Create')} {t_i18n('entity_External-Reference')}
          </Button>
        )}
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
    </div>
  );
};

// The references to pick from, ticked when attached to the object.
// The attached references and the references to pick from are asked at the same time, without waiting for each other.
const AddExternalReferencesTable = ({
  objectId,
  paginationOptions,
  ...contentProps
}: AddExternalReferencesTableProps) => {
  // Not from the cache: references may have been attached or removed elsewhere since the last opening
  const [attachedQueryRef, loadAttached] = useQueryLoader<AddExternalReferencesAttachedQuery>(addExternalReferencesAttachedQuery);
  useEffect(() => {
    loadAttached({ id: objectId }, { fetchPolicy: 'network-only' });
  }, [objectId]);

  const queryRef = useQueryLoading<ExternalReferencesLinesPaginationQuery>(
    externalReferencesLinesQuery,
    { ...paginationOptions, count: 25 },
  );
  const preloadedPaginationProps = {
    linesQuery: externalReferencesLinesQuery,
    linesFragment: externalReferencesLinesFragment,
    queryRef,
  } as UsePreloadedPaginationFragment<ExternalReferencesLinesPaginationQuery>;

  if (!attachedQueryRef || !queryRef) return <Loader variant={LoaderVariant.inElement} />;
  return (
    <Suspense fallback={<Loader variant={LoaderVariant.inElement} />}>
      <AddExternalReferencesTableContent
        attachedQueryRef={attachedQueryRef}
        preloadedPaginationProps={preloadedPaginationProps}
        {...contentProps}
      />
    </Suspense>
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

  // onAttached: called once the server has attached the reference
  const handleToggle = (externalReferenceId: string, attach: boolean, onAttached?: () => void) => {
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
        onAttached?.();
      },
      onError: release,
    });
  };

  // A reference created from the picker is attached to the object: the user is told once both are done
  const handleCreated = (data: ExternalReferenceCreationMutation$data) => {
    const createdId = data.externalReferenceAdd?.id;
    if (createdId) {
      handleToggle(createdId, true, () => MESSAGING$.notifySuccess(t_i18n('External reference created and added')));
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
                onOpenCreation={() => setCreationOpen(true)}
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
            creationCallback={handleCreated}
            hideSuccessMessage
          />
        </>
      </Drawer>
    </>
  );
};

export default AddExternalReferences;
