import Button from '@common/button/Button';
import Dialog from '@common/dialog/Dialog';
import { NotesLines_data$data } from '@components/analyses/__generated__/NotesLines_data.graphql';
import { NotesLinesPaginationQuery, NotesLinesPaginationQuery$variables } from '@components/analyses/__generated__/NotesLinesPaginationQuery.graphql';
import { NotesLine_node$data } from '@components/analyses/__generated__/NotesLine_node.graphql';
import Drawer from '@components/common/drawer/Drawer';
import { notesLineFragment, notesLinesFragment, notesLinesQuery } from '@components/analyses/Notes';
import { Add } from '@mui/icons-material';
import { Stack } from '@mui/material';
import { Checkbox, IconButton } from '@filigran/design-system';
import { FunctionComponent, Suspense, useEffect, useMemo, useRef, useState } from 'react';
import { fetchQuery, graphql, useRelayEnvironment } from 'react-relay';
import { RecordSourceSelectorProxy } from 'relay-runtime';
import DataTable from 'src/components/dataGrid/DataTable';
import { DataTableProps, DataTableVariant } from 'src/components/dataGrid/dataTableTypes';
import { useFormatter } from 'src/components/i18n';
import ItemIcon from 'src/components/ItemIcon';
import Loader, { LoaderVariant } from 'src/components/Loader';
import useApiMutation from 'src/utils/hooks/useApiMutation';
import { usePaginationLocalStorage } from 'src/utils/hooks/useLocalStorage';
import { UsePreloadedPaginationFragment } from 'src/utils/hooks/usePreloadedPaginationFragment';
import useQueryLoading from 'src/utils/hooks/useQueryLoading';
import { deleteNodeFromId, insertNode } from 'src/utils/store';
import { AddNotesAttachedQuery } from './__generated__/AddNotesAttachedQuery.graphql';
import { AddNotesRelationAddMutation } from './__generated__/AddNotesRelationAddMutation.graphql';
import { AddNotesRelationDeleteMutation } from './__generated__/AddNotesRelationDeleteMutation.graphql';
import { NoteCreationForm } from './NoteCreation';

const LOCAL_STORAGE_KEY = 'addNotes';

export const noteLinesMutationRelationAdd = graphql`
  mutation AddNotesRelationAddMutation(
    $id: ID!
    $input: StixRefRelationshipAddInput!
  ) {
    noteEdit(id: $id) {
      relationAdd(input: $input) {
        id
        from {
          ...StixCoreObjectOrStixCoreRelationshipNoteCard_node
        }
      }
    }
  }
`;

export const noteMutationRelationDelete = graphql`
  mutation AddNotesRelationDeleteMutation(
    $id: ID!
    $toId: StixRef!
    $relationship_type: String!
  ) {
    noteEdit(id: $id) {
      relationDelete(toId: $toId, relationship_type: $relationship_type) {
        id
      }
    }
  }
`;

// The panel only loads its first notes: the picker asks the server which notes are attached,
// to tick them whatever the panel has loaded. Ids only.
const addNotesAttachedQuery = graphql`
  query AddNotesAttachedQuery($filters: FilterGroup) {
    notes(first: 5000, filters: $filters) {
      edges {
        node {
          id
        }
      }
    }
  }
`;

const dataColumns: DataTableProps['dataColumns'] = {
  attribute_abstract: { percentWidth: 25 },
  content: { percentWidth: 30 },
  createdBy: { percentWidth: 15, isSortable: false },
  objectMarking: { percentWidth: 15, isSortable: false },
  created: { percentWidth: 15 },
};

interface AddNotesTableProps {
  paginationOptions: NotesLinesPaginationQuery$variables;
  initialValues: Record<string, unknown>;
  isAttached: (noteId: string) => boolean;
  onToggle: (noteId: string, attach: boolean) => void;
  onOpenCreation: () => void;
}

// The notes to pick from, ticked when attached to the object
const AddNotesTable = ({
  paginationOptions,
  initialValues,
  isAttached,
  onToggle,
  onOpenCreation,
}: AddNotesTableProps) => {
  const { t_i18n } = useFormatter();
  const queryRef = useQueryLoading<NotesLinesPaginationQuery>(
    notesLinesQuery,
    { ...paginationOptions, count: 25 },
  );
  const preloadedPaginationProps = {
    linesQuery: notesLinesQuery,
    linesFragment: notesLinesFragment,
    queryRef,
  } as UsePreloadedPaginationFragment<NotesLinesPaginationQuery>;
  const [tableRootRef, setTableRootRef] = useState<HTMLDivElement | null>(null);

  if (!queryRef) return <Loader variant={LoaderVariant.inElement} />;
  return (
    // The padding keeps the focus ring of the search and filters from being cut by the hidden overflow
    <div style={{ flex: '1 0 0', overflow: 'hidden', padding: '4px 4px 0' }} ref={setTableRootRef}>
      <Suspense fallback={<Loader variant={LoaderVariant.inElement} />}>
        <DataTable
          disableToolBar
          disableNavigation
          // The checkbox tells whether the note is attached
          disableLineSelection
          variant={DataTableVariant.inline}
          enableInfiniteScroll
          rootRef={tableRootRef ?? undefined}
          dataColumns={dataColumns}
          resolvePath={(data: NotesLines_data$data) => data.notes?.edges?.map((n) => n?.node)}
          storageKey={LOCAL_STORAGE_KEY}
          initialValues={initialValues}
          preloadedPaginationProps={preloadedPaginationProps}
          lineFragment={notesLineFragment}
          entityTypes={['Note']}
          createButton={(
            <Button onClick={onOpenCreation}>
              {t_i18n('Create')} {t_i18n('entity_Note')}
            </Button>
          )}
          // The row is not focusable without navigation, so the checkbox is the keyboard entry point and needs the note name
          icon={(note: NotesLine_node$data) => (
            <Stack direction="row" sx={{ gap: 1, alignItems: 'center' }}>
              <Checkbox checked={isAttached(note.id)} aria-label={note.attribute_abstract ?? note.id} />
              <ItemIcon type="Note" size="small" />
            </Stack>
          )}
          onLineClick={(note: NotesLine_node$data) => onToggle(note.id, !isAttached(note.id))}
        />
      </Suspense>
    </div>
  );
};

interface AddNotesProps {
  stixCoreObjectOrStixCoreRelationshipId: string;
  paginationOptions: NotesLinesPaginationQuery$variables;
}

const AddNotes: FunctionComponent<AddNotesProps> = ({
  stixCoreObjectOrStixCoreRelationshipId,
  paginationOptions,
}) => {
  const { t_i18n } = useFormatter();
  const environment = useRelayEnvironment();
  // Notes attached to the object, read from the server at each opening
  const [attachedIds, setAttachedIds] = useState<string[] | null>(null);
  // Notes attached (true) or detached (false) since the picker was opened
  const [toggled, setToggled] = useState<Record<string, boolean>>({});
  // Notes being attached or detached: a second click before the server answers is ignored
  const inFlight = useRef(new Set<string>());
  const [open, setOpen] = useState<boolean>(false);
  const [dialogOpen, setDialogOpen] = useState<boolean>(false);

  const initialValues = {
    searchTerm: '',
    sortBy: 'created',
    orderAsc: false,
  };
  const { viewStorage, paginationOptions: pickerPaginationOptions, helpers } = usePaginationLocalStorage<NotesLinesPaginationQuery$variables>(
    LOCAL_STORAGE_KEY,
    initialValues,
    true, // the picker lives in a drawer: keep its search and sort out of the overview URL
  );

  const [commitAdd] = useApiMutation<AddNotesRelationAddMutation>(noteLinesMutationRelationAdd);
  const [commitDelete] = useApiMutation<AddNotesRelationDeleteMutation>(noteMutationRelationDelete);

  const attachedSet = useMemo(() => new Set(attachedIds ?? []), [attachedIds]);
  const isAttached = (noteId: string) => toggled[noteId] ?? attachedSet.has(noteId);

  // Read again when the creation dialog closes: a note created from the picker is attached to the object
  useEffect(() => {
    if (!open || dialogOpen) return undefined;
    let cancelled = false;
    fetchQuery<AddNotesAttachedQuery>(
      environment,
      addNotesAttachedQuery,
      {
        filters: {
          mode: 'and',
          filters: [{ key: ['objects'], values: [stixCoreObjectOrStixCoreRelationshipId], operator: 'eq' }],
          filterGroups: [],
        },
      },
      { fetchPolicy: 'network-only' },
    ).toPromise().then((data) => {
      if (!cancelled) {
        setAttachedIds((data?.notes?.edges ?? []).flatMap((edge) => (edge?.node ? [edge.node.id] : [])));
      }
    });
    return () => {
      cancelled = true;
    };
  }, [open, dialogOpen, stixCoreObjectOrStixCoreRelationshipId]);

  const updater = (store: RecordSourceSelectorProxy, key: string) => {
    // In the list of the drawer, and in the notes of the entity, where the new note is attached
    insertNode(store, 'Pagination_notes', { ...pickerPaginationOptions, count: 25 }, key);
    insertNode(store, 'Pagination_notes', paginationOptions, key);
  };

  const handleOpen = () => {
    setAttachedIds(null);
    setToggled({});
    setOpen(true);
  };

  const handleClose = () => {
    setOpen(false);
    // Each opening starts from an empty search
    helpers.handleSearch('');
  };

  const markToggled = (noteId: string, attached: boolean) => {
    setToggled((current) => ({ ...current, [noteId]: attached }));
  };

  const handleToggle = (noteId: string, attach: boolean) => {
    if (inFlight.current.has(noteId)) return;
    inFlight.current.add(noteId);
    const release = () => {
      inFlight.current.delete(noteId);
    };
    if (!attach) {
      commitDelete({
        variables: {
          id: noteId,
          toId: stixCoreObjectOrStixCoreRelationshipId,
          relationship_type: 'object',
        },
        // The note leaves the panel, and its total, even if the panel has not loaded it: the "Show more" count stays right.
        // With a search active, a note not loaded may not be one of the matches: the total is left as it is
        updater: (store) => deleteNodeFromId(
          store,
          store.getRoot().getDataID(),
          'Pagination_notes',
          paginationOptions,
          noteId,
          { decrementWhenNotLoaded: !paginationOptions.search },
        ),
        onCompleted: () => {
          release();
          markToggled(noteId, false);
        },
        onError: release,
      });
      return;
    }
    const input = {
      toId: stixCoreObjectOrStixCoreRelationshipId,
      relationship_type: 'object',
    };
    commitAdd({
      variables: { id: noteId, input },
      updater: (store) => insertNode(
        store,
        'Pagination_notes',
        paginationOptions,
        'noteEdit',
        null,
        'relationAdd',
        { input },
        'from',
      ),
      onCompleted: () => {
        release();
        markToggled(noteId, true);
      },
      onError: release,
    });
  };

  return (
    <>
      <IconButton
        variant="default"
        priority="tertiary"
        size="sm"
        aria-label={t_i18n('Add')}
        onClick={handleOpen}
        icon={(
          <Add
            fontSize="small"
          />
        )}
      />
      <Drawer
        open={open}
        onClose={handleClose}
        title={t_i18n('Add notes')}
      >
        <>
          {open && (attachedIds
            ? (
                <AddNotesTable
                  paginationOptions={pickerPaginationOptions}
                  initialValues={initialValues}
                  isAttached={isAttached}
                  onToggle={handleToggle}
                  onOpenCreation={() => setDialogOpen(true)}
                />
              )
            : <Loader variant={LoaderVariant.inElement} />)}
        </>
      </Drawer>
      <Dialog
        open={dialogOpen}
        onClose={() => setDialogOpen(false)}
        title={t_i18n('Create a note')}
      >
        <NoteCreationForm
          inputValue={viewStorage.searchTerm}
          updater={updater}
          onClose={() => setDialogOpen(false)}
          objects={[stixCoreObjectOrStixCoreRelationshipId]}
          marginTop
        />
      </Dialog>
    </>
  );
};

export default AddNotes;
