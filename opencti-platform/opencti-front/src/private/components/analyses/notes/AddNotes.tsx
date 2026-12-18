import Button from '@common/button/Button';
import Dialog from '@common/dialog/Dialog';
import { NotesLinesPaginationQuery$variables } from '@components/analyses/__generated__/NotesLinesPaginationQuery.graphql';
import Drawer from '@components/common/drawer/Drawer';
import { Add } from '@mui/icons-material';
import { List, ListItem, ListItemIcon, ListItemText, Skeleton } from '@mui/material';
import { IconButton } from '@filigran/design-system';
import { FunctionComponent, useEffect, useState } from 'react';
import { fetchQuery, graphql, useRelayEnvironment } from 'react-relay';
import { RecordSourceSelectorProxy } from 'relay-runtime';
import { useFormatter } from 'src/components/i18n';
import SearchInput from 'src/components/SearchInput';
import { QueryRenderer } from 'src/relay/environment';
import { insertNode } from 'src/utils/store';
import { AddNotesLinesQuery$data } from './__generated__/AddNotesLinesQuery.graphql';
import { AddNotesAttachedQuery } from './__generated__/AddNotesAttachedQuery.graphql';
import AddNotesLines, { addNotesLinesQuery } from './AddNotesLines';
import { NoteCreationForm } from './NoteCreation';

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
  const [open, setOpen] = useState<boolean>(false);
  const [dialogOpen, setDialogOpen] = useState<boolean>(false);
  const [search, setSearch] = useState<string>('');
  const updater = (store: RecordSourceSelectorProxy, key: string) => {
    // In the list of the drawer, and in the notes of the entity, where the new note is attached
    insertNode(store, 'Pagination_notes', { search }, key);
    insertNode(store, 'Pagination_notes', paginationOptions, key);
  };

  useEffect(() => {
    if (!open) return undefined;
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
  }, [open, stixCoreObjectOrStixCoreRelationshipId]);

  const handleOpen = () => {
    setAttachedIds(null);
    setToggled({});
    setOpen(true);
  };

  const handleClose = () => {
    setOpen(false);
    setSearch('');
  };

  const handleDialogOpen = () => {
    setDialogOpen(true);
  };

  const handleDialogClose = () => {
    setDialogOpen(false);
  };

  const handleSearch = (keyword: string) => {
    setSearch(keyword);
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
        subHeader={{
          right: [(
            <Button
              onClick={handleDialogOpen}
              key="rightButton"
            >
              {t_i18n('Create')} {t_i18n('entity_Note')}
            </Button>

          )],
          left: [(
            <SearchInput
              variant="noAnimation"
              onSubmit={handleSearch}
              key="leftInput"
            />
          )],
        }}
      >
        <QueryRenderer
          query={addNotesLinesQuery}
          variables={{
            search,
            count: 20,
          }}
          render={({ props }: { props: AddNotesLinesQuery$data }) => {
            if (props && attachedIds) {
              return (
                <AddNotesLines
                  stixCoreObjectOrStixCoreRelationshipId={
                    stixCoreObjectOrStixCoreRelationshipId
                  }
                  attachedIds={attachedIds}
                  toggled={toggled}
                  onToggled={(noteId: string, attached: boolean) => setToggled((current) => ({ ...current, [noteId]: attached }))}
                  data={props}
                  paginationOptions={paginationOptions}
                />
              );
            }
            return (
              <List>
                {Array.from(Array(20), (_, i) => (
                  <ListItem key={i} divider={true}>
                    <ListItemIcon>
                      <Skeleton
                        animation="wave"
                        variant="circular"
                        width={30}
                        height={30}
                      />
                    </ListItemIcon>
                    <ListItemText
                      primary={(
                        <Skeleton
                          animation="wave"
                          variant="rectangular"
                          width="90%"
                          height={15}
                          style={{ marginBottom: 10 }}
                        />
                      )}
                      secondary={(
                        <Skeleton
                          animation="wave"
                          variant="rectangular"
                          width="90%"
                          height={15}
                        />
                      )}
                    />
                  </ListItem>
                ))}
              </List>
            );
          }}
        />
      </Drawer>
      <Dialog
        open={dialogOpen}
        onClose={handleDialogClose}
        title={t_i18n('Create a note')}
      >
        <NoteCreationForm
          inputValue={search}
          updater={updater}
          onClose={handleDialogClose}
          objects={[stixCoreObjectOrStixCoreRelationshipId]}
          marginTop
        />
      </Dialog>
    </>
  );
};

export default AddNotes;
