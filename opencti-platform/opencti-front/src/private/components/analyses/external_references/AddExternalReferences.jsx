import React, { useState } from 'react';
import Button from '@common/button/Button';
import IconButton from '@common/button/IconButton';
import List from '@mui/material/List';
import ListItem from '@mui/material/ListItem';
import ListItemIcon from '@mui/material/ListItemIcon';
import ListItemText from '@mui/material/ListItemText';
import { Add } from '@mui/icons-material';
import Skeleton from '@mui/material/Skeleton';
import { useFormatter } from '../../../../components/i18n';
import Drawer from '../../common/drawer/Drawer';
import SearchInput from '../../../../components/SearchInput';
import { graphql } from 'react-relay';
import { QueryRenderer } from '../../../../relay/environment';
import AddExternalReferencesLines, { addExternalReferencesLinesQuery } from './AddExternalReferencesLines';

// The panels only load their first references: the picker asks the server which references are attached,
// to tick them whatever the panel has loaded. Ids only, up to the maximum page size of the platform.
export const addExternalReferencesAttachedQuery = graphql`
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

const AddExternalReferencesSkeleton = () => (
  <List>
    {Array.from(Array(20), (e, i) => (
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

const AddExternalReferences = ({
  stixCoreObjectOrStixCoreRelationshipId,
}) => {
  const { t_i18n } = useFormatter();
  const [open, setOpen] = useState(false);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [search, setSearch] = useState('');
  // References attached (true) or detached (false) in the picker since it was opened.
  // Kept here, not in the list, so that a new search does not lose them.
  const [toggled, setToggled] = useState({});

  const handleOpen = () => {
    // The attached references are read again from the server at each opening
    setToggled({});
    setOpen(true);
  };

  const handleToggled = (externalReferenceId, attached) => {
    setToggled((current) => ({ ...current, [externalReferenceId]: attached }));
  };

  const handleClose = () => {
    setOpen(false);
    setSearch('');
  };

  const handleSearch = (keyword) => {
    setSearch(keyword);
  };

  const paginationOptions = {
    search,
    orderBy: 'created_at',
    orderMode: 'desc',
    count: 20,
  };
  return (
    <>
      <IconButton
        variant="tertiary"
        size="small"
        aria-label="Add"
        onClick={handleOpen}
      >
        <Add />
      </IconButton>
      <Drawer
        title={t_i18n('Add external references')}
        open={open}
        onClose={handleClose}
        subHeader={{
          right: [(
            <Button
              onClick={() => setDialogOpen(true)}
              key="rightButton"
            >
              {t_i18n('Create')} {t_i18n('entity_External-Reference')}
            </Button>
          )],
          left: [(
            <SearchInput
              variant="inDrawer"
              onSubmit={handleSearch}
              key="leftInput"
            />
          )],
        }}
      >
        <QueryRenderer
          query={addExternalReferencesAttachedQuery}
          variables={{ id: stixCoreObjectOrStixCoreRelationshipId }}
          // Not from the cache: references may have been attached or removed elsewhere since the last opening
          fetchPolicy="network-only"
          render={({ props: attachedProps }) => {
            if (!attachedProps) {
              return <AddExternalReferencesSkeleton />;
            }
            const attachedIds = (attachedProps.stixObjectOrStixRelationship?.externalReferences?.edges ?? [])
              .map(({ node }) => node.id);
            const isAttached = (externalReferenceId) => toggled[externalReferenceId] ?? attachedIds.includes(externalReferenceId);
            return (
              <QueryRenderer
                query={addExternalReferencesLinesQuery}
                variables={paginationOptions}
                render={({ props }) => {
                  if (props) {
                    return (
                      <AddExternalReferencesLines
                        stixCoreObjectOrStixCoreRelationshipId={
                          stixCoreObjectOrStixCoreRelationshipId
                        }
                        isAttached={isAttached}
                        onToggled={handleToggled}
                        data={props}
                        paginationOptions={paginationOptions}
                        open={false}
                        openContextual={dialogOpen}
                        handleCloseContextual={() => setDialogOpen(false)}
                        search={search}
                      />
                    );
                  }
                  return <AddExternalReferencesSkeleton />;
                }}
              />
            );
          }}
        />
      </Drawer>
    </>
  );
};

export default AddExternalReferences;
