import React from 'react';
import { graphql, useFragment } from 'react-relay';
import { Link } from 'react-router';
import { Tooltip, TooltipContent } from '@filigran/design-system';
import TooltipTrigger from '../../../../components/common/tooltip/TooltipTrigger';
import { OpenInBrowserOutlined } from '@mui/icons-material';
import { ListItemButton, Stack } from '@mui/material';
import List from '@mui/material/List';
import ListItem from '@mui/material/ListItem';
import ListItemIcon from '@mui/material/ListItemIcon';
import ListItemText from '@mui/material/ListItemText';
import IconButton from '@common/button/IconButton';
import { FileLine_file$data } from '@components/common/files/__generated__/FileLine_file.graphql';
import ItemIcon from '../../../../components/ItemIcon';
import { useFormatter } from '../../../../components/i18n';
import Security from '../../../../utils/Security';
import { KNOWLEDGE_KNENRICHMENT, KNOWLEDGE_KNUPDATE, KNOWLEDGE_KNUPLOAD } from '../../../../utils/hooks/useGranted';
import { EMPTY_VALUE } from '../../../../utils/String';
import { isNotEmptyField } from '../../../../utils/utils';
import FileLine from '../../common/files/FileLine';
import FileUploader from '../../common/files/FileUploader';
import ExternalReferenceEnrichment from './ExternalReferenceEnrichment';
import ExternalReferencePopover from './ExternalReferencePopover';
import { ExternalReferenceLine_externalReference$key } from './__generated__/ExternalReferenceLine_externalReference.graphql';

// Room kept on the right of the text for the action buttons
const BUTTON_CONTAINER_WIDTH = 180;

const ellipsisSx = {
  overflow: 'hidden',
  textOverflow: 'ellipsis',
  whiteSpace: 'nowrap',
};

export const externalReferenceLineFragment = graphql`
  fragment ExternalReferenceLine_externalReference on ExternalReference {
    id
    source_name
    description
    url
    hash
    fileId
    entity_type
    external_id
    importFiles(first: 500) {
      edges {
        node {
          id
          lastModified
          ...FileLine_file
          metaData {
            mimetype
            external_reference_id
          }
        }
      }
    }
  }
`;

// Import of the files attached to the references: only offered where the panel has an import form (entity overview)
export interface ExternalReferenceFileImport {
  // Import connectors by mime type, as scopesConn computes them
  connectorsPerFormat: Record<string, { data: { name: string; active: boolean } }[]>;
  onOpenImport: (file: FileLine_file$data | undefined) => void;
}

interface ExternalReferenceLineProps {
  externalReference: ExternalReferenceLine_externalReference$key;
  // The entity, relationship or sighting the reference is attached to
  objectId: string;
  // Opens the confirmation of the removal of the reference from the object
  onRemove: () => void;
  // Opens the confirmation before browsing the url
  onBrowse: (url: string) => void;
  // A file was uploaded or deleted: the panel refetches its references
  onFilesChange: () => void;
  fileImport?: ExternalReferenceFileImport;
}

const TextWithTooltip = ({ text }: { text: string }) => (
  <Tooltip>
    <TooltipTrigger asChild>
      <span>{text}</span>
    </TooltipTrigger>
    <TooltipContent>{text}</TooltipContent>
  </Tooltip>
);

const ExternalReferenceLine = ({
  externalReference: externalReferenceKey,
  objectId,
  onRemove,
  onBrowse,
  onFilesChange,
  fileImport,
}: ExternalReferenceLineProps) => {
  const { t_i18n } = useFormatter();
  const externalReference = useFragment(externalReferenceLineFragment, externalReferenceKey);
  const { id, url, description, external_id, source_name } = externalReference;
  const isFileAttached = isNotEmptyField(externalReference.fileId);
  // Browse and enrichment are offered for a link, not once the link was downloaded as a file
  const isBrowsable = isNotEmptyField(url) && !isFileAttached;
  // Files of a link can be imported, where the panel offers it
  const canImportFiles = !!fileImport && isBrowsable;
  const name = `${source_name} ${external_id ? `(${external_id})` : ''}`.trim();
  let secondary: string;
  if (url && url.length > 0) {
    secondary = url;
  } else if (description && description.length > 0) {
    secondary = description;
  } else {
    secondary = EMPTY_VALUE;
  }
  const files = externalReference.importFiles?.edges ?? [];
  return (
    <>
      <ListItem
        dense={true}
        divider={true}
        disablePadding
        secondaryAction={(
          <Stack direction="row" sx={{ gap: 0.5 }}>
            {isBrowsable && (
              <IconButton
                onClick={() => onBrowse(url ?? '')}
                color="primary"
                tooltip={t_i18n('Browse the link')}
                aria-label={t_i18n('Browse the link')}
              >
                <OpenInBrowserOutlined />
              </IconButton>
            )}
            {!isFileAttached && (
              <Security needs={[KNOWLEDGE_KNUPLOAD]}>
                <FileUploader entityId={id} onUploadSuccess={onFilesChange} />
              </Security>
            )}
            {isBrowsable && (
              <Security needs={[KNOWLEDGE_KNENRICHMENT]}>
                <ExternalReferenceEnrichment externalReferenceId={id} />
              </Security>
            )}
            <Security needs={[KNOWLEDGE_KNUPDATE]}>
              <ExternalReferencePopover
                id={id}
                objectId={objectId}
                isExternalReferenceAttachment={isFileAttached}
                handleRemove={onRemove}
                variant="inLine"
              />
            </Security>
          </Stack>
        )}
      >
        <ListItemButton
          component={Link}
          to={`/dashboard/analyses/external_references/${id}`}
          sx={{ '&.MuiListItemButton-root': { paddingRight: `${BUTTON_CONTAINER_WIDTH}px` } }}
        >
          <ListItemIcon>
            <ItemIcon type="External-Reference" />
          </ListItemIcon>
          <ListItemText
            primary={<TextWithTooltip text={name} />}
            secondary={<TextWithTooltip text={secondary} />}
            slotProps={{ primary: { sx: ellipsisSx }, secondary: { sx: ellipsisSx } }}
          />
        </ListItemButton>
      </ListItem>
      {/* Attached files: indented under their reference, as nested rows */}
      {files.length > 0 && (
        <List sx={{ pl: 3 }}>
          {files.map((file) => file?.node && (
            <FileLine
              key={file.node.id}
              dense={true}
              file={file.node}
              nested={true}
              onDelete={onFilesChange}
              isExternalReferenceAttachment={isFileAttached}
              {...(canImportFiles
                ? {
                    workNested: true,
                    connectors: fileImport.connectorsPerFormat[file.node.metaData?.mimetype ?? ''],
                    handleOpenImport: fileImport.onOpenImport,
                  }
                : { disableImport: true })}
            />
          ))}
        </List>
      )}
    </>
  );
};

export default ExternalReferenceLine;
