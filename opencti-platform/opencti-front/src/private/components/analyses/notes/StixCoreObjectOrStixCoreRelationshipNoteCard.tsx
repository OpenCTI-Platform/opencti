import { FunctionComponent, useState } from 'react';
import { graphql, useFragment } from 'react-relay';
import { Link } from 'react-router';
import { ExpandLessOutlined, ExpandMoreOutlined, OpenInNewOutlined } from '@mui/icons-material';
import Typography from '@mui/material/Typography';
import Grid from '@mui/material/Grid';
import IconButton from '@common/button/IconButton';
import { useTheme } from '@mui/material/styles';
// fds:keep-mui the library Tooltip is a compound API; this call site converts with the wider Tooltip wave
import { Stack, Box, Tooltip } from '@mui/material';
import { useFormatter } from '../../../../components/i18n';
import NotePopover from './NotePopover';
import { resolveLink } from '../../../../utils/Entity';
import { CollaborativeSecurity } from '../../../../utils/Security';
import { KNOWLEDGE_KNUPDATE } from '../../../../utils/hooks/useGranted';
import type { Theme } from '../../../../components/Theme';
import { StixCoreObjectOrStixCoreRelationshipNotesCardsQuery$variables } from './__generated__/StixCoreObjectOrStixCoreRelationshipNotesCardsQuery.graphql';
import { StixCoreObjectOrStixCoreRelationshipNoteCard_node$key } from './__generated__/StixCoreObjectOrStixCoreRelationshipNoteCard_node.graphql';
import ItemConfidence from '../../../../components/ItemConfidence';
import StixCoreObjectLabelsView from '../../common/stix_core_objects/StixCoreObjectLabelsView';
import ItemLikelihood from '../../../../components/ItemLikelihood';
import MarkdownDisplay from '../../../../components/markdownDisplay/MarkdownDisplay';
import Card from '../../../../components/common/card/Card';
import FieldOrEmpty from '../../../../components/FieldOrEmpty';
import Label from '../../../../components/common/label/Label';
import ItemMarkings from '../../../../components/ItemMarkings';
import Tag from '../../../../components/common/tag/Tag';
import { resolveNoteEmbeddedImageUrl } from './note-utils';

const StixCoreObjectOrStixCoreRelationshipNoteCardFragment = graphql`
  fragment StixCoreObjectOrStixCoreRelationshipNoteCard_node on Note {
    id
    attribute_abstract
    entity_type
    content
    created
    modified
    confidence
    note_types
    likelihood
    createdBy {
      ... on Identity {
        id
        name
        entity_type
      }
    }
    objectMarking {
      id
      definition_type
      definition
      x_opencti_order
      x_opencti_color
    }
    objectLabel {
      id
      value
      color
    }
    ...NotePopoverFragment
  }
`;

interface StixCoreObjectOrStixCoreRelationshipNoteCardComponentProps {
  data: StixCoreObjectOrStixCoreRelationshipNoteCard_node$key;
  stixCoreObjectOrStixCoreRelationshipId: string;
  paginationOptions: StixCoreObjectOrStixCoreRelationshipNotesCardsQuery$variables;
}

const StixCoreObjectOrStixCoreRelationshipNoteCard: FunctionComponent<
  StixCoreObjectOrStixCoreRelationshipNoteCardComponentProps
> = ({ data, stixCoreObjectOrStixCoreRelationshipId, paginationOptions }) => {
  const { t_i18n, nsdt } = useFormatter();
  const theme = useTheme<Theme>();

  const note = useFragment(
    StixCoreObjectOrStixCoreRelationshipNoteCardFragment,
    data,
  );

  // A collapsed note only shows its header
  const [collapsed, setCollapsed] = useState(false);

  const noteImageResolver = (url: string) => resolveNoteEmbeddedImageUrl(url, note.id);

  const authorName = note.createdBy ? note.createdBy.name : null;
  const authorLink = note.createdBy ? `${resolveLink(note.createdBy.entity_type)}/${note.createdBy.id}` : null;

  return (
    <Card>
      <Stack
        direction="row"
        sx={{
          alignItems: 'center',
          justifyContent: 'space-between',
          borderBottom: collapsed ? 'none' : '1px solid',
          borderColor: theme.palette.border.main,
          pb: collapsed ? 0 : 2,
          mb: collapsed ? 0 : 2,
        }}
      >
        <Stack
          direction="row"
          spacing={0.5}
          sx={{ textTransform: 'none', minWidth: 0 }}
        >
          <Typography variant="body1" sx={{ fontWeight: 800, flexShrink: 0 }}>
            {authorLink
              ? <Link to={authorLink}>{authorName}</Link>
              : t_i18n('Unknown')
            }
          </Typography>
          <Typography variant="body1" sx={{ color: theme.palette.text.light, flexShrink: 0 }}>
            {t_i18n('added a note on', { values: { date: nsdt(note.created) } })}
          </Typography>
        </Stack>

        <Stack
          direction="row"
          spacing={1}
          sx={{
            alignItems: 'center',
          }}
        >
          <Tooltip title={collapsed ? t_i18n('Expand') : t_i18n('Collapse')}>
            <IconButton
              aria-label={collapsed ? t_i18n('Expand') : t_i18n('Collapse')}
              aria-expanded={!collapsed}
              onClick={() => setCollapsed((value) => !value)}
            >
              {collapsed ? <ExpandMoreOutlined fontSize="small" /> : <ExpandLessOutlined fontSize="small" />}
            </IconButton>
          </Tooltip>
          <Tooltip title={t_i18n('Go to note')}>
            <IconButton
              aria-label={t_i18n('Go to note')}
              component={Link}
              to={`/dashboard/analyses/notes/${note.id}`}
            >
              <OpenInNewOutlined fontSize="small" />
            </IconButton>
          </Tooltip>
          <CollaborativeSecurity data={note} needs={[KNOWLEDGE_KNUPDATE]}>
            <NotePopover
              data={note}
              paginationOptions={paginationOptions}
              entityId={stixCoreObjectOrStixCoreRelationshipId}
            />
          </CollaborativeSecurity>
        </Stack>
      </Stack>

      <Grid container spacing={3} sx={collapsed ? { display: 'none' } : undefined}>
        <Grid
          size={{ xs: 8 }}
          sx={{
            gap: 3,
          }}
        >
          <Box>
            <Label>{t_i18n('Abstract')}</Label>
            <FieldOrEmpty source={note.attribute_abstract}>
              <MarkdownDisplay
                content={note.attribute_abstract}
                remarkGfmPlugin
                resolveImageUrl={noteImageResolver}
              />
            </FieldOrEmpty>
          </Box>
          <Box sx={{ mt: 2 }}>
            <Label>{t_i18n('Content')}</Label>
            <FieldOrEmpty source={note.content}>
              <MarkdownDisplay
                content={note.content}
                remarkGfmPlugin
                resolveImageUrl={noteImageResolver}
              />
            </FieldOrEmpty>
          </Box>
        </Grid>

        <Grid size={{ xs: 2 }}>
          <Box>
            <Label>{t_i18n('Marking')}</Label>
            <ItemMarkings
              markingDefinitions={note.objectMarking ?? []}
              limit={2}
            />
          </Box>
          <Box sx={{ mt: 2 }}>
            <Label>{t_i18n('Confidence level')}</Label>
            <ItemConfidence
              confidence={note.confidence}
              entityType={note.entity_type}
            />
          </Box>
          <Box sx={{ mt: 2 }}>
            <Label>{t_i18n('Likelihood')}</Label>
            <ItemLikelihood likelihood={note.likelihood} />
          </Box>
        </Grid>

        <Grid size={{ xs: 2 }}>
          <Box>
            <Label>{t_i18n('Note type')}</Label>
            <FieldOrEmpty source={note.note_types}>
              <Stack direction="row" spacing={1}>
                {note.note_types?.map((type) => (
                  <Tag
                    key={type}
                    label={t_i18n(type)}
                  />
                ))}
              </Stack>
            </FieldOrEmpty>
          </Box>
          <Box sx={{ mt: 2 }}>
            <StixCoreObjectLabelsView
              labels={note.objectLabel}
              id={note.id}
              entity_type={note.entity_type}
            />
          </Box>
        </Grid>
      </Grid>
    </Card>
  );
};

export default StixCoreObjectOrStixCoreRelationshipNoteCard;
