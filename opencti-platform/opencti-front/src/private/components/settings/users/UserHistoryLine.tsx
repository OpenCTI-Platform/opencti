import Button from '@common/button/Button';
import Dialog from '@common/dialog/Dialog';
import { UserHistoryLine_node$key } from '@components/settings/users/__generated__/UserHistoryLine_node.graphql';
import { DeleteOutlined, LinkOffOutlined, LinkOutlined } from '@mui/icons-material';
import Avatar from '@mui/material/Avatar';
import { deepOrange, deepPurple, green, indigo, lightGreen, orange, pink, red, teal, yellow } from '@mui/material/colors';
import DialogActions from '@mui/material/DialogActions';
import Paper from '@mui/material/Paper';
import Tooltip from '@mui/material/Tooltip';
import { styled, useTheme } from '@mui/material/styles';
import { LinkVariantPlus, LinkVariantRemove, Merge } from 'mdi-material-ui';
import { FunctionComponent, useState } from 'react';
import { graphql, useFragment } from 'react-relay';
import { useFormatter } from '../../../../components/i18n';
import ItemIcon from '../../../../components/ItemIcon';
import MarkdownDisplay from '../../../../components/markdownDisplay/MarkdownDisplay';
import type { Theme } from '../../../../components/Theme';
import { toSingleLineHistoryMessage } from '../../common/history/historyMessage';

const Container = styled('div')({
  marginBottom: 5,
});

const Line = styled('div')({
  display: 'block',
  position: 'absolute',
  top: 50,
  left: 20,
  width: 1,
  height: 18,
});

const AvatarContainer = styled('div')({
  float: 'left',
  width: 30,
  height: 30,
  margin: '7px 0 0 0',
});

const Content = styled('div')({
  width: 'auto',
  overflow: 'hidden',
});

const Description = styled('div')({
  lineHeight: '24px',
  whiteSpace: 'nowrap',
  overflow: 'hidden',
  textOverflow: 'ellipsis',
  // The text must flow inline in this box for the ellipsis to apply
  '& .markdown, & .markdown p': { display: 'inline' },
});

const LogDate = styled('div')({
  float: 'right',
  textAlign: 'right',
  width: 180,
  paddingTop: 4,
  fontSize: 11,
});

export const userHistoryLineFragment = graphql`
  fragment UserHistoryLine_node on Log {
    id
    event_type
    event_scope
    event_status
    timestamp
    user {
      name
    }
    context_data(tz: $tz, locale: $locale, unit_system: $unit_system, date_format: $date_format, time_format: $time_format) {
      message
      commit
      external_references {
        id
        source_name
        external_id
        url
        description
      }
    }
  }
`;

interface UserHistoryLineProps {
  node: UserHistoryLine_node$key;
}

const UserHistoryLine: FunctionComponent<UserHistoryLineProps> = ({ node }) => {
  const theme = useTheme<Theme>();
  const { t_i18n, ftdt } = useFormatter();
  const [open, setOpen] = useState(false);
  const log = useFragment<UserHistoryLine_node$key>(userHistoryLineFragment, node);
  const handleOpen = () => {
    setOpen(true);
  };
  const handleClose = () => {
    setOpen(false);
  };
  const renderIcon = (eventScope: string | null | undefined, isRelation: boolean, eventMessage: string | undefined, commit: string | null | undefined) => {
    if (isRelation) {
      if (eventScope === 'create') {
        return (
          <Avatar
            sx={{
              width: 25,
              height: 25,
              backgroundColor: 'transparent',
              border: `1px solid ${pink[500]}`,
              color: theme.palette.text?.primary,
              cursor: commit ? 'pointer' : 'auto',
            }}
            onClick={() => commit && handleOpen()}
            aria-label={commit ? t_i18n('View commit message') : undefined}
          >
            <LinkOutlined fontSize="small" />
          </Avatar>
        );
      }
      if (eventScope === 'delete') {
        return (
          <Avatar
            sx={{
              width: 25,
              height: 25,
              backgroundColor: 'transparent',
              border: `1px solid ${deepPurple[500]}`,
              color: theme.palette.text?.primary,
              cursor: commit ? 'pointer' : 'auto',
            }}
            onClick={() => commit && handleOpen()}
            aria-label={commit ? t_i18n('View commit message') : undefined}
          >
            <LinkOffOutlined fontSize="small" />
          </Avatar>
        );
      }
    } else {
      if (eventScope === 'create') {
        return (
          <Avatar
            sx={{
              width: 25,
              height: 25,
              backgroundColor: 'transparent',
              border: `1px solid ${pink[500]}`,
              color: theme.palette.text?.primary,
              cursor: commit ? 'pointer' : 'auto',
            }}
            onClick={() => commit && handleOpen()}
            aria-label={commit ? t_i18n('View commit message') : undefined}
          >
            {/* <ItemIcon type={eventScope} color="inherit" size="small" /> */}
            <ItemIcon type={eventScope} size="small" />
          </Avatar>
        );
      }
      if (eventScope === 'merge') {
        return (
          <Avatar
            sx={{
              width: 25,
              height: 25,
              backgroundColor: 'transparent',
              border: `1px solid ${teal[500]}`,
              color: theme.palette.text?.primary,
              cursor: commit ? 'pointer' : 'auto',
            }}
            onClick={() => commit && handleOpen()}
            aria-label={commit ? t_i18n('View commit message') : undefined}
          >
            <Merge fontSize="small" />
          </Avatar>
        );
      }
      if (
        eventScope === 'update'
        && (eventMessage?.includes('replaces') || eventMessage?.includes('updates'))
      ) {
        return (
          <Avatar
            sx={{
              width: 25,
              height: 25,
              backgroundColor: 'transparent',
              border: `1px solid ${green[500]}`,
              color: theme.palette.text?.primary,
              cursor: commit ? 'pointer' : 'auto',
            }}
            onClick={() => commit && handleOpen()}
            aria-label={commit ? t_i18n('View commit message') : undefined}
          >
            {/* <ItemIcon type={eventScope} color="inherit" size="small" /> */}
            <ItemIcon type={eventScope} size="small" />
          </Avatar>
        );
      }
      if (eventScope === 'update' && eventMessage?.includes('changes')) {
        return (
          <Avatar
            sx={{
              width: 25,
              height: 25,
              backgroundColor: 'transparent',
              border: `1px solid ${green[500]}`,
              color: theme.palette.text?.primary,
              cursor: commit ? 'pointer' : 'auto',
            }}
            onClick={() => commit && handleOpen()}
            aria-label={commit ? t_i18n('View commit message') : undefined}
          >
            {/* <ItemIcon type={eventScope} color="inherit" size="small" /> */}
            <ItemIcon type={eventScope} size="small" />
          </Avatar>
        );
      }
      if (eventScope === 'update' && eventMessage?.includes('adds')) {
        return (
          <Avatar
            sx={{
              width: 25,
              height: 25,
              backgroundColor: 'transparent',
              border: `1px solid ${indigo[500]}`,
              color: theme.palette.text?.primary,
              cursor: commit ? 'pointer' : 'auto',
            }}
            onClick={() => commit && handleOpen()}
            aria-label={commit ? t_i18n('View full details') : undefined}
          >
            <LinkVariantPlus fontSize="small" />
          </Avatar>
        );
      }
      if (eventScope === 'update' && eventMessage?.includes('removes')) {
        return (
          <Avatar
            sx={{
              width: 25,
              height: 25,
              backgroundColor: 'transparent',
              border: `1px solid ${deepOrange[500]}`,
              color: theme.palette.text?.primary,
              cursor: commit ? 'pointer' : 'auto',
            }}
            onClick={() => commit && handleOpen()}
            aria-label={commit ? t_i18n('View commit message') : undefined}
            role={commit ? 'button' : undefined}
            tabIndex={commit ? 0 : undefined}
          >
            <LinkVariantRemove fontSize="small" />
          </Avatar>
        );
      }
      if (eventScope === 'delete') {
        return (
          <Avatar
            sx={{
              width: 25,
              height: 25,
              backgroundColor: 'transparent',
              border: `1px solid ${red[500]}`,
              color: theme.palette.text?.primary,
            }}
          >
            <DeleteOutlined fontSize="small" />
          </Avatar>
        );
      }
      if (eventScope === 'read') {
        return (
          <Avatar
            sx={{
              width: 25,
              height: 25,
              backgroundColor: 'transparent',
              border: `1px solid ${lightGreen[500]}`,
              color: theme.palette.text?.primary,
              cursor: commit ? 'pointer' : 'auto',
            }}
          >
            {/* <ItemIcon type={eventScope} color="inherit" size="small" /> */}
            <ItemIcon type={eventScope} size="small" />
          </Avatar>
        );
      }
      if (eventScope === 'download') {
        return (
          <Avatar
            sx={{
              width: 25,
              height: 25,
              backgroundColor: 'transparent',
              border: `1px solid ${orange[500]}`,
              color: theme.palette.text?.primary,
              cursor: commit ? 'pointer' : 'auto',
            }}
          >
            {/* <ItemIcon type={eventScope} color="inherit" size="small" /> */}
            <ItemIcon type={eventScope} size="small" />
          </Avatar>
        );
      }
    }
    return (
      <Avatar
        sx={{
          width: 25,
          height: 25,
          backgroundColor: 'transparent',
          border: `1px solid ${yellow[500]}`,
          color: theme.palette.text?.primary,
        }}
        onClick={() => commit && handleOpen()}
        aria-label={commit ? t_i18n('View commit message') : undefined}
        role={commit ? 'button' : undefined}
        tabIndex={commit ? 0 : undefined}
      >
        {/* <ItemIcon type={eventScope} color="inherit" size="small" /> */}
        <ItemIcon type={eventScope} size="small" />
      </Avatar>
    );
  };

  return (
    <Container>
      <AvatarContainer>
        {renderIcon(log.event_scope, false, log.context_data?.message, log.context_data?.commit)}
      </AvatarContainer>
      <Content
        style={{
          height:
            log.context_data
            && log.context_data.external_references
            && log.context_data.external_references.length > 0
              ? 'auto'
              : 40,
        }}
      >
        <Paper
          sx={{
            width: '100%',
            height: '100%',
            padding: '8px 15px 0 15px',
            background: 0,
          }}
        >
          <LogDate>{ftdt(log.timestamp)}</LogDate>
          <Tooltip
            slotProps={{
              // The values are data (names, ids, statuses): keep their case, the theme lowercases tooltips
              popper: { sx: { textTransform: 'none' } },
              tooltip: {
                sx: {
                  maxWidth: '80%',
                  lineHeight: 2,
                  padding: '10px',
                  textTransform: 'none',
                },
              },
            }}
            title={(
              <MarkdownDisplay
                content={`\`${log.user?.name ?? ''}\` ${toSingleLineHistoryMessage(log.context_data?.message)}`}
                remarkGfmPlugin={true}
                commonmark={true}
                removeLineBreaks={true}
              />
            )}
          >
            <Description>
              <MarkdownDisplay
                content={`\`${log.user?.name ?? ''}\` ${toSingleLineHistoryMessage(log.context_data?.message)}`}
                remarkGfmPlugin={true}
                commonmark={true}
                removeLineBreaks={true}
              />
            </Description>
          </Tooltip>
        </Paper>
      </Content>
      <Line />
      <Dialog
        open={open}
        onClose={handleClose}
        title={t_i18n('Commit message')}
      >
        <MarkdownDisplay
          content={log.context_data?.message}
          remarkGfmPlugin={true}
          commonmark={true}
        />
        <DialogActions>
          <Button onClick={handleClose}>
            {t_i18n('Close')}
          </Button>
        </DialogActions>
      </Dialog>
    </Container>
  );
};

export default UserHistoryLine;
