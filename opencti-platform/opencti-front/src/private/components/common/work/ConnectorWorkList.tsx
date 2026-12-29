import { CheckCircleOutlined, DeleteOutlined, ExtensionOutlined, RefreshOutlined, WarningOutlined, DoNotDisturb, DataSaverOn, OpenWithOutlined } from '@mui/icons-material';
import List from '@mui/material/List';
import { Divider, Stack } from '@mui/material';
import ListItem from '@mui/material/ListItem';
import ListItemIcon from '@mui/material/ListItemIcon';
import ListItemText from '@mui/material/ListItemText';
import { useTheme } from '@mui/material/styles';
import { graphql } from 'react-relay';
import { Separator, Spinner, Text, Tooltip, TooltipContent } from '@filigran/design-system';
import TooltipTrigger from '../../../../components/common/tooltip/TooltipTrigger';
import IconButton from '@common/button/IconButton';
import { useFormatter } from '../../../../components/i18n';
import type { Theme } from '../../../../components/Theme';
import Security from '../../../../utils/Security';
import { KNOWLEDGE_KNENRICHMENT } from '../../../../utils/hooks/useGranted';
import useApiMutation from '../../../../utils/hooks/useApiMutation';
import { ConnectorWorkListDeleteMutation } from './__generated__/ConnectorWorkListDeleteMutation.graphql';

const connectorWorkListDeleteMutation = graphql`
  mutation ConnectorWorkListDeleteMutation($workId: ID!) {
    workEdit(id: $workId) {
      delete
    }
  }
`;

type ConnectorWorkMessage = {
  readonly timestamp?: string | null;
  readonly message?: string | null;
} | null | undefined;

export interface ConnectorWorkListWork {
  readonly id: string;
  readonly status: string;
  readonly timestamp?: string | null;
  readonly messages?: ReadonlyArray<ConnectorWorkMessage> | null;
  readonly errors?: ReadonlyArray<ConnectorWorkMessage> | null;
  // Shown in bold above the timeline, and dated in it when it has a timestamp
  readonly outcome?: { readonly timestamp?: string | null; readonly message: string };
}

export interface ConnectorWorkListConnector {
  readonly id: string;
  readonly name: string;
  readonly active?: boolean | null;
  readonly connector_type?: string | null;
}

export interface ConnectorWorkListItem {
  connector: ConnectorWorkListConnector;
  works: ReadonlyArray<ConnectorWorkListWork>;
}

interface ConnectorWorkListProps {
  items: ReadonlyArray<ConnectorWorkListItem>;
  onRefresh: (connector: ConnectorWorkListConnector) => void;
  canRefresh?: boolean;
  onWorkDeleted?: () => void;
  onReviewDismiss?: (workId: string) => void;
  onReview?: (workId: string) => void;
  onReviewAddAll?: (workId: string) => void;
  canEditInvestigation?: boolean;
  canDelete?: boolean;
}

/**
 * Lists connectors with their works: each connector can be run again, and each work shows its status and messages.
 */
const ConnectorWorkList = ({
  items,
  onRefresh,
  canRefresh = true,
  onWorkDeleted,
  onReviewDismiss,
  onReview,
  onReviewAddAll,
  canEditInvestigation = false,
  canDelete = true,
}: ConnectorWorkListProps) => {
  const theme = useTheme<Theme>();
  const { t_i18n, nsdt } = useFormatter();
  const [commitDeleteWork] = useApiMutation<ConnectorWorkListDeleteMutation>(connectorWorkListDeleteMutation);

  /**
   * Deletes the work, then lets the parent refresh its data.
   */
  const deleteWork = (workId: string) => {
    commitDeleteWork({
      variables: { workId },
      onCompleted: () => onWorkDeleted?.(),
    });
  };

  if (items.length === 0) {
    return (
      <List>
        <div style={{ color: theme.palette.text.primary, fontSize: 15 }}>
          {t_i18n('No connectors for this type of entity')}
        </div>
      </List>
    );
  }

  return (
    <List>
      {items.map(({ connector, works }) => {
        const isRefreshing = works.some((work) => work.status !== 'complete');

        return (
          <div key={connector.id}>
            <ListItem
              divider
              secondaryAction={canRefresh && (
                <Security needs={[KNOWLEDGE_KNENRICHMENT]}>
                  <Stack>
                    <IconButton
                      disabled={!connector.active || isRefreshing}
                      onClick={() => onRefresh(connector)}
                      tooltip={t_i18n('Refresh the knowledge using this connector')}
                      aria-label={t_i18n('Refresh the knowledge using this connector')}
                    >
                      <RefreshOutlined />
                    </IconButton>
                  </Stack>
                </Security>
              )}
            >
              <Tooltip>
                <TooltipTrigger asChild>
                  <ListItemIcon
                    style={{
                      color: connector.active
                        ? theme.palette.success.main
                        : theme.palette.error.main,
                    }}
                  >
                    <ExtensionOutlined />
                  </ListItemIcon>
                </TooltipTrigger>
                <TooltipContent>
                  {connector.active
                    ? t_i18n('This connector is active')
                    : t_i18n('This connector is disconnected')}
                </TooltipContent>
              </Tooltip>
              <ListItemText primary={connector.name} />
            </ListItem>

            <List
              component="div"
              disablePadding
            >
              {works.map((work) => {
                const isFail = (work.errors ?? []).length > 0;
                const outcomeEntry = work.outcome?.timestamp ? [work.outcome] : [];
                const messages = [...(work.messages ?? []), ...(work.errors ?? []), ...outcomeEntry]
                  .filter((message) => !!message)
                  .sort((a, b) => (a?.timestamp ?? '').localeCompare(b?.timestamp ?? ''));

                return (
                  <ListItem
                    key={work.id}
                    dense
                    divider
                    secondaryAction={(
                      <Security needs={['CONNECTORAPI', 'MODULES_MODMANAGE']}>
                        <Stack
                          direction="row"
                          spacing={1}
                        >
                          {onReview && (
                            <IconButton
                              disabled={isFail}
                              tooltip={t_i18n('Review results')}
                              aria-label={t_i18n('Review results')}
                              onClick={() => onReview(work.id)}
                            >
                              <OpenWithOutlined fontSize="small" />
                            </IconButton>
                          )}
                          {canEditInvestigation && onReviewAddAll && (
                            <IconButton
                              disabled={isFail}
                              tooltip={t_i18n('Add all to graph')}
                              aria-label={t_i18n('Add all to graph')}
                              onClick={() => onReviewAddAll(work.id)}
                            >
                              <DataSaverOn fontSize="small" />
                            </IconButton>
                          )}
                          {canEditInvestigation && onReviewDismiss && (
                            <IconButton
                              tooltip={t_i18n('Mark as reviewed')}
                              aria-label={t_i18n('Mark as reviewed')}
                              onClick={() => onReviewDismiss(work.id)}
                            >
                              <DoNotDisturb fontSize="small" />
                            </IconButton>
                          )}
                          {canDelete && (
                            <>
                              {(onReview || onReviewAddAll || onReviewDismiss) && (
                                <Divider orientation="vertical" flexItem />
                              )}
                              <IconButton
                                tooltip={t_i18n('Delete')}
                                aria-label={t_i18n('Delete')}
                                onClick={() => deleteWork(work.id)}
                              >
                                <DeleteOutlined />
                              </IconButton>
                            </>
                          )}
                        </Stack>
                      </Security>
                    )}
                  >
                    {/* The messages of the work show on its status and date, apart from the tooltips of its actions. */}
                    <Tooltip>
                      <TooltipTrigger asChild>
                        <div style={{ display: 'flex', alignItems: 'center', flex: 1, minWidth: 0 }}>
                          <ListItemIcon>
                            {isFail && (
                              <WarningOutlined
                                style={{
                                  fontSize: 15,
                                  color: theme.palette.error.main,
                                }}
                              />
                            )}
                            {!isFail && work.status === 'complete' && (
                              <CheckCircleOutlined
                                style={{
                                  fontSize: 15,
                                  color: theme.palette.success.main,
                                }}
                              />
                            )}
                            {((!isFail && work.status === 'wait') || work.status === 'progress') && (
                              <Spinner
                                size="md"
                                style={{ marginRight: 10 }}
                              />
                            )}
                          </ListItemIcon>
                          <ListItemText primary={nsdt(work.timestamp)} />
                        </div>
                      </TooltipTrigger>
                      <TooltipContent style={{ maxWidth: 600 }}>
                        {work.outcome && (
                          <>
                            <Text variant="content-compact-bold">{work.outcome.message}</Text>
                            <Separator variant="strong" />
                          </>
                        )}
                        {messages.length > 0
                          ? messages.map((message, index) => (
                              <div key={`${message?.timestamp}-${index}`}>
                                [{nsdt(message?.timestamp)}] {message?.message}
                              </div>
                            ))
                          : t_i18n(work.status)}
                      </TooltipContent>
                    </Tooltip>
                  </ListItem>
                );
              })}
            </List>
          </div>
        );
      })}
    </List>
  );
};

export default ConnectorWorkList;
