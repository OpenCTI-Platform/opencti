import Drawer from '@components/common/drawer/Drawer';
import Button from '@common/button/Button';
import { Stack } from '@mui/material';
import { FunctionComponent, Suspense, useState, useTransition } from 'react';
import { graphql, useLazyLoadQuery } from 'react-relay';
import Alert from '../../../../components/Alert';
import ChangesTable, { Change } from '../../../../components/common/table/ChangesTable';
import Loader from '../../../../components/Loader';
import { useFormatter } from '../../../../components/i18n';
import useHistoryFormatting from '../../../../utils/hooks/useHistoryFormatting';
import { HistoryDrawerQuery } from './__generated__/HistoryDrawerQuery.graphql';
import { HistoryDrawerFormerHistoryQuery } from './__generated__/HistoryDrawerFormerHistoryQuery.graphql';
import MarkdownDisplay from '../../../../components/markdownDisplay/MarkdownDisplay';
import { toPlainHistoryValue, toSingleLineHistoryMessage } from '../history/historyMessage';
import StixCoreObjectHistoryLine from '../stix_core_objects/StixCoreObjectHistoryLine';

interface HistoryDrawerProps {
  open: boolean;
  onClose: () => void;
  title: string;
  logId?: string;
}

const historyDrawerQuery = graphql`
  query HistoryDrawerQuery($id: ID!, $tz: String, $locale: String, $unit_system: String, $date_format: DateFormat, $time_format: TimeFormat) {
    log(id: $id) {
      id
      user {
        name
      }
      context_data(tz: $tz, locale: $locale, unit_system: $unit_system, date_format: $date_format, time_format: $time_format) {
        message
        changes {
          field
          changes_added
          changes_removed
        }
        merged_sources {
          id
          entity_type
          entity_name
        }
      }
    }
  }
`;

const formerHistoryQuery = graphql`
  query HistoryDrawerFormerHistoryQuery(
    $filters: FilterGroup
    $first: Int
    $orderBy: LogsOrdering
    $orderMode: OrderingMode
    $tz: String
    $locale: String
    $unit_system: String
    $date_format: DateFormat
    $time_format: TimeFormat
  ) {
    logs(
      first: $first
      orderBy: $orderBy
      orderMode: $orderMode
      filters: $filters
    ) {
      pageInfo {
        hasNextPage
      }
      edges {
        node {
          id
          ...StixCoreObjectHistoryLine_node @arguments(tz: $tz, locale: $locale, unit_system: $unit_system, date_format: $date_format, time_format: $time_format)
        }
      }
    }
  }
`;

interface AbsorbedSource {
  readonly id: string;
  readonly entity_type: string;
  readonly entity_name: string;
}

export const FORMER_HISTORY_PAGE = 50;

const FormerHistoryContent: FunctionComponent<{ source: AbsorbedSource; onBack: () => void }> = ({ source, onBack }) => {
  const { t_i18n } = useFormatter();
  const historyFormatting = useHistoryFormatting();
  const [first, setFirst] = useState(FORMER_HISTORY_PAGE);
  // The entries already listed stay on screen while more are loaded
  const [loadingMore, startTransition] = useTransition();
  const data = useLazyLoadQuery<HistoryDrawerFormerHistoryQuery>(formerHistoryQuery, {
    filters: {
      mode: 'and',
      filterGroups: [],
      filters: [
        { key: ['context_data.id'], values: [source.id] },
        { key: ['event_type'], values: ['mutation', 'create', 'update', 'delete', 'merge'] },
      ],
    },
    first,
    orderBy: 'timestamp',
    orderMode: 'desc',
    ...historyFormatting,
  });
  const logs = (data?.logs?.edges ?? []).filter((edge): edge is NonNullable<typeof edge> => !!edge);
  const typeLabel = t_i18n(`entity_${source.entity_type}`);
  return (
    <Stack sx={{ gap: 2 }}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12 }}>
        <strong>{t_i18n('Former history of {type} {name}', { values: { type: typeLabel, name: source.entity_name } })}</strong>
        <Button variant="secondary" size="small" onClick={onBack}>
          {t_i18n('Back')}
        </Button>
      </div>
      {logs.length > 0 ? (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          {logs.map(({ node }) => (
            <StixCoreObjectHistoryLine key={node.id} node={node} isRelation={false} />
          ))}
          {data?.logs?.pageInfo.hasNextPage && (
            <div>
              <Button
                variant="tertiary"
                size="small"
                disabled={loadingMore}
                onClick={() => startTransition(() => setFirst((count) => count + FORMER_HISTORY_PAGE))}
              >
                {t_i18n('Show more')}
              </Button>
            </div>
          )}
        </div>
      ) : (
        <span>{t_i18n('No history about this entity.')}</span>
      )}
    </Stack>
  );
};

interface HistoryDrawerContentProps {
  logId: string;
}

const HistoryDrawerContent: FunctionComponent<HistoryDrawerContentProps> = ({ logId }) => {
  const { t_i18n } = useFormatter();
  const [formerSource, setFormerSource] = useState<AbsorbedSource | null>(null);
  const variables = { id: logId, ...useHistoryFormatting() };
  const data = useLazyLoadQuery<HistoryDrawerQuery>(historyDrawerQuery, variables);

  if (formerSource) {
    return (
      <Suspense fallback={<Loader />}>
        <FormerHistoryContent source={formerSource} onBack={() => setFormerSource(null)} />
      </Suspense>
    );
  }

  const changes = data?.log?.context_data?.changes;
  const mappedChanges: Change[] = (changes ?? [])
    .filter((c): c is NonNullable<typeof c> => !!c)
    .map((c) => ({
      field: c.field,
      // Rich text values (html Content, markdown Description) read as text, never as raw source
      removed: (c.changes_removed ?? []).map(toPlainHistoryValue),
      added: (c.changes_added ?? []).map(toPlainHistoryValue),
    }));
  // Shown whatever the state of the feature flag, which only stops new merges: only a merge across types has some
  const mergedSources = data?.log?.context_data?.merged_sources ?? [];

  return (
    <Stack sx={{
      gap: 2,
    }}
    >
      <Alert
        content={(
          <>
            <MarkdownDisplay
              content={toSingleLineHistoryMessage(data?.log?.context_data?.message)}
              remarkGfmPlugin={true}
              commonmark={true}
            />
          </>
        )}
      />

      {mergedSources.length > 0 && (
        <Stack sx={{ gap: 1 }}>
          {mergedSources.map((source) => (
            <div key={source.id}>
              <Button variant="tertiary" size="small" onClick={() => setFormerSource(source)}>
                {t_i18n('See the former history of {type} {name}', {
                  values: { type: t_i18n(`entity_${source.entity_type}`), name: source.entity_name },
                })}
              </Button>
            </div>
          ))}
        </Stack>
      )}

      {mappedChanges.length > 0 && (
        <ChangesTable
          changes={mappedChanges}
          variant="text"
          wrapValues={true}
        />
      )}
    </Stack>
  );
};

const HistoryDrawer: FunctionComponent<HistoryDrawerProps> = ({ open, onClose, title, logId }) => {
  if (!logId) return null;

  return (
    <Drawer size="medium" open={open} onClose={onClose} title={title}>
      <Suspense fallback={<Loader />}>
        <HistoryDrawerContent logId={logId} />
      </Suspense>
    </Drawer>
  );
};

export default HistoryDrawer;
