import Drawer from '@components/common/drawer/Drawer';
import { Stack } from '@mui/material';
import { FunctionComponent, Suspense } from 'react';
import { graphql, useLazyLoadQuery } from 'react-relay';
import { Link } from 'react-router';
import Alert from '../../../../../components/Alert';
import Loader from '../../../../../components/Loader';
import Label from '../../../../../components/common/label/Label';
import ChangesTable, { Change } from '../../../../../components/common/table/ChangesTable';
import { useFormatter } from '../../../../../components/i18n';
import { useGenerateAuditMessage } from '../../../../../utils/history';
import useHistoryFormatting from '../../../../../utils/hooks/useHistoryFormatting';
import useGranted, { BYPASS } from '../../../../../utils/hooks/useGranted';
import { APP_BASE_PATH } from '../../../../../relay/environment';
import { AuditDrawerQuery } from './__generated__/AuditDrawerQuery.graphql';
import MarkdownDisplay from '../../../../../components/markdownDisplay/MarkdownDisplay';

interface AuditDrawerProps {
  open: boolean;
  onClose: () => void;
  logId: string;
}

// Where the reports of the configuration preset imports are stored
const CONFIG_PRESET_HISTORY_PATH = 'config_preset/history/';

const auditDrawerQuery = graphql`
  query AuditDrawerQuery($id: ID!, $tz: String, $locale: String, $unit_system: String, $date_format: DateFormat, $time_format: TimeFormat) {
    audit(id: $id) {
      id
      entity_type
      event_type
      event_scope
      event_status
      timestamp
      context_uri
      user {
        id
        name
      }
      raw_data
      context_data(tz: $tz, locale: $locale, unit_system: $unit_system, date_format: $date_format, time_format: $time_format) {
        file_id
        entity_id
        entity_type
        entity_name
        message
        from_id
        to_id
        changes {
          field
          changes_added
          changes_removed
        }
      }
    }
  }
`;

const AuditDrawerContent: FunctionComponent<{ logId: string }> = ({ logId }) => {
  const { t_i18n } = useFormatter();
  const isBypass = useGranted([BYPASS]);
  const variables = { id: logId, ...useHistoryFormatting() };
  const data = useLazyLoadQuery<AuditDrawerQuery>(auditDrawerQuery, variables);
  const log = data.audit;

  if (!log) return null;

  // We need to cast log to any or the expected type for useGenerateAuditMessage if strict
  // But generally it accepts an object with event_scope, etc.
  const message = useGenerateAuditMessage(log);

  const changes = log.context_data?.changes;
  const mappedChanges: Change[] = (changes ?? [])
    .filter((c): c is NonNullable<typeof c> => !!c)
    .map((c) => ({
      field: c.field,
      removed: c.changes_removed ?? [],
      added: c.changes_added ?? [],
    }));

  return (
    <Stack sx={{
      gap: 2,
    }}
    >
      <Alert
        content={(
          <>
            <div>
              <MarkdownDisplay
                content={`\`${data?.audit?.user?.name}\` ${message}`}
                remarkGfmPlugin={true}
                commonmark={true}
              />
            </div>
          </>
        )}
      />

      {log.context_uri && (
        <div>
          <Label>{t_i18n('Instance context')}</Label>
          <Link to={log.context_uri}>{t_i18n('View the element')}</Link>
        </div>
      )}

      {/* The file of an import report is BYPASS only, while the activity is readable with a lower capability. */}
      {/* The other imports have a file_id too, the source file: only the reports are in the history folder. */}
      {isBypass && log.context_data?.file_id?.startsWith(CONFIG_PRESET_HISTORY_PATH) && (
        <div>
          <Label>{t_i18n('Import report')}</Label>
          <a href={`${APP_BASE_PATH}/storage/get/${encodeURIComponent(log.context_data.file_id)}`}>{t_i18n('Download report')}</a>
        </div>
      )}

      {(log.context_data?.changes ?? []).length > 0 && (
        <ChangesTable
          changes={mappedChanges}
          variant="text"
        />
      )}

      {log.raw_data && (
        <div>
          <Label>{t_i18n('Raw data')}</Label>
          <pre>
            {log.raw_data}
          </pre>
        </div>
      )}
    </Stack>
  );
};

const AuditDrawer: FunctionComponent<AuditDrawerProps> = ({ open, onClose, logId }) => {
  const { t_i18n } = useFormatter();

  return (
    <Drawer
      open={open}
      title={t_i18n('Activity raw detail')}
      onClose={onClose}
      size="medium"
    >
      <Suspense fallback={<Loader />}>
        <AuditDrawerContent logId={logId} />
      </Suspense>
    </Drawer>
  );
};

export default AuditDrawer;
