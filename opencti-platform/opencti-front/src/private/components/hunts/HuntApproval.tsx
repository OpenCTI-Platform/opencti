import React from 'react';
import { Box, Stack } from '@mui/material';
import { Alert, Spinner, Text } from '@filigran/design-system';
import Button from '@common/button/Button';
import { useFormatter } from '../../../components/i18n';
import HuntQueryBlock from './HuntQueryBlock';
import { huntKindLabel } from './huntUtils';

const PANEL = {
  px: 3,
  py: 2.5,
  borderRadius: '4px',
  border: '1px solid var(--border-elevation-subtle-soft-layer-1-transparency-15)',
  background: 'var(--bg-elevation-default-layer-1)',
};

export const HuntPreparing = ({ onCancel }: { onCancel: () => void }) => {
  const { t_i18n } = useFormatter();
  return (
    <Box sx={PANEL}>
      <Stack direction="row" spacing={2} sx={{ alignItems: 'center' }}>
        <Spinner size="sm" />
        <Text variant="content-base" as="p" className="flex-1">
          {t_i18n('The platforms are translating the rules into their own queries. Nothing is searched yet.')}
        </Text>
        <Button variant="secondary" onClick={onCancel}>{t_i18n('Cancel run')}</Button>
      </Stack>
    </Box>
  );
};

interface HuntApprovalProps {
  items: ReadonlyArray<{ readonly id: string; readonly type: string; readonly kind: string; readonly value: string }>;
  queries: ReadonlyArray<{
    readonly source_id: string;
    readonly source_name: string;
    readonly item_id: string;
    readonly query?: string | null;
    readonly error?: string | null;
  }>;
  approving: boolean;
  refusal?: string | null;
  onApprove: () => void;
  onCancel: () => void;
}

// The exact text each platform will run, never shortened: approving runs what is shown here.
const HuntApproval = ({ items, queries, approving, refusal, onApprove, onCancel }: HuntApprovalProps) => {
  const { t_i18n } = useFormatter();
  const rules = items.filter((item) => item.type === 'rule');
  const values = items.filter((item) => item.type === 'value');
  return (
    <Box component="section" aria-labelledby="hunt-approval-title" sx={{ ...PANEL, border: '1px solid var(--color-feedback-warning-primary, currentColor)' }}>
      <Stack spacing={2.5}>
        <Box>
          <Text variant="title-md" as="h2" id="hunt-approval-title">{t_i18n('Approve the queries')}</Text>
          <Text variant="content-compact" as="p" className="text-default-secondary">
            {t_i18n('Nothing is searched yet. Approving runs exactly the queries shown here.')}
          </Text>
        </Box>
        {rules.map((rule) => {
          const translations = queries.filter((query) => query.item_id === rule.id);
          return (
            <Stack key={rule.id} spacing={1}>
              <Text variant="content-compact-bold" as="h3">{`${rule.value} · ${t_i18n(huntKindLabel(rule.kind))}`}</Text>
              {translations.length === 0 && (
                <Alert severity="warning" title={t_i18n('No selected platform can run this kind of rule: it will not be searched.')} />
              )}
              {translations.map((translation) => (
                <Box key={translation.source_id}>
                  <Text variant="content-caption" as="p" className="mb-1 text-default-secondary">{translation.source_name}</Text>
                  {translation.query
                    ? <HuntQueryBlock query={translation.query} />
                    : <Alert severity="error" title={t_i18n('This rule cannot be run on this platform')} description={translation.error ?? undefined} />}
                </Box>
              ))}
            </Stack>
          );
        })}
        {values.length > 0 && (
          <Box>
            <Text variant="content-compact-bold" as="h3">
              {t_i18n('{count, plural, one {# value is searched with them} other {# values are searched with them}}', { values: { count: values.length } })}
            </Text>
            <Box component="ul" sx={{ m: 0, pl: 2.5, maxHeight: 160, overflowY: 'auto', fontFamily: 'monospace', wordBreak: 'break-all' }}>
              {values.map((value) => <li key={value.id}><Text variant="content-caption">{value.value}</Text></li>)}
            </Box>
          </Box>
        )}
        {refusal && <Alert severity="error" title={t_i18n('The queries were not approved')} description={refusal} />}
        <Stack direction="row" spacing={1} sx={{ justifyContent: 'flex-end' }}>
          <Button variant="secondary" onClick={onCancel}>{t_i18n('Cancel run')}</Button>
          <Button onClick={onApprove} disabled={approving}>{t_i18n('Approve and run')}</Button>
        </Stack>
      </Stack>
    </Box>
  );
};

export default HuntApproval;
