import React from 'react';
import { Box, Stack } from '@mui/material';
import { Alert, Link, Text } from '@filigran/design-system';
import { useFormatter } from '../../../components/i18n';
import { huntKindLabel } from './huntUtils';

export interface HuntExecutionView {
  readonly source_id: string;
  readonly source_name: string;
  readonly status: string;
  readonly error?: string | null;
  readonly index?: string | null;
  readonly requests?: number | null;
  readonly retention_days?: number | null;
  readonly duration_ms: number;
  readonly link?: string | null;
  readonly fields: ReadonlyArray<{ readonly kind: string; readonly fields: ReadonlyArray<string> }>;
}

// How each source was searched: where, in which fields, with how many requests. Enough to check a hunt by hand.
const HuntSources = ({ executions }: { executions: ReadonlyArray<HuntExecutionView> }) => {
  const { t_i18n } = useFormatter();
  if (executions.length === 0) return null;
  return (
    <Box>
      <Text variant="title-sm" as="h2" className="mb-2">{t_i18n('How it was searched')}</Text>
      <Stack spacing={1}>
        {executions.map((execution) => {
          const details = [
            execution.index ? t_i18n('Index {index}', { values: { index: execution.index } }) : null,
            execution.requests ? t_i18n('{count, plural, one {# request} other {# requests}}', { values: { count: execution.requests } }) : null,
            execution.retention_days ? t_i18n('Keeps {days, plural, one {# day} other {# days}} of events', { values: { days: execution.retention_days } }) : null,
            t_i18n('{seconds} s', { values: { seconds: (execution.duration_ms / 1000).toFixed(1) } }),
          ].filter(Boolean).join(' · ');
          return (
            <Box
              key={execution.source_id}
              sx={{ px: 2, py: 1.5, borderRadius: '4px', border: '1px solid var(--border-elevation-subtle-soft-layer-1-transparency-15)', background: 'var(--bg-elevation-default-layer-1)' }}
            >
              <Stack direction="row" spacing={1.5} sx={{ alignItems: 'baseline' }}>
                <Text variant="content-compact-bold">{execution.source_name}</Text>
                <Text variant="content-caption" className="text-default-secondary">{details}</Text>
                <Box sx={{ flex: 1 }} />
                {execution.link && (
                  <Link href={execution.link} external size="compact" target="_blank" rel="noopener noreferrer">
                    {t_i18n('Open the whole hunt in {source}', { values: { source: execution.source_name } })}
                  </Link>
                )}
              </Stack>
              {execution.fields.length > 0 && (
                <Box sx={{ display: 'grid', gridTemplateColumns: '120px minmax(0, 1fr)', columnGap: 2, rowGap: 0.5, mt: 1.5 }}>
                  {execution.fields.map(({ kind, fields }) => (
                    <React.Fragment key={kind}>
                      <Text variant="content-caption" className="text-default-secondary">{t_i18n(huntKindLabel(kind))}</Text>
                      <Text variant="content-caption" style={{ fontFamily: 'monospace' }}>
                        {fields.length > 0 ? fields.join(', ') : t_i18n('Not searchable on this platform')}
                      </Text>
                    </React.Fragment>
                  ))}
                </Box>
              )}
              {execution.error && (
                <Alert severity="error" className="mt-2" title={t_i18n('The search failed on part of the values')} description={execution.error} />
              )}
            </Box>
          );
        })}
      </Stack>
    </Box>
  );
};

export default HuntSources;
