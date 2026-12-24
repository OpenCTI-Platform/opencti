import React, { Suspense, useState } from 'react';
import { graphql, useLazyLoadQuery } from 'react-relay';
import { useNavigate } from 'react-router';
import { Box, Stack } from '@mui/material';
import {
  Alert,
  Checkbox,
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogTitle,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  Text,
} from '@filigran/design-system';
import Button from '@common/button/Button';
import Tag from '@common/tag/Tag';
import Loader, { LoaderVariant } from '../../../components/Loader';
import { useFormatter } from '../../../components/i18n';
import useApiMutation from '../../../utils/hooks/useApiMutation';
import HuntSkippedList from './HuntSkippedList';
import { HUNT_PERIODS, huntKindLabel, huntPeriodLabel, huntRefusalOf, huntUnsupportedKinds } from './huntUtils';
import { HuntLaunchDialogQuery } from './__generated__/HuntLaunchDialogQuery.graphql';
import { HuntLaunchDialogMutation } from './__generated__/HuntLaunchDialogMutation.graphql';

export const huntLaunchDialogQuery = graphql`
  query HuntLaunchDialogQuery($input_ids: [ID!]!) {
    huntPreview(input_ids: $input_ids) {
      observables_count
      max_observables
      kinds {
        kind
        count
      }
      rules_count
      max_rules
      rules {
        name
        language
      }
      skipped_count
      skipped {
        entity_id
        entity_name
        reason
      }
    }
    huntSources {
      id
      name
      type
      active
      supported_kinds
      supported_languages
    }
  }
`;

const huntLaunchDialogMutation = graphql`
  mutation HuntLaunchDialogMutation($input: HuntLaunchInput!) {
    huntLaunch(input: $input) {
      id
      hunt_id
    }
  }
`;

// Kind labels as the launch dialog counts them ("12 IP addresses").
const kindCountLabel = (kind: string) => {
  switch (kind) {
    case 'ipv4':
    case 'ipv6':
      return '{count, plural, one {# IP address} other {# IP addresses}}';
    case 'domain':
      return '{count, plural, one {# domain} other {# domains}}';
    case 'url':
      return '{count, plural, one {# URL} other {# URLs}}';
    default:
      return '{count, plural, one {# hash} other {# hashes}}';
  }
};

const groupKinds = (kinds: ReadonlyArray<{ kind: string; count: number }>) => {
  const grouped = new Map<string, number>();
  kinds.forEach(({ kind, count }) => {
    const label = kindCountLabel(kind);
    grouped.set(label, (grouped.get(label) ?? 0) + count);
  });
  return Array.from(grouped.entries());
};

// The platforms an analyst last launched with: the next hunt starts from them.
const PREFERENCES_KEY = 'opencti-hunt-launch-preferences';
const DEFAULT_PERIOD_DAYS = 30;

const readSourceIds = (): string[] => {
  try {
    return (JSON.parse(localStorage.getItem(PREFERENCES_KEY) ?? '{}') as { sourceIds?: string[] }).sourceIds ?? [];
  } catch {
    return [];
  }
};

const saveSourceIds = (sourceIds: string[]) => {
  try {
    localStorage.setItem(PREFERENCES_KEY, JSON.stringify({ sourceIds }));
  } catch {
    // Storage full or disabled: the next hunt starts from the defaults.
  }
};

interface HuntLaunchFormProps {
  inputIds: string[];
  onClose: () => void;
}

const HuntLaunchForm = ({ inputIds, onClose }: HuntLaunchFormProps) => {
  const { t_i18n, nsdt } = useFormatter();
  const navigate = useNavigate();
  const { huntPreview, huntSources } = useLazyLoadQuery<HuntLaunchDialogQuery>(
    huntLaunchDialogQuery,
    { input_ids: inputIds },
    { fetchPolicy: 'network-only' },
  );
  const [preferredIds] = useState(readSourceIds);
  const activeSourceIds = huntSources.filter((source) => source.active).map((source) => source.id);
  const preferredSourceIds = preferredIds.filter((id) => activeSourceIds.includes(id));
  const [periodDays, setPeriodDays] = useState(DEFAULT_PERIOD_DAYS);
  // A source added since the last hunt is not left out silently: with no remembered source still running, every running source is selected.
  const [selectedSources, setSelectedSources] = useState<string[]>(preferredSourceIds.length > 0 ? preferredSourceIds : activeSourceIds);
  const [refusal, setRefusal] = useState<{ message: string; retryAt: string | null } | null>(null);
  const [commitLaunch, launching] = useApiMutation<HuntLaunchDialogMutation>(huntLaunchDialogMutation);

  const observablesCount = huntPreview?.observables_count ?? 0;
  const rulesCount = huntPreview?.rules_count ?? 0;
  const skippedCount = huntPreview?.skipped_count ?? 0;
  const tooMany = observablesCount > (huntPreview?.max_observables ?? 0);
  const tooManyRules = rulesCount > (huntPreview?.max_rules ?? 0);
  const rules = huntPreview?.rules ?? [];
  const kinds = (huntPreview?.kinds ?? []).map(({ kind }) => kind);
  const chosen = huntSources.filter((source) => selectedSources.includes(source.id));
  const unsupported = huntUnsupportedKinds(kinds, rules.map(({ language }) => language), chosen);
  // The server refuses a hunt none of the chosen platforms can search.
  const nothingSupported = chosen.length > 0
    && unsupported.kinds.length === new Set(kinds).size
    && unsupported.languages.length === new Set(rules.map(({ language }) => language)).size;
  const canLaunch = observablesCount + rulesCount > 0 && !tooMany && !tooManyRules && chosen.length > 0 && !nothingSupported && !launching;

  const toggleSource = (id: string) => {
    setSelectedSources((current) => (current.includes(id) ? current.filter((sourceId) => sourceId !== id) : [...current, id]));
  };

  const launch = () => {
    saveSourceIds(selectedSources);
    setRefusal(null);
    commitLaunch({
      variables: { input: { input_ids: inputIds, period_days: periodDays, source_ids: selectedSources, entry_point: 'entity' } },
      onError: (error) => setRefusal(huntRefusalOf(error)),
      onCompleted: (response) => {
        onClose();
        const run = response.huntLaunch;
        if (run) navigate(`/dashboard/hunts/${run.hunt_id}/runs/${run.id}`);
      },
    });
  };

  if (observablesCount + rulesCount === 0) {
    return (
      <>
        <DialogBody>
          <Text variant="content-compact">
            {t_i18n('Nothing to hunt: no valid IP address, domain, URL, hash or detection rule was found in the selection.')}
          </Text>
          <HuntSkippedList skipped={huntPreview?.skipped ?? []} count={skippedCount} />
        </DialogBody>
        <DialogFooter>
          <Button variant="secondary" onClick={onClose}>{t_i18n('Close')}</Button>
        </DialogFooter>
      </>
    );
  }

  return (
    <>
      <DialogBody>
        <Stack spacing={3}>
          <Box>
            <Text variant="content-compact" as="p" className="mb-2">
              {t_i18n('Search for {count, plural, one {# item} other {# items}} from the selection.', { values: { count: observablesCount + rulesCount } })}
            </Text>
            <Stack direction="row" spacing={1} useFlexGap sx={{ flexWrap: 'wrap' }}>
              {groupKinds(huntPreview?.kinds ?? []).map(([label, count]) => (
                <Tag key={label} label={t_i18n(label, { values: { count } })} />
              ))}
              {rulesCount > 0 && <Tag label={t_i18n('{count, plural, one {# detection rule} other {# detection rules}}', { values: { count: rulesCount } })} />}
            </Stack>
            {rules.length > 0 && (
              <Box sx={{ mt: 1 }}>
                <Box component="ul" sx={{ m: 0, pl: 2.5, maxHeight: 160, overflowY: 'auto' }}>
                  {rules.map((rule, index) => (
                    <li key={`${index}-${rule.name}`}>
                      <Text variant="content-caption">{`${rule.name} · ${t_i18n(huntKindLabel(rule.language))}`}</Text>
                    </li>
                  ))}
                </Box>
                <Text variant="content-caption" as="p" className="text-default-secondary">
                  {t_i18n('You will see the exact query of each platform and approve it before anything is searched.')}
                </Text>
              </Box>
            )}
            <Box sx={{ mt: 1 }}>
              <HuntSkippedList skipped={huntPreview?.skipped ?? []} count={skippedCount} />
            </Box>
            {tooMany && (
              <Alert severity="warning" className="mt-2" title={t_i18n('{count} values: a hunt searches {max} values at most. Narrow the selection.', { values: { count: observablesCount, max: huntPreview?.max_observables ?? 0 } })} />
            )}
            {tooManyRules && (
              <Alert severity="warning" className="mt-2" title={t_i18n('{count} rules: a hunt runs {max} rules at most. Narrow the selection.', { values: { count: rulesCount, max: huntPreview?.max_rules ?? 0 } })} />
            )}
          </Box>
          <Box>
            <Text variant="title-sm" as="p" className="mb-2">{t_i18n('Time range')}</Text>
            {/* FDS-WORKAROUND #106: a text segmented control once ButtonGroupItem takes text. */}
            <Select value={String(periodDays)} onValueChange={(value) => setPeriodDays(Number(value))}>
              <SelectTrigger aria-label={t_i18n('Time range')}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent aria-label={t_i18n('Time range')}>
                {HUNT_PERIODS.map((days) => (
                  <SelectItem key={days} value={String(days)}>{t_i18n(huntPeriodLabel(days))}</SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Box>
          <Box>
            <Text variant="title-sm" as="p" className="mb-2">{t_i18n('Security platforms')}</Text>
            {huntSources.length === 0 && (
              <Alert severity="info" title={t_i18n('No hunting source yet. An administrator deploys a hunt connector, such as Elastic Hunt, for each platform to search.')} />
            )}
            <Stack spacing={1}>
              {huntSources.map((source) => (
                <Box key={source.id}>
                  <Checkbox
                    checked={source.active && selectedSources.includes(source.id)}
                    onCheckedChange={() => toggleSource(source.id)}
                    disabled={!source.active}
                    label={source.name}
                  />
                  {!source.active && (
                    <Text variant="content-caption" as="p" className="ml-7 text-feedback-warning-primary">
                      {t_i18n('Unavailable: its connector is not running.')}
                    </Text>
                  )}
                </Box>
              ))}
            </Stack>
          </Box>
          {chosen.length > 0 && unsupported.kinds.map((kind) => (
            <Alert
              key={kind}
              severity="warning"
              title={t_i18n('No chosen platform can search {kind}: these values will not be searched.', { values: { kind: t_i18n(huntKindLabel(kind)) } })}
            />
          ))}
          {chosen.length > 0 && unsupported.languages.map((language) => (
            <Alert
              key={language}
              severity="warning"
              title={t_i18n('No chosen platform can run {language}: these rules will not be searched.', { values: { language: t_i18n(huntKindLabel(language)) } })}
            />
          ))}
          {refusal && (
            <Alert
              severity="error"
              title={refusal.message}
              description={refusal.retryAt ? t_i18n('You can try again after {date}.', { values: { date: nsdt(refusal.retryAt) } }) : undefined}
            />
          )}
        </Stack>
      </DialogBody>
      <DialogFooter className="justify-between">
        <Text variant="content-caption">
          {t_i18n('{items, plural, one {# item} other {# items}} · {sources, plural, one {# source} other {# sources}}', {
            values: { items: observablesCount + rulesCount, sources: selectedSources.length },
          })}
        </Text>
        <Stack direction="row" spacing={1}>
          <Button variant="secondary" onClick={onClose}>{t_i18n('Cancel')}</Button>
          <Button onClick={launch} disabled={!canLaunch}>{t_i18n('Launch hunt')}</Button>
        </Stack>
      </DialogFooter>
    </>
  );
};

// The server refuses to preview what it would refuse to hunt, such as an object the analyst cannot read: its reason is shown.
class PreviewBoundary extends React.Component<{ children: React.ReactNode; onClose: () => void }, { error: unknown }> {
  constructor(props: { children: React.ReactNode; onClose: () => void }) {
    super(props);
    this.state = { error: null };
  }

  static getDerivedStateFromError(error: unknown) {
    return { error };
  }

  render() {
    const { error } = this.state;
    const { children, onClose } = this.props;
    return error ? <PreviewFailure message={huntRefusalOf(error).message} onClose={onClose} /> : children;
  }
}

const PreviewFailure = ({ message, onClose }: { message: string; onClose: () => void }) => {
  const { t_i18n } = useFormatter();
  return (
    <>
      <DialogBody>
        <Alert severity="error" title={message} />
      </DialogBody>
      <DialogFooter>
        <Button variant="secondary" onClick={onClose}>{t_i18n('Close')}</Button>
      </DialogFooter>
    </>
  );
};

interface HuntLaunchDialogProps {
  open: boolean;
  inputIds: string[];
  onClose: () => void;
}

const HuntLaunchDialog = ({ open, inputIds, onClose }: HuntLaunchDialogProps) => {
  const { t_i18n } = useFormatter();
  return (
    <Dialog open={open} onOpenChange={(isOpen) => !isOpen && onClose()}>
      <DialogContent size="md">
        <DialogTitle>
          <Text as="span" variant="title-md">{t_i18n('Run a hunt')}</Text>
        </DialogTitle>
        {open && (
          <PreviewBoundary onClose={onClose}>
            <Suspense fallback={<Loader variant={LoaderVariant.inElement} />}>
              <HuntLaunchForm inputIds={inputIds} onClose={onClose} />
            </Suspense>
          </PreviewBoundary>
        )}
      </DialogContent>
    </Dialog>
  );
};

export default HuntLaunchDialog;
