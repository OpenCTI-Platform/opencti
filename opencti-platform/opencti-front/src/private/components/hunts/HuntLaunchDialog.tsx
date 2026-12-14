import React, { Suspense, useState } from 'react';
import { graphql, useLazyLoadQuery } from 'react-relay';
import { useNavigate } from 'react-router';
import { Alert, Box, Stack } from '@mui/material';
import {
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
import { HUNT_PERIODS, huntPeriodLabel } from './huntUtils';
import HuntEntityPicker from './HuntEntityPicker';
import { HuntLaunchDialogQuery } from './__generated__/HuntLaunchDialogQuery.graphql';
import { HuntLaunchDialogMutation } from './__generated__/HuntLaunchDialogMutation.graphql';

const huntLaunchDialogQuery = graphql`
  query HuntLaunchDialogQuery($input_ids: [ID!]!) {
    huntPreview(input_ids: $input_ids) {
      observables_count
      max_observables
      kinds {
        kind
        count
      }
    }
    huntSources {
      id
      name
      type
      active
      supported_kinds
    }
  }
`;

const huntLaunchDialogMutation = graphql`
  mutation HuntLaunchDialogMutation($input: HuntLaunchInput!) {
    huntLaunch(input: $input) {
      id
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

// The period and sources an analyst last launched with: the next hunt starts from them.
const PREFERENCES_KEY = 'opencti-hunt-launch-preferences';
const DEFAULT_PERIOD_DAYS = 7;

interface HuntLaunchPreferences {
  periodDays: number;
  sourceIds: string[];
}

const readPreferences = (): Partial<HuntLaunchPreferences> => {
  try {
    return JSON.parse(localStorage.getItem(PREFERENCES_KEY) ?? '{}') as Partial<HuntLaunchPreferences>;
  } catch {
    return {};
  }
};

const savePreferences = (preferences: HuntLaunchPreferences) => {
  try {
    localStorage.setItem(PREFERENCES_KEY, JSON.stringify(preferences));
  } catch {
    // Storage full or disabled: the next hunt starts from the defaults.
  }
};

interface HuntLaunchFormProps {
  inputIds: string[];
  entryPoint: 'entity' | 'picker';
  onClose: () => void;
}

const HuntLaunchForm = ({ inputIds, entryPoint, onClose }: HuntLaunchFormProps) => {
  const { t_i18n } = useFormatter();
  const navigate = useNavigate();
  const { huntPreview, huntSources } = useLazyLoadQuery<HuntLaunchDialogQuery>(
    huntLaunchDialogQuery,
    { input_ids: inputIds },
    { fetchPolicy: 'network-only' },
  );
  const [preferences] = useState(readPreferences);
  const activeSourceIds = huntSources.filter((source) => source.active).map((source) => source.id);
  const preferredSourceIds = (preferences.sourceIds ?? []).filter((id) => activeSourceIds.includes(id));
  const [periodDays, setPeriodDays] = useState(HUNT_PERIODS.includes(preferences.periodDays ?? 0) ? preferences.periodDays as number : DEFAULT_PERIOD_DAYS);
  // A source added since the last hunt is not left out silently: with no remembered source still running, every running source is selected.
  const [selectedSources, setSelectedSources] = useState<string[]>(preferredSourceIds.length > 0 ? preferredSourceIds : activeSourceIds);
  const [commitLaunch, launching] = useApiMutation<HuntLaunchDialogMutation>(huntLaunchDialogMutation);

  const observablesCount = huntPreview?.observables_count ?? 0;
  const tooMany = observablesCount > (huntPreview?.max_observables ?? 0);
  const canLaunch = observablesCount > 0 && !tooMany && selectedSources.length > 0 && !launching;

  const toggleSource = (id: string) => {
    setSelectedSources((current) => (current.includes(id) ? current.filter((sourceId) => sourceId !== id) : [...current, id]));
  };

  const launch = () => {
    savePreferences({ periodDays, sourceIds: selectedSources });
    commitLaunch({
      variables: { input: { input_ids: inputIds, period_days: periodDays, source_ids: selectedSources, entry_point: entryPoint } },
      onCompleted: (response) => {
        onClose();
        if (response.huntLaunch?.id) navigate(`/dashboard/hunts/${response.huntLaunch.id}`);
      },
    });
  };

  if (observablesCount === 0) {
    return (
      <>
        <DialogBody>
          <Text variant="content-compact">
            {t_i18n('Nothing to hunt: no IP address, domain, URL or hash was found in the selection.')}
          </Text>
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
              {t_i18n('Search for {count, plural, one {# unique observable} other {# unique observables}} from the selection.', { values: { count: observablesCount } })}
            </Text>
            <Stack direction="row" spacing={1} useFlexGap sx={{ flexWrap: 'wrap' }}>
              {groupKinds(huntPreview?.kinds ?? []).map(([label, count]) => (
                <Tag key={label} label={t_i18n(label, { values: { count } })} />
              ))}
            </Stack>
            {tooMany && (
              <Alert severity="warning" sx={{ mt: 1 }}>
                {t_i18n('A hunt searches {max} values at most: narrow the selection.', { values: { max: huntPreview?.max_observables ?? 0 } })}
              </Alert>
            )}
          </Box>
          <Box>
            <Text variant="title-sm" as="p" className="mb-2">{t_i18n('Time range')}</Text>
            {/* FDS-WORKAROUND #105: a text segmented control once ButtonGroupItem takes text. */}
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
            <Text variant="title-sm" as="p" className="mb-2">{t_i18n('Search sources')}</Text>
            {huntSources.length === 0 && (
              <Alert severity="info">
                {t_i18n('No hunting source yet. An administrator deploys a hunt connector, such as Elastic Hunt, for each platform to search.')}
              </Alert>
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
        </Stack>
      </DialogBody>
      <DialogFooter className="justify-between">
        <Text variant="content-caption">
          {t_i18n('{observables, plural, one {# observable} other {# observables}} · {sources, plural, one {# source} other {# sources}}', {
            values: { observables: observablesCount, sources: selectedSources.length },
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

interface HuntLaunchDialogProps {
  open: boolean;
  // What to hunt. Left empty (the "New hunt" button), the dialog first asks for it.
  inputIds?: string[];
  onClose: () => void;
}

const HuntLaunchDialog = ({ open, inputIds = [], onClose }: HuntLaunchDialogProps) => {
  const { t_i18n } = useFormatter();
  const [pickedIds, setPickedIds] = useState<string[] | null>(null);
  const close = () => {
    setPickedIds(null);
    onClose();
  };
  const targetIds = inputIds.length > 0 ? inputIds : pickedIds;
  return (
    <Dialog open={open} onOpenChange={(isOpen) => !isOpen && close()}>
      {/* Picking what to hunt needs room for long report names and the suggestions; the launch step stays compact. */}
      <DialogContent size={targetIds ? 'md' : 'lg'}>
        <DialogTitle>
          <Text as="span" variant="title-md">{targetIds ? t_i18n('Run a hunt') : t_i18n('New hunt')}</Text>
        </DialogTitle>
        {open && !targetIds && <HuntEntityPicker onContinue={setPickedIds} onClose={close} />}
        {open && targetIds && (
          <Suspense fallback={<Loader variant={LoaderVariant.inElement} />}>
            <HuntLaunchForm inputIds={targetIds} entryPoint={inputIds.length > 0 ? 'entity' : 'picker'} onClose={close} />
          </Suspense>
        )}
      </DialogContent>
    </Dialog>
  );
};

export default HuntLaunchDialog;
