import React, { FunctionComponent, useCallback, useEffect, useRef, useState } from 'react';
import { commitMutation, fetchQuery, graphql, useRelayEnvironment } from 'react-relay';
import { Alert, ProgressBar, Text } from '@filigran/design-system';
import { useTheme } from '@mui/material/styles';
import Button from '@common/button/Button';
import Dialog from '@common/dialog/Dialog';
import { useFormatter } from '../../../../../components/i18n';
import type { Theme } from '../../../../../components/Theme';
import { handleError } from '../../../../../relay/environment';
import useApiMutation from '../../../../../utils/hooks/useApiMutation';
import type { FieldOption } from '../../../../../utils/field';
import { ConfigPresetImportPreviewResultQuery, ConfigPresetImportPreviewResultQuery$data } from './__generated__/ConfigPresetImportPreviewResultQuery.graphql';
import { ConfigPresetImportPreviewRunQuery } from './__generated__/ConfigPresetImportPreviewRunQuery.graphql';
import { ConfigPresetImportPreviewStartMutation } from './__generated__/ConfigPresetImportPreviewStartMutation.graphql';
import { ConfigPresetImportPreviewSaveMutation } from './__generated__/ConfigPresetImportPreviewSaveMutation.graphql';
import { toConfigImportModes, toConfigPresetSelection } from './configPresetImportSelection';
import {
  ConfigImportMode,
  ConfigImportModes,
  configImportModeOf,
  DEFAULT_CONFIG_IMPORT_MODE,
  isConfigImportMode,
  sharedConfigImportMode,
  withConfigImportMode,
  withConfigImportModeForItems,
} from '../configImportMode';
import ConfigPresetImportBusyPanel from './ConfigPresetImportBusyPanel';
import ConfigPresetImportModeSelect from './ConfigPresetImportModeSelect';
import ConfigPresetImportUpload, { getConfigPresetImportFileName } from './ConfigPresetImportUpload';
import { getConfigPresetErrorReason } from './configPresetImportStep';
import { CONFIG_PRESET_REASON_RUN_LOST, ConfigPresetImportRunError, followConfigPresetImportRun } from './configPresetImportRun';

// The reason of a preview whose result is too large to be kept: the bundle has to be split
const CONFIG_PRESET_REASON_PREVIEW_TOO_LARGE = 'preview_too_large';
import {
  buildConfigPresetSelections,
  ConfigPresetSelection,
  getConfigPresetForcedItems,
  getConfigPresetRequiredBy,
  isConfigPresetItemSelected,
  isSingletonConfigPresetType,
  selectAllConfigPresetItems,
  toggleConfigPresetItem,
  toggleConfigPresetTypes,
} from '../configPresetSelection';
import { ConfigPresetItemRow } from '../ConfigPresetItemRow';
import ConfigPresetImportActions from './ConfigPresetImportActions';
import ConfigPresetImportItems from './ConfigPresetImportItems';
import ConfigPresetStickyFooter from './ConfigPresetStickyFooter';
import ConfigPresetImportMessages from './ConfigPresetImportMessages';
import useConfigPresetDefaultNote from './useConfigPresetDefaultNote';
import ConfigPresetResultLine, { CODE_UNCHANGED, translateReasons } from './ConfigPresetResultLine';
import ConfigPresetCredentialsDialog from './ConfigPresetCredentialsDialog';
import ConfigPresetCredentialsItemRow from './ConfigPresetCredentialsItemRow';
import ConfigPresetServiceAccountDialog from './ConfigPresetServiceAccountDialog';
import { readConfigPresetImportOptions, writeConfigPresetImportOptions } from './configPresetImportOptions';
import { translateConfigPresetEntityTypes } from '../configPresetEntityTypes';
import useConfigPresetLockedTypes from '../useConfigPresetLockedTypes';
import ConfigPresetSelectionAccordion, { describeEnabled, describeType } from '../ConfigPresetSelectionAccordion';
import type { ConfigPresetImportSession } from './ConfigPresetImportWizard';

const SAVE_DELAY_MS = 500;
// The expected results wait for the changes to stop, but the first ones are asked at once
const SIMULATE_DELAY_MS = 300;

// The preview is computed in the background: started, followed every second, then read once it is done
const configPresetImportPreviewStartMutation = graphql`
  mutation ConfigPresetImportPreviewStartMutation($file_id: ID!, $restart: Boolean) {
    configPresetImportPreviewStart(file_id: $file_id, restart: $restart) {
      run_id
      status
      percent
      error_reason
      error_message
    }
  }
`;

const configPresetImportPreviewRunQuery = graphql`
  query ConfigPresetImportPreviewRunQuery($file_id: ID!) {
    configPresetImportRun(file_id: $file_id, kind: PREVIEW) {
      run_id
      status
      percent
      error_reason
      error_message
    }
  }
`;

const configPresetImportPreviewResultQuery = graphql`
  query ConfigPresetImportPreviewResultQuery($file_id: ID!, $run_id: ID!) {
    configPresetImportPreviewResult(file_id: $file_id, run_id: $run_id) {
      bundle_name
      openCTI_version
      generated_at
      ignored
      types {
        key
        label
        description
        lockedByEnterpriseEdition
        modes
        defaultMode
        group {
          key
          label
        }
        items {
          key
          label
          translatable
          isDefault
          existsAsDefault
          exists
          conflict
          isEnabled
          incompatibility
          fields {
            key
            value
          }
          credentials {
            key
            description
            required
            stored
            secret
            type
          }
          dependsOn {
            type
            key
          }
          expected {
            status
            reason
            code
          }
        }
        itemsPageInfo {
          hasNextPage
          globalCount
        }
        conflictsCount
        incompatibleCount
      }
    }
  }
`;

const configPresetImportPreviewSaveMutation = graphql`
  mutation ConfigPresetImportPreviewSaveMutation($file_id: ID!, $selections: [ConfigPresetSelectionInput!]!, $revision: Int!) {
    configPresetImportSessionSave(file_id: $file_id, selections: $selections, revision: $revision) {
      revision
    }
  }
`;

type Preview = NonNullable<ConfigPresetImportPreviewResultQuery$data['configPresetImportPreviewResult']>;
type PreviewType = Preview['types'][number];
type PreviewItem = PreviewType['items'][number];

// The mode of an item of the type in conflict that the user did not choose one for: COPY for the types whose copies are the safer default
const typeDefaultMode = (type: { readonly defaultMode: string } | undefined): ConfigImportMode => {
  return type && isConfigImportMode(type.defaultMode) ? type.defaultMode : DEFAULT_CONFIG_IMPORT_MODE;
};

type ImportSelections = ReturnType<typeof buildConfigPresetSelections>;

export type ImportCredentials = { type: string; key: string; values: { key: string; secret: string }[] }[];

export interface ImportItemOptions {
  credentials: ImportCredentials;
  service_accounts: { type: string; key: string; user_id: string }[];
}

// The expected result of a processed item
interface SimulatedResult {
  readonly type: string;
  readonly key: string;
  readonly status: string;
  readonly reason?: string | null;
  readonly code?: string | null;
}

// A row shows what the import would do unless there is nothing to say: an item that is created as it is, one that has nothing to
// change on the platform, or one that is overwritten and has its choice (the choice says it)
const isResultShown = (result: SimulatedResult, hasChoice: boolean) => {
  if (result.status === 'CREATED' && !result.reason) {
    return false;
  }
  if (result.status === 'SKIPPED' && result.code === 'nothing_to_import') {
    return false;
  }
  return !(result.status === 'OVERWRITTEN' && hasChoice);
};

export interface ConfigPresetImportPreviewProps {
  session: ConfigPresetImportSession;
  // An import of another administrator runs: Apply waits for it, the preview and the expected results stay available
  isOtherImportRunning: boolean;
  // When the last import ended: the preview and the expected results are read again, the platform is no longer the one they were computed on
  lastFinishedAt?: string | null;
  // The administrator whose import refused the last Apply
  startedBy?: string | null;
  // Sends the real import: the selection is saved first
  onApply: (selections: ImportSelections, itemOptions: ImportItemOptions) => void;
  // The expected result of each item of the selection: reads only, the results come back through onCompleted. Returns what stops it: a
  // newer selection replaces it
  onSimulate: (
    fileId: string,
    selections: ImportSelections,
    itemOptions: ImportItemOptions,
    callbacks: { onCompleted: (results: ReadonlyArray<SimulatedResult>) => void; onError: (error: Error) => void },
  ) => () => void;
  onStartOver: () => void;
  // Another bundle was picked in the field that shows under a bundle that cannot be imported
  onUploaded: () => void;
  onFileMissing: () => void;
}

const ConfigPresetImportPreview: FunctionComponent<ConfigPresetImportPreviewProps> = ({
  session,
  isOtherImportRunning,
  lastFinishedAt,
  startedBy,
  onApply,
  onSimulate,
  onStartOver,
  onUploaded,
  onFileMissing,
}) => {
  const { t_i18n } = useFormatter();
  const defaultNoteOf = useConfigPresetDefaultNote();
  const theme = useTheme<Theme>();
  const environment = useRelayEnvironment();
  const [preview, setPreview] = useState<Preview | null>(null);
  // How many times the preview was read: the pages of a type listed page by page come from what the backend kept of the last one
  const [previewRevision, setPreviewRevision] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [selection, setSelection] = useState<ConfigPresetSelection>({});
  // What the import does with the items that exist, by item; saved with the selection
  const [importModes, setImportModes] = useState<ConfigImportModes>({});
  // The type whose items are managed in the sub-view, when it is listed page by page
  const [managedTypeKey, setManagedTypeKey] = useState<string | null>(null);
  const [confirmStartOver, setConfirmStartOver] = useState(false);
  const [credentials, setCredentials] = useState<Record<string, Record<string, string>>>(() => readConfigPresetImportOptions(session.file_id)?.credentials ?? {});
  const [credentialsItem, setCredentialsItem] = useState<{ typeKey: string; item: PreviewType['items'][number] } | null>(null);
  const [serviceAccounts, setServiceAccounts] = useState<Record<string, FieldOption>>(() => readConfigPresetImportOptions(session.file_id)?.serviceAccounts ?? {});
  const [serviceAccountItem, setServiceAccountItem] = useState<{ typeKey: string; item: PreviewType['items'][number] } | null>(null);
  // The expected results, by `<type>/<key>`: held here only, never saved; computed again when the selection changes
  const [results, setResults] = useState<Record<string, SimulatedResult> | null>(null);
  // The modes the results were computed with: a result of another mode than the one chosen is not shown
  const [resultsModes, setResultsModes] = useState<ConfigImportModes>({});
  // Only the response of the latest request is kept
  const simulationRef = useRef(0);
  const hasSimulatedRef = useRef(false);
  const isMountedRef = useRef(true);
  const onSimulateRef = useRef(onSimulate);
  onSimulateRef.current = onSimulate;
  const hasLoadedRef = useRef(false);
  // The selection of a new upload is everything: the preview gives the results of its first dry run, which is not sent
  const isNewUploadRef = useRef(false);
  const stopSimulationRef = useRef<(() => void) | null>(null);
  // The preview is read again when a license is activated, which unlocks the types that need it
  const [reloadCount, setReloadCount] = useState(0);
  const reload = useCallback(() => setReloadCount((count) => count + 1), []);
  const [commitSave] = useApiMutation<ConfigPresetImportPreviewSaveMutation>(configPresetImportPreviewSaveMutation);
  // The revision only goes up: the backend ignores a lower one
  const revisionRef = useRef(session.revision);
  const pendingRef = useRef<ReturnType<typeof buildConfigPresetSelections> | null>(null);
  const timerRef = useRef<number | null>(null);
  // The saves sent and not answered yet: Apply waits for them too, not only for the one still in its delay
  const inFlightRef = useRef<Promise<void> | null>(null);
  const commitSaveRef = useRef(commitSave);
  commitSaveRef.current = commitSave;

  // The preview is computed in the background and followed until it is done. It is computed again each time it is read (the wizard opened,
  // a license activated, another import that ended): the platform may have changed since. Another tab that follows it follows the new run.
  // A follow that is no longer wanted (the dialog is closed, the file is replaced, the preview is read again) stops asking: what it would
  // read is dropped.
  const [loadingPercent, setLoadingPercent] = useState(0);
  useEffect(() => {
    const cancel = { cancelled: false };
    const variables = { file_id: session.file_id };
    followConfigPresetImportRun<Preview>({
      start: (restart) => new Promise((resolve, reject) => {
        commitMutation<ConfigPresetImportPreviewStartMutation>(environment, {
          mutation: configPresetImportPreviewStartMutation,
          variables: { ...variables, restart },
          onCompleted: (response) => resolve(response.configPresetImportPreviewStart),
          onError: reject,
        });
      }),
      readRun: () => fetchQuery<ConfigPresetImportPreviewRunQuery>(environment, configPresetImportPreviewRunQuery, variables, { fetchPolicy: 'network-only' })
        .toPromise()
        .then((data) => data?.configPresetImportRun ?? null),
      readResult: (runId) => fetchQuery<ConfigPresetImportPreviewResultQuery>(
        environment,
        configPresetImportPreviewResultQuery,
        { ...variables, run_id: runId },
        { fetchPolicy: 'network-only' },
      ).toPromise().then((data) => data?.configPresetImportPreviewResult ?? null),
      // The bar only goes up
      onProgress: (percent) => setLoadingPercent((previous) => Math.max(previous, percent)),
    }, cancel, true).then((loaded) => {
      setPreview(loaded);
      setPreviewRevision((revision) => revision + 1);
      if (!hasLoadedRef.current) {
        hasLoadedRef.current = true;
        // A new upload has no saved selection yet: every item starts selected, as in the export
        const isNew = session.revision === 0 && session.selections.length === 0;
        isNewUploadRef.current = isNew;
        setSelection(isNew ? selectAllConfigPresetItems(loaded.types) : toConfigPresetSelection(session.selections));
        setImportModes(toConfigImportModes(session.selections));
      }
    }, (err: Error) => {
      const reason = getConfigPresetErrorReason(err);
      if (reason === 'file_missing') {
        onFileMissing();
      } else if (!hasLoadedRef.current) {
        // A run that failed says why; a request that kept failing (the network, a node that restarts) can be tried again
        setError(reason ?? (err instanceof ConfigPresetImportRunError ? 'error' : CONFIG_PRESET_REASON_RUN_LOST));
      } else {
        // A reload that fails (after a license change) leaves the preview that is shown: the error is only notified
        handleError(err);
      }
    });
    return () => {
      cancel.cancelled = true;
    };
  }, [environment, session.file_id, reloadCount]);

  // Cancels the preview that is loading and starts over: the pending zip is deleted, which stops its preview on the backend
  const handleCancelLoading = () => {
    onStartOver();
  };

  // Resolved once the save is answered, whatever the answer. A failure is notified by the global error toast; a file that is no longer
  // the one of the session (another tab uploaded a new one) sends the wizard back to the upload.
  const flushSave = useCallback((): Promise<void> => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    if (!pendingRef.current) {
      return inFlightRef.current ?? Promise.resolve();
    }
    const selections = pendingRef.current;
    pendingRef.current = null;
    const previous = inFlightRef.current;
    const sent = new Promise<void>((resolve) => {
      commitSaveRef.current({
        variables: { file_id: session.file_id, selections, revision: revisionRef.current },
        onCompleted: () => resolve(),
        onError: (err) => {
          if (getConfigPresetErrorReason(err) === 'file_missing') {
            onFileMissing();
          }
          resolve();
        },
      });
    });
    const answered = previous ? Promise.all([previous, sent]).then(() => undefined) : sent;
    inFlightRef.current = answered;
    answered.then(() => {
      if (inFlightRef.current === answered) {
        inFlightRef.current = null;
      }
    });
    return answered;
  }, [session.file_id]);

  useEffect(() => {
    writeConfigPresetImportOptions(session.file_id, { credentials, serviceAccounts });
  }, [session.file_id, credentials, serviceAccounts]);

  // A pending save is sent on close
  useEffect(() => () => {
    flushSave();
  }, [flushSave]);
  useEffect(() => () => {
    isMountedRef.current = false;
    stopSimulationRef.current?.();
  }, []);

  // A type with thousands of items lists its first page: its count comes from the API, the next pages from the sub-view
  const types = preview ? preview.types : [];
  const givenCredentials = (typeKey: string, itemKey: string) => credentials[`${typeKey}/${itemKey}`] ?? {};
  // A secret stored on the platform is kept on overwrite, never on a copy
  const requiredCredentials = (typeKey: string, item: PreviewType['items'][number]) => {
    const isCopy = configImportModeOf(importModes, typeKey, item.key, typeDefaultMode(types.find(({ key }) => key === typeKey))) === 'COPY';
    return item.credentials.map((credential) => ({ ...credential, required: credential.required && (isCopy || !credential.stored) }));
  };
  // An item whose required secrets are not entered cannot be imported: it stays unchecked, as a type the license locks
  const isCredentialsLocked = (typeKey: string, item: PreviewType['items'][number]) => {
    return requiredCredentials(typeKey, item).some(({ key, required }) => required && (givenCredentials(typeKey, item.key)[key] ?? '') === '');
  };
  const credentialsLockedItems: Record<string, string[]> = Object.fromEntries(types.map((type) => [
    type.key,
    type.items.filter((item) => isCredentialsLocked(type.key, item)).map((item) => item.key),
  ]));
  const importableSelection = types.reduce((current, type) => credentialsLockedItems[type.key]
    .reduce((next, itemKey) => toggleConfigPresetItem(next, type.key, itemKey, false), current), selection);
  const forced = getConfigPresetForcedItems(types, importableSelection);
  const requiredBy = getConfigPresetRequiredBy(types, importableSelection);
  const selections = buildConfigPresetSelections(types, importableSelection, importModes, forced);
  // Selected, or required by a selected item
  const isImportedItem = (typeKey: string, itemKey: string) => (forced[typeKey] ?? []).includes(itemKey) || isConfigPresetItemSelected(importableSelection, typeKey, itemKey);
  const sentCredentials: ImportCredentials = types.flatMap((type) => type.items
    .filter((item) => item.credentials.length > 0 && isImportedItem(type.key, item.key))
    .map((item) => ({
      type: type.key,
      key: item.key,
      values: item.credentials.map(({ key }) => ({ key, secret: givenCredentials(type.key, item.key)[key] ?? '' })).filter(({ secret }) => secret !== ''),
    }))
    .filter(({ values }) => values.length > 0));
  const itemOptions: ImportItemOptions = {
    credentials: sentCredentials,
    service_accounts: Object.entries(serviceAccounts)
      .map(([itemKey, account]) => ({ type: itemKey.slice(0, itemKey.indexOf('/')), key: itemKey.slice(itemKey.indexOf('/') + 1), user_id: account.value }))
      .filter(({ type, key }) => isImportedItem(type, key)),
  };

  // A type that asks for something (a license, secrets, a service account) stays open, even once it is given; the others start collapsed
  const openTypeKeysRef = useRef(new Set<string>());
  types
    .filter((type) => type.lockedByEnterpriseEdition || type.items.some((item) => isCredentialsLocked(type.key, item) || results?.[`${type.key}/${item.key}`]?.code === 'no_ingestion_group'))
    .forEach((type) => openTypeKeysRef.current.add(type.key));

  // The selection and the modes are saved together, after a short delay
  const scheduleSave = (nextSelection: ConfigPresetSelection, nextImportModes: ConfigImportModes) => {
    revisionRef.current += 1;
    pendingRef.current = buildConfigPresetSelections(types, nextSelection, nextImportModes, getConfigPresetForcedItems(types, nextSelection));
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
    }
    timerRef.current = window.setTimeout(flushSave, SAVE_DELAY_MS);
  };

  useConfigPresetLockedTypes(preview ? types : null, reload, (usable) => {
    const next = toggleConfigPresetTypes(selection, usable, true);
    setSelection(next);
    scheduleSave(next, importModes);
  });

  const handleSelectionChange = (next: ConfigPresetSelection) => {
    setSelection(next);
    scheduleSave(next, importModes);
  };

  const handleImportModeChange = (typeKey: string, itemKey: string, mode: ConfigImportMode, defaultMode: ConfigImportMode) => {
    const next = withConfigImportMode(importModes, typeKey, itemKey, mode, defaultMode);
    setImportModes(next);
    scheduleSave(selection, next);
  };

  // The same mode for all the items of a type that conflict
  const handleTypeImportModeChange = (typeKey: string, itemKeys: ReadonlyArray<string>, mode: ConfigImportMode, defaultMode: ConfigImportMode) => {
    const next = withConfigImportModeForItems(importModes, typeKey, itemKeys, mode, defaultMode);
    setImportModes(next);
    scheduleSave(selection, next);
  };

  // The import starts once the save is answered: the session only accepts a save while it is a draft, and the two requests would race
  // The ref closes the window of a second click before the button is disabled; the state disables the button until the import is sent
  const [isStarting, setIsStarting] = useState(false);
  const isStartingRef = useRef(false);
  const handleApply = () => {
    if (isStartingRef.current) {
      return;
    }
    isStartingRef.current = true;
    setIsStarting(true);
    flushSave()
      .then(() => onApply(selections, itemOptions))
      .finally(() => {
        isStartingRef.current = false;
        if (isMountedRef.current) {
          setIsStarting(false);
        }
      });
  };

  // Another import ended since the preview was read: the platform is no longer the one it describes. The preview is read again, which
  // gives the rows of a type listed page by page their new expected result and conflict (a dry run does not return them), and the new
  // preview computes the expected results of the other types again. The first date that is read is not a change (the polling has no
  // answer yet when the preview opens).
  const lastFinishedAtRef = useRef(lastFinishedAt);
  useEffect(() => {
    if (lastFinishedAtRef.current !== undefined && lastFinishedAt !== lastFinishedAtRef.current) {
      reload();
    }
    lastFinishedAtRef.current = lastFinishedAt;
  }, [lastFinishedAt, reload]);

  // The expected results are computed as soon as the preview is shown, and again after each change of the selection or of a mode
  // (and when the preview is read again), once the changes have stopped. Nothing is selected: nothing to compute.
  const selectionsKey = JSON.stringify(selections);
  const itemOptionsKey = JSON.stringify(itemOptions);
  useEffect(() => {
    if (!preview) {
      return undefined;
    }
    if (selections.length === 0) {
      simulationRef.current += 1;
      setResults(null);
      return undefined;
    }
    simulationRef.current += 1;
    const request = simulationRef.current;
    // The first dry run of a new upload, everything selected with the default modes and no credential, is what the preview computed already
    const isFirstOfNewUpload = !hasSimulatedRef.current && isNewUploadRef.current
      && itemOptions.credentials.length === 0 && itemOptions.service_accounts.length === 0
      && types.every((type) => type.items.every((item) => item.expected && !isCredentialsLocked(type.key, item)));
    if (isFirstOfNewUpload) {
      hasSimulatedRef.current = true;
      setResults(Object.fromEntries(types.flatMap((type) => type.items.map((item) => [`${type.key}/${item.key}`, { type: type.key, key: item.key, ...item.expected! }]))));
      return undefined;
    }
    const requestModes = importModes;
    const delay = hasSimulatedRef.current ? SIMULATE_DELAY_MS : 0;
    const timer = window.setTimeout(() => {
      hasSimulatedRef.current = true;
      stopSimulationRef.current?.();
      stopSimulationRef.current = onSimulateRef.current(session.file_id, selections, itemOptions, {
        // A response that arrives after a newer request, or after the wizard was closed, is dropped
        onCompleted: (simulated) => {
          if (isMountedRef.current && request === simulationRef.current) {
            setResults(Object.fromEntries(simulated.map((result) => [`${result.type}/${result.key}`, result])));
            setResultsModes(requestModes);
          }
        },
        onError: (err) => {
          if (isMountedRef.current && request === simulationRef.current) {
            // The results of the previous selection no longer describe this one
            setResults(null);
            if (getConfigPresetErrorReason(err) === 'file_missing') {
              onFileMissing();
            }
          }
        },
      });
    }, delay);
    return () => window.clearTimeout(timer);
  // The selection as sent: a new array with the same content does not compute again
  }, [preview, selectionsKey, itemOptionsKey]);

  const fileName = getConfigPresetImportFileName(session.file_id);
  if (error === CONFIG_PRESET_REASON_RUN_LOST) {
    // The platform stopped computing it again and again (a node that restarts): the same bundle can be tried again
    return (
      <ConfigPresetImportUpload onUploaded={onUploaded} busyFileName={fileName}>
        <ConfigPresetImportBusyPanel title={t_i18n('The preview of your configuration bundle stopped')}>
          <Text variant="content-base">{t_i18n('The platform stopped checking the bundle before the end. Try again.')}</Text>
          <div style={{ display: 'flex', gap: theme.spacing(1) }}>
            <Button variant="secondary" onClick={handleCancelLoading}>{t_i18n('Cancel')}</Button>
            <Button onClick={() => {
              setError(null);
              reload();
            }}
            >
              {t_i18n('Try again')}
            </Button>
          </div>
        </ConfigPresetImportBusyPanel>
      </ConfigPresetImportUpload>
    );
  }
  if (error) {
    // The field is free again: another bundle is picked right there, which replaces this one
    return (
      <ConfigPresetImportUpload onUploaded={onUploaded}>
        {error === CONFIG_PRESET_REASON_PREVIEW_TOO_LARGE ? (
          <Alert severity="error" elevation={1} title={t_i18n('This configuration bundle is too large to preview')} description={t_i18n('Export fewer families in each bundle, then upload them one after the other.')} />
        ) : (
          <Alert severity="error" elevation={1} title={t_i18n('This configuration bundle cannot be imported')} description={t_i18n('The file is not a valid configuration bundle, or it comes from a more recent platform.')} />
        )}
      </ConfigPresetImportUpload>
    );
  }
  if (!preview) {
    // The backend computes it in the background and tells how far it has got
    return (
      <ConfigPresetImportUpload onUploaded={onUploaded} busyFileName={fileName}>
        <ConfigPresetImportBusyPanel title={t_i18n('Reading your configuration bundle')}>
          <ProgressBar aria-label={t_i18n('Reading progress')} value={loadingPercent} size="lg" />
          <Text variant="content-base">{t_i18n('{percent}%', { values: { percent: loadingPercent } })} · {t_i18n('A large bundle can take a few minutes to check against the platform.')}</Text>
          <div>
            <Button variant="secondary" onClick={handleCancelLoading}>{t_i18n('Cancel')}</Button>
          </div>
        </ConfigPresetImportBusyPanel>
      </ConfigPresetImportUpload>
    );
  }
  const itemsCount = preview.types.reduce((count, type) => count + type.itemsPageInfo.globalCount, 0);
  const incompatibleCount = preview.types.reduce((count, type) => count + type.incompatibleCount, 0);
  // The row of an item, in the list of its type and in the sub-view of a type that is listed page by page
  const renderRow = (type: PreviewType, item: PreviewItem) => {
    // The choice is for an item that conflicts with the platform and is imported; the items that do not show nothing
    const hasChoice = item.conflict && isImportedItem(type.key, item.key) && type.modes.length > 1;
    // The dry run does not return the items of a type listed page by page: the row of a selected one has its own expected result
    const defaultMode = typeDefaultMode(type);
    const itemMode = configImportModeOf(importModes, type.key, item.key, defaultMode);
    const isResultOfOtherMode = configImportModeOf(resultsModes, type.key, item.key, defaultMode) !== itemMode;
    // The preview computed item.expected with the default modes
    const isDefaultMode = itemMode === defaultMode;
    const expectedResult = isResultOfOtherMode
      ? undefined
      : results?.[`${type.key}/${item.key}`] ?? (isDefaultMode && item.expected && isImportedItem(type.key, item.key) ? { type: type.key, key: item.key, ...item.expected } : undefined);
    const result = expectedResult
      ?? (item.incompatibility ? { type: type.key, key: item.key, status: 'SKIPPED', reason: item.incompatibility, code: 'incompatible_version' } : undefined);
    // The types the import hides: the row alone only says that the item is there
    // What the import does to the default of the platform (or of the entity type): a copy keeps it, any other import changes it.
    // Nothing changes for an item the platform already has as it is
    const defaultNote = defaultNoteOf(type.key, item, {
      imported: isImportedItem(type.key, item.key),
      hasChoice,
      mode: configImportModeOf(importModes, type.key, item.key, typeDefaultMode(type)),
    });
    // A default the import does not write is not said: the item is skipped or fails. Without expected results yet, the note says what the import would do
    const isWritten = !result || result.status === 'CREATED' || result.status === 'OVERWRITTEN';
    const shownDefaultNote = defaultNote?.kind === 'becomes' && !isWritten ? undefined : defaultNote;
    const shownResult = result && isResultShown(result, hasChoice) ? result : null;
    // An item that is created has nothing to flag, and its reason says how (the copy of an item that exists): the tag is for what is not a plain creation
    const hasStatus = !!shownResult && shownResult.code !== CODE_UNCHANGED && !(shownResult.status === 'CREATED' && shownResult.reason);
    // Under the label: the expected status, then what the item is and why the import does what it does
    const detail = [
      typeof item.isEnabled === 'boolean' ? describeEnabled(t_i18n, item.isEnabled) : (isSingletonConfigPresetType(type) ? describeType(t_i18n, type) : undefined),
      shownResult?.reason ? translateReasons(t_i18n, shownResult.reason) : undefined,
    ].filter(Boolean).join(' · ');
    const description = (hasStatus || detail) ? (
      <span style={{ display: 'inline-flex', alignItems: 'center', flexWrap: 'wrap', gap: theme.spacing(1) }}>
        {shownResult && hasStatus && <ConfigPresetResultLine status={shownResult.status} code={shownResult.code} withoutReason />}
        {detail}
      </span>
    ) : undefined;
    const hiddenTypes = isImportedItem(type.key, item.key) && type.key === 'hiddenEntityTypes' ? item.fields.find(({ key }) => key === 'hidden_entity_types')?.value : null;
    const itemLabel = item.translatable ? t_i18n(item.label) : item.label;
    if (isCredentialsLocked(type.key, item)) {
      return (
        // Its button and its choice end where the ones of the other rows do, before the chevron of the type
        <div data-testid={`config-preset-import-item-${type.key}-${item.key}`} style={{ paddingRight: theme.spacing(4) }}>
          <ConfigPresetCredentialsItemRow
            label={itemLabel}
            actions={item.conflict && type.modes.length > 1 && (
              <ConfigPresetImportModeSelect
                subject={itemLabel}
                purpose="When it already exists"
                modes={type.modes}
                value={configImportModeOf(importModes, type.key, item.key, typeDefaultMode(type))}
                disabled={isStarting}
                onChange={(mode) => handleImportModeChange(type.key, item.key, mode, typeDefaultMode(type))}
              />
            )}
            onOpen={() => setCredentialsItem({ typeKey: type.key, item })}
          />
        </div>
      );
    }
    const hasCredentials = item.credentials.length > 0 && isImportedItem(type.key, item.key);
    const serviceAccount = serviceAccounts[`${type.key}/${item.key}`];
    const needsServiceAccount = isImportedItem(type.key, item.key) && (!!serviceAccount || result?.code === 'no_ingestion_group');
    return (
      <div data-testid={`config-preset-import-item-${type.key}-${item.key}`}>
        <ConfigPresetItemRow
          typeKey={type.key}
          item={item}
          description={description}
          selection={importableSelection}
          forced={forced}
          requiredBy={requiredBy}
          disabled={isStarting}
          onSelectionChange={handleSelectionChange}
          statusSlot={(hasChoice || hasCredentials || needsServiceAccount) ? (
            // The choices are on the right of the row, and end where the one of the type does: the chevron is after them
            <div style={{ display: 'flex', alignItems: 'center', gap: theme.spacing(1), marginRight: theme.spacing(4) }}>
              {needsServiceAccount && (
                <Button variant="secondary" size="small" disabled={isStarting} onClick={() => setServiceAccountItem({ typeKey: type.key, item })}>
                  {serviceAccount ? serviceAccount.label : t_i18n('Choose a service account')}
                </Button>
              )}
              {hasCredentials && (
                <Button variant="secondary" size="small" disabled={isStarting} onClick={() => setCredentialsItem({ typeKey: type.key, item })}>
                  {t_i18n('Edit configuration')}
                </Button>
              )}
              {hasChoice && (
                <ConfigPresetImportModeSelect
                  subject={item.translatable ? t_i18n(item.label) : item.label}
                  purpose="When it already exists"
                  modes={type.modes}
                  value={configImportModeOf(importModes, type.key, item.key, typeDefaultMode(type))}
                  disabled={isStarting}
                  onChange={(mode) => handleImportModeChange(type.key, item.key, mode, typeDefaultMode(type))}
                />
              )}
            </div>
          ) : undefined}
        />
        {shownDefaultNote && (
          <Text variant="content-compact" style={{ color: theme.palette.text.secondary, marginLeft: theme.spacing(3.5) }}>
            {shownDefaultNote.text}
          </Text>
        )}
        {hiddenTypes && (
          <Text variant="content-compact" style={{ color: theme.palette.text.secondary, marginLeft: theme.spacing(3.5) }}>
            {translateConfigPresetEntityTypes(t_i18n, hiddenTypes)}
          </Text>
        )}
      </div>
    );
  };
  const managedType = types.find((type) => type.key === managedTypeKey);
  if (managedType) {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: theme.spacing(2), minHeight: '60vh' }}>
        <ConfigPresetImportItems<PreviewItem>
          fileId={session.file_id}
          previewRevision={previewRevision}
          type={managedType}
          selection={importableSelection}
          forced={forced}
          onSelectionChange={handleSelectionChange}
          renderItem={(item) => renderRow(managedType, item)}
          onBack={() => setManagedTypeKey(null)}
        />
      </div>
    );
  }
  return (
    // The dialog scrolls: a minimum height gives the list room, and the footer sticks to the bottom of the visible part
    <div style={{ display: 'flex', flexDirection: 'column', gap: theme.spacing(2), minHeight: '60vh' }}>
      <Text variant="title-sm">{preview.bundle_name ?? t_i18n('Configuration bundle')}</Text>
      <Text variant="content-base">
        {t_i18n('Everything is selected by default. Uncheck anything you do not want to import; the elements you do not select are not touched. An item that already exists is overwritten unless you choose to add it as a copy.')}
        {' '}
        {t_i18n('A value that the bundle does not carry is left as it is.')}
      </Text>
      {preview.ignored.length > 0 && (
        <Alert severity="info" elevation={1} title={t_i18n('Some files of the bundle cannot be imported')} description={preview.ignored.join(', ')} />
      )}
      {/* While Apply waits for the save, a change would be saved after the import is sent, when the session is no longer a draft */}
      <ConfigPresetSelectionAccordion
        types={types}
        selection={importableSelection}
        forced={forced}
        requiredBy={requiredBy}
        isExpandedByDefault={(type) => openTypeKeysRef.current.has(type.key)}
        disabled={isStarting}
        lockedTitle="Activate the Enterprise Edition to import this item"
        uncheckableItems={credentialsLockedItems}
        onSelectionChange={handleSelectionChange}
        onManageType={setManagedTypeKey}
        renderTypeActions={(type) => {
          // As soon as an imported item conflicts, whatever their number, so that every type reads the same; an item that is not imported has none
          const conflictKeys = type.items.filter((item) => item.conflict && isImportedItem(type.key, item.key)).map((item) => item.key);
          if (type.modes.length < 2 || conflictKeys.length === 0) {
            return null;
          }
          return (
            <ConfigPresetImportModeSelect
              subject={t_i18n(type.label)}
              purpose="Apply to all"
              modes={type.modes}
              value={sharedConfigImportMode(importModes, type.key, conflictKeys, typeDefaultMode(type))}
              disabled={isStarting}
              onChange={(mode) => handleTypeImportModeChange(type.key, conflictKeys, mode, typeDefaultMode(type))}
            />
          );
        }}
        renderItem={renderRow}
      />
      <ConfigPresetStickyFooter>
        <ConfigPresetImportMessages
          itemsCount={itemsCount}
          incompatibleCount={incompatibleCount}
          isOtherImportRunning={isOtherImportRunning}
          startedBy={startedBy}
          abortError={session.abort_error}
        />
        <ConfigPresetImportActions
          hasSelection={selections.length > 0}
          isOtherImportRunning={isOtherImportRunning}
          isStarting={isStarting}
          onStartOver={() => setConfirmStartOver(true)}
          onApply={handleApply}
        />
      </ConfigPresetStickyFooter>
      {serviceAccountItem && (
        <ConfigPresetServiceAccountDialog
          open
          itemLabel={serviceAccountItem.item.translatable ? t_i18n(serviceAccountItem.item.label) : serviceAccountItem.item.label}
          value={serviceAccounts[`${serviceAccountItem.typeKey}/${serviceAccountItem.item.key}`] ?? null}
          onClose={() => setServiceAccountItem(null)}
          onSubmit={(account) => {
            setServiceAccounts((current) => ({ ...current, [`${serviceAccountItem.typeKey}/${serviceAccountItem.item.key}`]: account }));
            setServiceAccountItem(null);
          }}
        />
      )}
      {credentialsItem && (
        <ConfigPresetCredentialsDialog
          open
          itemLabel={credentialsItem.item.translatable ? t_i18n(credentialsItem.item.label) : credentialsItem.item.label}
          credentials={requiredCredentials(credentialsItem.typeKey, credentialsItem.item)}
          values={givenCredentials(credentialsItem.typeKey, credentialsItem.item.key)}
          onClose={() => setCredentialsItem(null)}
          onSubmit={(values) => {
            const { typeKey, item } = credentialsItem;
            const wasLocked = isCredentialsLocked(typeKey, item);
            setCredentials((current) => ({ ...current, [`${typeKey}/${item.key}`]: values }));
            setCredentialsItem(null);
            // An item its secrets unlock comes selected, as a type the license unlocks
            if (wasLocked) {
              handleSelectionChange(toggleConfigPresetItem(selection, typeKey, item.key, true));
            }
          }}
        />
      )}
      <Dialog open={confirmStartOver} size="small" title={t_i18n('Start over')} onClose={() => setConfirmStartOver(false)}>
        <Text variant="content-base">{t_i18n('The uploaded bundle and your selection will be deleted.')}</Text>
        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: theme.spacing(1), marginTop: theme.spacing(3) }}>
          <Button variant="secondary" onClick={() => setConfirmStartOver(false)}>{t_i18n('Cancel')}</Button>
          <Button intent="destructive" onClick={onStartOver}>{t_i18n('Start over')}</Button>
        </div>
      </Dialog>
    </div>
  );
};

export default ConfigPresetImportPreview;
