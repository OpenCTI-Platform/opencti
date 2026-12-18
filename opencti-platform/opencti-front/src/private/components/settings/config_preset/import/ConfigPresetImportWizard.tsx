import React, { FunctionComponent, useCallback, useEffect, useRef, useState } from 'react';
import { commitMutation, fetchQuery, graphql, useRelayEnvironment } from 'react-relay';
import type { Environment } from 'relay-runtime';
import { Alert, Spinner } from '@filigran/design-system';
import { useTheme } from '@mui/material/styles';
import { useFormatter } from '../../../../../components/i18n';
import type { Theme } from '../../../../../components/Theme';
import useApiMutation from '../../../../../utils/hooks/useApiMutation';
import { FIVE_SECONDS } from '../../../../../utils/Time';
import { ConfigPresetImportWizardStartMutation } from './__generated__/ConfigPresetImportWizardStartMutation.graphql';
import { ConfigPresetImportWizardDryRunStartMutation } from './__generated__/ConfigPresetImportWizardDryRunStartMutation.graphql';
import { ConfigPresetImportWizardDryRunQuery } from './__generated__/ConfigPresetImportWizardDryRunQuery.graphql';
import { ConfigPresetImportWizardDryRunResultQuery } from './__generated__/ConfigPresetImportWizardDryRunResultQuery.graphql';
import { ConfigPresetImportWizardSettingsQuery } from './__generated__/ConfigPresetImportWizardSettingsQuery.graphql';
import { ConfigPresetImportWizardStatusQuery } from './__generated__/ConfigPresetImportWizardStatusQuery.graphql';
import { followConfigPresetImportRun } from './configPresetImportRun';
import { ConfigPresetImportWizardClearMutation } from './__generated__/ConfigPresetImportWizardClearMutation.graphql';
import { ConfigPresetImportWizardQuery, ConfigPresetImportWizardQuery$data } from './__generated__/ConfigPresetImportWizardQuery.graphql';
import { ConfigPresetImportWizardBackMutation } from './__generated__/ConfigPresetImportWizardBackMutation.graphql';
import { ConfigPresetImportWizardRunningQuery, ConfigPresetImportWizardRunningQuery$data } from './__generated__/ConfigPresetImportWizardRunningQuery.graphql';
import { getConfigPresetErrorReason, getConfigPresetImportStep, getConfigPresetStartedBy } from './configPresetImportStep';
import ConfigPresetImportInterrupted from './ConfigPresetImportInterrupted';
import ConfigPresetImportPreview, { ConfigPresetImportPreviewProps, type ImportItemOptions } from './ConfigPresetImportPreview';
import { ConfigPresetImportProgress, ConfigPresetImportResult } from './ConfigPresetImportResult';
import ConfigPresetImportUpload from './ConfigPresetImportUpload';
import { clearConfigPresetImportOptions } from './configPresetImportOptions';
import ConfigPresetWizardStepper from '../ConfigPresetWizardStepper';
import ConfigPresetWizardWelcome from '../ConfigPresetWizardWelcome';

const configPresetImportWizardQuery = graphql`
  query ConfigPresetImportWizardQuery {
    configPresetImportSession {
      status
      file_id
      revision
      selections {
        type
        items
        excluded_items
        item_modes {
          key
          mode
        }
      }
      total
      type_totals {
        type
        total
      }
      processed
      type_counts {
        type
        type_label
        type_index
        group {
          key
          label
        }
        created
        overwritten
        unchanged
        skipped
        failed
      }
      problems {
        type
        key
        status
        reason
        code
        label
        translatable
        type_label
      }
      recent {
        type
        key
        status
        reason
        code
        label
        translatable
        type_label
      }
      outcome
      report_id
      abort_error {
        reason
        message
      }
      available_events
    }
  }
`;

// The import answers once it is applying: the wizard then follows the session
const configPresetImportWizardStartMutation = graphql`
  mutation ConfigPresetImportWizardStartMutation(
    $file_id: ID!
    $selections: [ConfigPresetSelectionInput!]!
    $credentials: [ConfigPresetItemCredentialsInput!]
    $service_accounts: [ConfigPresetItemServiceAccountInput!]
  ) {
    configPresetImportStart(file_id: $file_id, selections: $selections, credentials: $credentials, service_accounts: $service_accounts) {
      status
    }
  }
`;

// The expected results of a selection are computed in the background: started, followed every second, then read once done
const configPresetImportWizardDryRunStartMutation = graphql`
  mutation ConfigPresetImportWizardDryRunStartMutation(
    $file_id: ID!
    $selections: [ConfigPresetSelectionInput!]!
    $credentials: [ConfigPresetItemCredentialsInput!]
    $service_accounts: [ConfigPresetItemServiceAccountInput!]
  ) {
    configPresetImportDryRunStart(file_id: $file_id, selections: $selections, credentials: $credentials, service_accounts: $service_accounts) {
      run_id
      status
      percent
      error_reason
      error_message
    }
  }
`;

const configPresetImportWizardDryRunQuery = graphql`
  query ConfigPresetImportWizardDryRunQuery($file_id: ID!) {
    configPresetImportRun(file_id: $file_id, kind: DRY_RUN) {
      run_id
      status
      percent
      error_reason
      error_message
    }
  }
`;

const configPresetImportWizardDryRunResultQuery = graphql`
  query ConfigPresetImportWizardDryRunResultQuery($file_id: ID!, $run_id: ID!) {
    configPresetImportDryRunResult(file_id: $file_id, run_id: $run_id) {
      type
      key
      status
      reason
      code
    }
  }
`;

// Once the import is over, the store learns what it wrote: completed, the theme, the title and the hidden entity types
const configPresetImportWizardSettingsQuery = graphql`
  query ConfigPresetImportWizardSettingsQuery {
    settings {
      ...RootSettings
    }
    entitySettings(first: 500) {
      edges {
        node {
          id
          platform_hidden_type
          overview_layout_customization {
            key
            width
            label
          }
        }
      }
    }
  }
`;

// Only the status of the session: what an import followed once the wizard is closed needs
const configPresetImportWizardStatusQuery = graphql`
  query ConfigPresetImportWizardStatusQuery {
    configPresetImportSession {
      status
    }
  }
`;

const reloadConfigPresetImportSettings = (environment: Environment) => {
  return fetchQuery<ConfigPresetImportWizardSettingsQuery>(environment, configPresetImportWizardSettingsQuery, {}, { fetchPolicy: 'network-only' })
    .toPromise()
    .catch(() => undefined);
};

// An import of this tab still applying when the wizard is closed (its X, Escape, a click outside): the wizard no longer sees it end, so its
// session is read every five seconds until it leaves applying, then the store learns what it wrote. One at a time, and an open wizard takes over.
let closedImportFollow: { stop: () => void } | null = null;
// Whether an import was followed
export const stopFollowingClosedConfigPresetImport = () => {
  if (!closedImportFollow) {
    return false;
  }
  closedImportFollow.stop();
  return true;
};
const followClosedConfigPresetImport = (environment: Environment) => {
  stopFollowingClosedConfigPresetImport();
  let stopped = false;
  const follow = {
    stop: () => {
      stopped = true;
      window.clearInterval(interval);
      if (closedImportFollow === follow) {
        closedImportFollow = null;
      }
    },
  };
  const interval = window.setInterval(() => {
    fetchQuery<ConfigPresetImportWizardStatusQuery>(environment, configPresetImportWizardStatusQuery, {}, { fetchPolicy: 'network-only' })
      .toPromise()
      .then((data) => {
        if (stopped || data?.configPresetImportSession?.status === 'APPLYING') {
          return;
        }
        follow.stop();
        reloadConfigPresetImportSettings(environment);
      })
      // A failed read is tried again at the next tick
      .catch(() => undefined);
  }, FIVE_SECONDS);
  closedImportFollow = follow;
};

// The import that runs on the platform, read from its running record: the other administrators see who runs it
const configPresetImportWizardRunningQuery = graphql`
  query ConfigPresetImportWizardRunningQuery {
    configPresetImportRunning {
      running {
        name
        is_mine
        processed
        total
      }
      last_finished_at
    }
  }
`;

const configPresetImportWizardBackMutation = graphql`
  mutation ConfigPresetImportWizardBackMutation {
    configPresetImportSessionBackToSelection {
      status
    }
  }
`;

const configPresetImportWizardClearMutation = graphql`
  mutation ConfigPresetImportWizardClearMutation($delete_file: Boolean) {
    configPresetImportSessionClear(delete_file: $delete_file)
  }
`;

export type ConfigPresetImportSession = NonNullable<ConfigPresetImportWizardQuery$data['configPresetImportSession']>;
type ConfigPresetImportRunning = ConfigPresetImportWizardRunningQuery$data['configPresetImportRunning'];

interface ConfigPresetImportWizardProps {
  // Closes the wizard once a finished import is closed
  onFinish: () => void;
  // Hands the close of the result to the dialog, null on the other steps: the X of the dialog ends the import as Close does
  onStepCloseChange?: (close: (() => void) | null) => void;
}

// The import steps of the wizard: the step is derived from the import session of the user, kept on the backend
const ConfigPresetImportWizard: FunctionComponent<ConfigPresetImportWizardProps> = ({ onFinish, onStepCloseChange }) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  const environment = useRelayEnvironment();
  // undefined: not read yet, null: no session
  const [session, setSession] = useState<ConfigPresetImportSession | null | undefined>(undefined);
  const [hasChosenImport, setHasChosenImport] = useState(false);
  const [isFileMissing, setIsFileMissing] = useState(false);
  const [isApplying, setIsApplying] = useState(false);
  const [running, setRunning] = useState<ConfigPresetImportRunning | null>(null);
  // The administrator whose import refused the last Apply
  const [startedBy, setStartedBy] = useState<string | null>(null);
  const [commitStart] = useApiMutation<ConfigPresetImportWizardStartMutation>(configPresetImportWizardStartMutation);
  const [commitClear] = useApiMutation<ConfigPresetImportWizardClearMutation>(configPresetImportWizardClearMutation);
  const [commitBack] = useApiMutation<ConfigPresetImportWizardBackMutation>(configPresetImportWizardBackMutation);

  const refresh = useCallback(() => {
    return fetchQuery<ConfigPresetImportWizardQuery>(environment, configPresetImportWizardQuery, {}, { fetchPolicy: 'network-only' })
      .toPromise()
      .then((data) => setSession(data?.configPresetImportSession ?? null))
      // The global toast shows the error, the wizard keeps what it shows
      .catch(() => undefined);
  }, [environment]);

  useEffect(() => {
    refresh();
  }, [refresh]);

  // The running import is read every five seconds while the wizard is open: closing it unmounts the effect and stops the polling
  const refreshRunning = useCallback(() => {
    return fetchQuery<ConfigPresetImportWizardRunningQuery>(environment, configPresetImportWizardRunningQuery, {}, { fetchPolicy: 'network-only' })
      .toPromise()
      .then((data) => setRunning(data?.configPresetImportRunning ?? null))
      .catch(() => undefined);
  }, [environment]);

  useEffect(() => {
    refreshRunning();
    const interval = window.setInterval(refreshRunning, FIVE_SECONDS);
    return () => window.clearInterval(interval);
  }, [refreshRunning]);

  // The import of another administrator: a banner, and Apply waits for it; the own import is shown by the progress screen
  const otherImport = running?.running && !running.running.is_mine ? running.running : null;
  const step = getConfigPresetImportStep({ status: session?.status, hasChosenImport, isFileMissing, isApplying });

  // Progress: the session is read every five seconds while the import runs, and the polling stops with the step or on close
  useEffect(() => {
    if (step !== 'progress') {
      return undefined;
    }
    const interval = window.setInterval(refresh, FIVE_SECONDS);
    return () => window.clearInterval(interval);
  }, [step, refresh]);

  // An import of this tab that was applying: once it is finished, the store learns what it wrote
  const wasApplyingRef = useRef(false);
  const isMountedRef = useRef(true);
  useEffect(() => {
    if (session?.status === 'APPLYING') {
      wasApplyingRef.current = true;
    } else if (session?.status === 'FINISHED' && wasApplyingRef.current) {
      wasApplyingRef.current = false;
      reloadConfigPresetImportSettings(environment);
    }
  }, [session?.status, environment]);

  // An open wizard follows the import itself, a followed one included: finished meanwhile, its first read reloads the settings.
  // Closed while it applies, the import is followed without it.
  useEffect(() => {
    isMountedRef.current = true;
    if (stopFollowingClosedConfigPresetImport()) {
      wasApplyingRef.current = true;
    }
    return () => {
      isMountedRef.current = false;
      if (wasApplyingRef.current) {
        followClosedConfigPresetImport(environment);
      }
    };
  }, [environment]);

  const handleFileMissing = () => {
    clearConfigPresetImportOptions();
    setIsFileMissing(true);
  };

  const handleApply = (
    fileId: string,
    selections: ConfigPresetImportWizardStartMutation['variables']['selections'],
    itemOptions: ImportItemOptions,
  ) => {
    setStartedBy(null);
    setIsApplying(true);
    commitStart({
      variables: { file_id: fileId, selections, ...itemOptions },
      // The import answered once it is applying. The progress stays until the session is read: the session in hand is still the draft,
      // and its preview would ask for the zip the import deleted
      onCompleted: () => {
        clearConfigPresetImportOptions();
        // It was applying when it answered: a small import is already finished when the session is read
        wasApplyingRef.current = true;
        // The wizard was closed before the answer: the import is followed without it
        if (!isMountedRef.current) {
          followClosedConfigPresetImport(environment);
          return;
        }
        refresh().finally(() => setIsApplying(false));
      },
      onError: (error) => {
        setIsApplying(false);
        if (getConfigPresetErrorReason(error) === 'file_missing') {
          handleFileMissing();
        }
        // The toast shows the refusal; the step only adds who started the running import
        setStartedBy(getConfigPresetErrorReason(error) === 'import_running' ? getConfigPresetStartedBy(error) ?? null : null);
        refresh();
      },
    });
  };

  // The expected result of each item, nothing is written: the wizard stays on the preview. A newer selection stops following this one.
  const handleSimulate: ConfigPresetImportPreviewProps['onSimulate'] = (fileId, selections, itemOptions, { onCompleted, onError }) => {
    const cancel = { cancelled: false };
    followConfigPresetImportRun({
      // Each selection is a new dry run: there is nothing to take again
      start: () => new Promise((resolve, reject) => {
        commitMutation<ConfigPresetImportWizardDryRunStartMutation>(environment, {
          mutation: configPresetImportWizardDryRunStartMutation,
          variables: { file_id: fileId, selections, ...itemOptions },
          onCompleted: (response) => resolve(response.configPresetImportDryRunStart),
          onError: reject,
        });
      }),
      readRun: () => fetchQuery<ConfigPresetImportWizardDryRunQuery>(environment, configPresetImportWizardDryRunQuery, { file_id: fileId }, { fetchPolicy: 'network-only' })
        .toPromise()
        .then((data) => data?.configPresetImportRun ?? null),
      readResult: (runId) => fetchQuery<ConfigPresetImportWizardDryRunResultQuery>(
        environment,
        configPresetImportWizardDryRunResultQuery,
        { file_id: fileId, run_id: runId },
        { fetchPolicy: 'network-only' },
      ).toPromise().then((data) => data?.configPresetImportDryRunResult ?? null),
    }, cancel).then(onCompleted, onError);
    return () => {
      cancel.cancelled = true;
    };
  };

  const handleStartOver = () => {
    commitClear({
      variables: { delete_file: true },
      onCompleted: () => {
        clearConfigPresetImportOptions();
        setSession(null);
        setIsFileMissing(false);
        setHasChosenImport(true);
      },
    });
  };

  const handleUploaded = () => {
    setIsFileMissing(false);
    refresh();
  };

  const handleBackToSelection = () => {
    commitBack({
      variables: {},
      onCompleted: () => {
        refresh();
      },
    });
  };

  // A clear that fails is notified by the global error toast: the wizard closes anyway, the next opening shows the result again
  const handleClose = () => {
    clearConfigPresetImportOptions();
    commitClear({ variables: { delete_file: false }, onCompleted: onFinish, onError: onFinish });
  };

  useEffect(() => {
    if (step !== 'result' || !onStepCloseChange) {
      return undefined;
    }
    onStepCloseChange(handleClose);
    return () => onStepCloseChange(null);
  });

  const renderStep = () => {
    if (session === undefined) {
      return <Spinner label={t_i18n('Loading')} />;
    }
    if (step === 'welcome') {
      return <ConfigPresetWizardWelcome onImport={() => setHasChosenImport(true)} />;
    }
    if (step === 'upload') {
      return (
        <div style={{ display: 'flex', flexDirection: 'column', gap: theme.spacing(2) }}>
          {isFileMissing && (
            <Alert severity="warning" elevation={1} title={t_i18n('The uploaded file no longer exists')} description={t_i18n('Upload the configuration bundle again.')} />
          )}
          <ConfigPresetImportUpload onUploaded={handleUploaded} />
        </div>
      );
    }
    if (step === 'progress') {
      return <ConfigPresetImportProgress session={session} />;
    }
    if (step === 'interrupted' && session) {
      return <ConfigPresetImportInterrupted session={session} onBackToSelection={handleBackToSelection} onStartOver={handleStartOver} />;
    }
    if (step === 'result' && session) {
      return <ConfigPresetImportResult session={session} onClose={handleClose} />;
    }
    return (
      <ConfigPresetImportPreview
        key={session?.file_id}
        session={session!}
        isOtherImportRunning={otherImport !== null}
        lastFinishedAt={running?.last_finished_at}
        startedBy={startedBy}
        onApply={(selections, itemOptions) => handleApply(session!.file_id, selections, itemOptions)}
        onSimulate={handleSimulate}
        onStartOver={handleStartOver}
        onUploaded={handleUploaded}
        onFileMissing={handleFileMissing}
      />
    );
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: theme.spacing(2) }}>
      {otherImport && (
        <Alert
          severity="info"
          elevation={1}
          title={otherImport.name ? t_i18n('Import by {name} in progress', { values: { name: otherImport.name } }) : t_i18n('Import by another administrator in progress')}
          description={t_i18n('{processed} of {total}', { values: { processed: otherImport.processed, total: otherImport.total } })}
        />
      )}
      <ConfigPresetWizardStepper activeStep={{ welcome: 0, upload: 0, preview: 1, progress: 1, interrupted: 1, result: 2 }[step]} />
      {renderStep()}
    </div>
  );
};

export default ConfigPresetImportWizard;
