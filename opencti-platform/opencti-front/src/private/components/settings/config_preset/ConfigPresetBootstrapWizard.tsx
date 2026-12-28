import React, { FunctionComponent, useState } from 'react';
import useAuth from '../../../../utils/hooks/useAuth';
import useGranted, { BYPASS } from '../../../../utils/hooks/useGranted';
import useHelper from '../../../../utils/hooks/useHelper';
import { RootSettings$data } from '../../../__generated__/RootSettings.graphql';
import ConfigPresetWizard from './ConfigPresetWizard';
import ConfigPresetResumeToast from './ConfigPresetResumeToast';
import { shouldOpenConfigPresetWizard } from './configPresetWizardVisibility';

interface ConfigPresetBootstrapWizardProps {
  settings: RootSettings$data;
}

// Mounted once in the private app. Whether the wizard opens is decided at the first render, then what is shown is local: the skip
// just written, or the status becoming completed, never closes it by itself.
// The wizard closed before the end leaves a toast to resume it; a finished import leaves nothing; the X of the toast stores the skip.
const ConfigPresetBootstrapWizard: FunctionComponent<ConfigPresetBootstrapWizardProps> = ({ settings }) => {
  const { me } = useAuth();
  const { isFeatureEnable } = useHelper();
  const isBypass = useGranted([BYPASS]);
  const [shown, setShown] = useState<'wizard' | 'toast' | null>(() => (shouldOpenConfigPresetWizard({
    isBypass,
    isFeatureEnabled: isFeatureEnable('CONFIG_PRESET'),
    isOptionEnabled: settings.platform_bootstrap_wizard_enabled,
    status: settings.platform_bootstrap_status,
    isSkipped: me?.bootstrap_wizard_skipped,
  }) ? 'wizard' : null));
  if (shown === 'wizard') {
    return <ConfigPresetWizard onClose={() => setShown('toast')} onFinish={() => setShown(null)} />;
  }
  if (shown === 'toast') {
    return <ConfigPresetResumeToast onResume={() => setShown('wizard')} onDismissed={() => setShown(null)} />;
  }
  return null;
};

export default ConfigPresetBootstrapWizard;
