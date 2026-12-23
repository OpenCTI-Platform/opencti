import React from 'react';
import { Chip, Tooltip, TooltipContent } from '@filigran/design-system';
import TooltipTrigger from '../../../../components/common/tooltip/TooltipTrigger';
import { useFormatter } from '../../../../components/i18n';

interface ConnectorUpdateChipProps {
  // Version to install
  version?: string | null;
  // Shows the version in the label, where there is room for it, instead of the tooltip
  versionInLabel?: boolean;
  // A version even newer than the update exists, but it is not compatible with this platform
  hasNewerIncompatibleVersion?: boolean;
}

// The connector has an update it can install: the newer incompatible version is only a hint,
// it never replaces the label (the deployed connector itself is not incompatible).
const ConnectorUpdateChip: React.FC<ConnectorUpdateChipProps> = ({ version, versionInLabel = false, hasNewerIncompatibleVersion = false }) => {
  const { t_i18n } = useFormatter();
  const label = versionInLabel && version ? `${t_i18n('Update available')}: ${version}` : t_i18n('Update available');
  const hints = [
    !versionInLabel && version ? t_i18n('Version {version} can be installed', { values: { version } }) : null,
    hasNewerIncompatibleVersion ? t_i18n('A newer version is not compatible with this platform') : null,
  ].filter((hint): hint is string => hint !== null);
  const chip = <Chip severity="info" label={label} />;
  if (hints.length === 0) {
    return chip;
  }
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        {/* Known gap: focusable only so keyboard users can reach the hints of a chip
            that is not interactive. Same span as LIBRARY-FEEDBACK #68, but not a library
            gap: the chip is not a disabled control, so no library change removes it.
            Showing the hints inline or behind a real button is pending a Product
            Design decision. */}
        {/* eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex */}
        <span className="inline-flex" tabIndex={0}>
          {chip}
        </span>
      </TooltipTrigger>
      <TooltipContent>
        {hints.map((hint) => <div key={hint}>{hint}</div>)}
      </TooltipContent>
    </Tooltip>
  );
};

export default ConnectorUpdateChip;
