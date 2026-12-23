import React, { FunctionComponent, Suspense, useCallback, useEffect, useState } from 'react';
import { graphql, PreloadedQuery, useQueryLoader, usePreloadedQuery } from 'react-relay';
import { Alert, Input, Text } from '@filigran/design-system';
import { FileDownloadOutlined } from '@mui/icons-material';
import Divider from '@mui/material/Divider';
import { useTheme } from '@mui/material/styles';
import Button from '@common/button/Button';
import Drawer from '@components/common/drawer/Drawer';
import { useFormatter } from '../../../../../components/i18n';
import Loader, { LoaderVariant } from '../../../../../components/Loader';
import type { Theme } from '../../../../../components/Theme';
import { APP_BASE_PATH } from '../../../../../relay/environment';
import useApiMutation from '../../../../../utils/hooks/useApiMutation';
import useAuth from '../../../../../utils/hooks/useAuth';
import { ConfigPresetExportDrawerQuery } from './__generated__/ConfigPresetExportDrawerQuery.graphql';
import { ConfigPresetExportDrawerMutation } from './__generated__/ConfigPresetExportDrawerMutation.graphql';
import { buildConfigPresetSelections, ConfigPresetSelection, getConfigPresetForcedItems, selectAllConfigPresetItems, toggleConfigPresetTypes } from '../configPresetSelection';
import ConfigPresetExportItems from './ConfigPresetExportItems';
import ConfigPresetSelectionAccordion from '../ConfigPresetSelectionAccordion';
import useConfigPresetLockedTypes from '../useConfigPresetLockedTypes';
import { BUNDLE_NAME_MAX_LENGTH, buildConfigPresetDefaultBundleName, sanitizeConfigPresetBundleName } from './configPresetBundleName';

export const configPresetExportDrawerQuery = graphql`
  query ConfigPresetExportDrawerQuery {
    configPresetExportableTypes {
      key
      label
      description
      lockedByEnterpriseEdition
      group {
        key
        label
      }
      items {
        key
        label
        translatable
        isDefault
        isEnabled
        dependsOn {
          type
          key
        }
      }
      itemsPageInfo {
        hasNextPage
        globalCount
      }
    }
  }
`;

const configPresetExportDrawerMutation = graphql`
  mutation ConfigPresetExportDrawerMutation($selections: [ConfigPresetSelectionInput!]!, $bundle_name: String) {
    configPresetExport(selections: $selections, bundle_name: $bundle_name) {
      id
    }
  }
`;

type ExportableTypes = ConfigPresetExportDrawerQuery['response']['configPresetExportableTypes'];

// The types whose items the import always writes inactive, whatever their state here: the export says so when one of them is selected
export const CONFIG_PRESET_IMPORTED_INACTIVE_TYPES = ['decayRules', 'decayExclusionRules'];
export const CONFIG_PRESET_AUTHENTICATION_TYPES = ['authenticationSettings', 'authenticationProviders'];

// How users log in to a platform is rarely what another one needs: the authentications are only exported when the user checks them
const isCheckedByDefault = ({ key }: { readonly key: string }) => !CONFIG_PRESET_AUTHENTICATION_TYPES.includes(key);

interface ConfigPresetExportContentProps {
  types: ExportableTypes;
  onClose: () => void;
  onReload: () => void;
}

const ConfigPresetExportContent: FunctionComponent<ConfigPresetExportContentProps> = ({ types, onClose, onReload }) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  const { about } = useAuth();
  // The selection starts with every item checked but the authentications. The catalog is first the cached one, then the network one, and a license activated while
  // the drawer is open adds the types that need it: they come checked, the rest of the selection is kept
  const [selection, setSelection] = useState<ConfigPresetSelection>(() => selectAllConfigPresetItems(types.filter(isCheckedByDefault)));
  useConfigPresetLockedTypes(types, onReload, (usable) => setSelection((current) => toggleConfigPresetTypes(current, usable.filter(isCheckedByDefault), true)));
  // The drawer content is mounted on open: the field starts with the name the platform would give the file, which the user can replace
  const [bundleName, setBundleName] = useState(() => buildConfigPresetDefaultBundleName(new Date(), about?.version));
  // The type whose items are managed in the sub-view, when it has more items than its first page
  const [managedTypeKey, setManagedTypeKey] = useState<string | null>(null);
  // The groups the user opened stay open when the sub-view is closed
  const [expandedGroups, setExpandedGroups] = useState<Record<string, boolean>>({});
  const forced = getConfigPresetForcedItems(types, selection);
  const managedType = types.find((type) => type.key === managedTypeKey);
  const [commitExport, exporting] = useApiMutation<ConfigPresetExportDrawerMutation>(configPresetExportDrawerMutation);
  const selections = buildConfigPresetSelections(types, selection);
  const hasImportedInactiveItems = selections.some(({ type }) => CONFIG_PRESET_IMPORTED_INACTIVE_TYPES.includes(type));
  const hasAuthenticationProviders = selections.some(({ type }) => type === 'authenticationProviders');

  const handleExport = () => {
    commitExport({
      variables: { selections, bundle_name: bundleName.trim() || null },
      onCompleted: (response) => {
        window.location.href = `${APP_BASE_PATH}/storage/get/${encodeURIComponent(response.configPresetExport.id)}`;
        onClose();
      },
    });
  };

  if (managedType) {
    return (
      <ConfigPresetExportItems
        type={managedType}
        selection={selection}
        forced={forced}
        onSelectionChange={setSelection}
        onBack={() => setManagedTypeKey(null)}
      />
    );
  }

  return (
    <>
      <div style={{ flexGrow: 1, overflowY: 'auto', padding: theme.spacing(3), display: 'flex', flexDirection: 'column', gap: theme.spacing(2) }}>
        <Text variant="content-base">
          {t_i18n('Select all the elements to include in your configuration bundle')}
        </Text>
        <ConfigPresetSelectionAccordion
          types={types}
          selection={selection}
          forced={forced}
          onSelectionChange={setSelection}
          onManageType={setManagedTypeKey}
          expandedGroups={expandedGroups}
          onExpandedGroupsChange={setExpandedGroups}
          lockedTitle="Activate the Enterprise Edition to export this item"
        />
        {hasImportedInactiveItems && (
          <Alert
            severity="warning"
            title={t_i18n('Decay rules are imported inactive')}
            description={t_i18n('The selected decay rules and decay exclusion rules will be deactivated when they are imported. Enable them manually on the target platform.')}
          />
        )}
        {hasAuthenticationProviders && (
          <Alert
            severity="warning"
            title={t_i18n('Authentications are imported disabled')}
            description={t_i18n('The secrets and certificates are not exported: they are asked at import. Enable each authentication on the target platform after a login test.')}
          />
        )}
        <Input
          label={t_i18n('Bundle name')}
          value={bundleName}
          maxLength={BUNDLE_NAME_MAX_LENGTH}
          onChange={(event) => setBundleName(sanitizeConfigPresetBundleName(event.target.value))}
          placeholder="opencti-config-YYYYMMDD-HHMMSS-VERSION"
        />
      </div>
      <Divider />
      <div style={{ display: 'flex', justifyContent: 'flex-end', gap: theme.spacing(1.5), padding: theme.spacing(3) }}>
        <Button variant="secondary" onClick={onClose}>
          {t_i18n('Cancel')}
        </Button>
        <Button startIcon={<FileDownloadOutlined />} onClick={handleExport} loading={exporting} disabled={exporting || selections.length === 0}>
          {t_i18n('Export Platform Bundle')}
        </Button>
      </div>
    </>
  );
};

interface ConfigPresetExportFormProps {
  queryRef: PreloadedQuery<ConfigPresetExportDrawerQuery>;
  onClose: () => void;
  onReload: () => void;
}

const ConfigPresetExportForm: FunctionComponent<ConfigPresetExportFormProps> = ({ queryRef, onClose, onReload }) => {
  const { configPresetExportableTypes } = usePreloadedQuery(configPresetExportDrawerQuery, queryRef);
  // A type without item is shown, disabled: it tells the user what can be exported once the platform has some. It is not sent in the export.
  return <ConfigPresetExportContent types={configPresetExportableTypes} onClose={onClose} onReload={onReload} />;
};

// The drawer content is only mounted while it is open, so the catalog is loaded on demand
const ConfigPresetExportLoader: FunctionComponent<{ onClose: () => void }> = ({ onClose }) => {
  const [queryRef, loadQuery] = useQueryLoader<ConfigPresetExportDrawerQuery>(configPresetExportDrawerQuery);
  const reload = useCallback(() => loadQuery({}, { fetchPolicy: 'store-and-network' }), [loadQuery]);
  useEffect(() => {
    reload();
  }, [reload]);
  if (!queryRef) {
    return <Loader variant={LoaderVariant.inElement} />;
  }
  return (
    <Suspense fallback={<Loader variant={LoaderVariant.inElement} />}>
      <ConfigPresetExportForm queryRef={queryRef} onClose={onClose} onReload={reload} />
    </Suspense>
  );
};

interface ConfigPresetExportDrawerProps {
  open: boolean;
  onClose: () => void;
}

const ConfigPresetExportDrawer: FunctionComponent<ConfigPresetExportDrawerProps> = ({ open, onClose }) => {
  const { t_i18n } = useFormatter();
  return (
    <Drawer
      title={t_i18n('Platform Bundle')}
      open={open}
      onClose={onClose}
      size="medium"
      containerStyle={{ padding: 0, gap: 0, overflow: 'hidden', display: 'flex', flexDirection: 'column' }}
    >
      {({ onClose: handleClose }) => <ConfigPresetExportLoader onClose={handleClose} />}
    </Drawer>
  );
};

export default ConfigPresetExportDrawer;
