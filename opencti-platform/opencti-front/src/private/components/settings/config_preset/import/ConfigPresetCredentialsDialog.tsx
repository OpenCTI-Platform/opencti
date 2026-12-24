import React, { FunctionComponent, useEffect, useState } from 'react';
import { Input, Text } from '@filigran/design-system';
import { useTheme } from '@mui/material/styles';
import Button from '@common/button/Button';
import Dialog from '@common/dialog/Dialog';
import { useFormatter } from '../../../../../components/i18n';
import type { Theme } from '../../../../../components/Theme';

export interface ConfigPresetCredential {
  readonly key: string;
  readonly description: string;
  readonly required: boolean;
  readonly secret: boolean;
  readonly type: string;
}

interface ConfigPresetCredentialsDialogProps {
  open: boolean;
  itemLabel: string;
  credentials: ReadonlyArray<ConfigPresetCredential>;
  values: Record<string, string>;
  onClose: () => void;
  onSubmit: (values: Record<string, string>) => void;
}

const inputType = (secret: boolean, type: string) => {
  if (secret) {
    return 'password';
  }
  return type === 'integer' || type === 'number' ? 'number' : 'text';
};

type Translate = ReturnType<typeof useFormatter>['t_i18n'];

// The sentences of the backend, matched here to be translated; any other one (the schema of a connector) is shown as is
export const translateCredentialDescription = (t_i18n: Translate, description: string): string => {
  switch (description) {
    case 'Client secret of the OpenID Connect provider': return t_i18n('Client secret of the OpenID Connect provider');
    case 'Private key of the platform, in PEM format': return t_i18n('Private key of the platform, in PEM format');
    case 'Private key to decrypt the assertions, in PEM format': return t_i18n('Private key to decrypt the assertions, in PEM format');
    case 'Password of the LDAP bind user': return t_i18n('Password of the LDAP bind user');
    case 'Certificate of the identity provider, in PEM format': return t_i18n('Certificate of the identity provider, in PEM format');
    case 'Signing certificate of the platform, in PEM format': return t_i18n('Signing certificate of the platform, in PEM format');
    case 'Decryption certificate of the platform, in PEM format': return t_i18n('Decryption certificate of the platform, in PEM format');
    default: break;
  }
  const externalSecret = description.match(/^External secret not defined on this platform: (.+)$/)?.[1];
  if (externalSecret) {
    return t_i18n('External secret not defined on this platform: {name}', { values: { name: externalSecret } });
  }
  const additionalParameter = description.match(/^Value of the additional parameter (.+)$/)?.[1];
  if (additionalParameter) {
    return t_i18n('Value of the additional parameter {name}', { values: { name: additionalParameter } });
  }
  return description;
};

// The values are held in memory and sent with each import, never saved
const ConfigPresetCredentialsDialog: FunctionComponent<ConfigPresetCredentialsDialogProps> = ({ open, itemLabel, credentials, values, onClose, onSubmit }) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  const [draft, setDraft] = useState<Record<string, string>>(values);
  useEffect(() => {
    if (open) {
      setDraft(values);
    }
  }, [open]);
  const isComplete = credentials.every(({ key, required }) => !required || (draft[key] ?? '') !== '');
  return (
    <Dialog open={open} size="small" title={t_i18n('Configuration of {name}', { values: { name: itemLabel } })} onClose={onClose}>
      <Text variant="content-base">{t_i18n('The bundle never contains the credentials, and may leave required fields empty: enter them to import this item.')}</Text>
      <div style={{ display: 'flex', flexDirection: 'column', gap: theme.spacing(2), marginTop: theme.spacing(2) }}>
        {credentials.map(({ key, description, required, secret, type }) => (
          <Input
            key={key}
            type={inputType(secret, type)}
            autoComplete="off"
            label={key}
            required={required}
            helperText={translateCredentialDescription(t_i18n, description) || undefined}
            value={draft[key] ?? ''}
            onChange={(event) => setDraft((current) => ({ ...current, [key]: event.target.value }))}
          />
        ))}
      </div>
      <div style={{ display: 'flex', justifyContent: 'flex-end', gap: theme.spacing(1), marginTop: theme.spacing(3) }}>
        <Button variant="secondary" onClick={onClose}>{t_i18n('Cancel')}</Button>
        <Button disabled={!isComplete} onClick={() => onSubmit(draft)}>{t_i18n('Save')}</Button>
      </div>
    </Dialog>
  );
};

export default ConfigPresetCredentialsDialog;
