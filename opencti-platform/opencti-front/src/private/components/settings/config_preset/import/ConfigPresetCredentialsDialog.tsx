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
    case 'URL of the webhook': return t_i18n('URL of the webhook');
    case 'Password of the user of the URI': return t_i18n('Password of the user of the URI');
    case 'Username of the basic authentication': return t_i18n('Username of the basic authentication');
    case 'Password of the basic authentication': return t_i18n('Password of the basic authentication');
    case 'Bearer token': return t_i18n('Bearer token');
    case 'Client certificate': return t_i18n('Client certificate');
    case 'Private key of the client certificate': return t_i18n('Private key of the client certificate');
    case 'Certificate authority': return t_i18n('Certificate authority');
    default: break;
  }
  const header = description.match(/^Value of the header (.+)$/)?.[1];
  if (header) {
    return t_i18n('Value of the header {name}', { values: { name: header } });
  }
  const parameter = description.match(/^Value of the parameter (.+)$/)?.[1];
  if (parameter) {
    return t_i18n('Value of the parameter {name}', { values: { name: parameter } });
  }
  const uriParameter = description.match(/^Value of the URI parameter (.+)$/)?.[1];
  if (uriParameter) {
    return t_i18n('Value of the URI parameter {name}', { values: { name: uriParameter } });
  }
  const queryAttribute = description.match(/^Default value of (.+)$/)?.[1];
  if (queryAttribute) {
    return t_i18n('Default value of {name}', { values: { name: queryAttribute } });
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
            // Browsers ignore "off" on a password field and fill it with the password of the platform
            autoComplete={secret ? 'new-password' : 'off'}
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
