import React from 'react';
import Grid from '@mui/material/Grid';
import Label from '@common/label/Label';
import ItemCopy from '../../../../components/ItemCopy';
import { useFormatter } from '../../../../components/i18n';
import { defaultRender } from '../../../../components/dataGrid/dataTableUtils';
import { ShortIdEntity, useShortIdState } from './shortIdUtils';

interface ShortIdProps {
  entity: ShortIdEntity | null | undefined;
}

// "Short ID" field (a full-width grid item) of a Details panel, with a button to copy it.
// Renders nothing, not even the label, when there is no short ID to show.
export const ShortIdDetailsField = ({ entity }: ShortIdProps) => {
  const { t_i18n } = useFormatter();
  const state = useShortIdState(entity);
  if (state.kind === 'hidden') {
    return null;
  }
  return (
    <Grid size={12}>
      <Label>{t_i18n('Short ID')}</Label>
      {state.kind === 'assigned' ? <ItemCopy content={state.shortId} ariaLabel={t_i18n('Copy short ID')} /> : t_i18n('Assigned on validation')}
    </Grid>
  );
};

// Cell of the "Short ID" column of a list (no copy button: a click on the row opens the entity).
export const ShortIdCell = ({ entity }: ShortIdProps) => {
  const { t_i18n } = useFormatter();
  const state = useShortIdState(entity);
  if (state.kind === 'hidden') {
    return null;
  }
  return defaultRender(state.kind === 'assigned' ? state.shortId : t_i18n('Assigned on validation'));
};
