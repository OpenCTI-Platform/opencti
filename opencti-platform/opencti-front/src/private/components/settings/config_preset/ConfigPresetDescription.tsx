import React, { FunctionComponent, ReactNode } from 'react';
import { useFormatter } from '../../../../components/i18n';
import type { ConfigPresetRequiringItem } from './configPresetSelection';

const MAX_NAMES = 3;

const ConfigPresetDescription: FunctionComponent<{ description?: ReactNode; required: string }> = ({ description, required }) => (
  <>
    {description && <span style={{ display: 'block' }}>{description}</span>}
    <span style={{ display: 'block' }}>{required}</span>
  </>
);

export const ConfigPresetItemRequiredDescription: FunctionComponent<{
  description?: ReactNode;
  requiredBy: ReadonlyArray<ConfigPresetRequiringItem>;
}> = ({ description, requiredBy }) => {
  const { t_i18n } = useFormatter();
  const names = requiredBy.slice(0, MAX_NAMES).map(({ label, translatable }) => (translatable ? t_i18n(label) : label)).join(', ');
  const count = requiredBy.length - MAX_NAMES;
  const required = count > 0
    ? t_i18n('Required by: {names} (+{count})', { values: { names, count } })
    : t_i18n('Required by: {names}', { values: { names } });
  return <ConfigPresetDescription description={description} required={required} />;
};

export const ConfigPresetTypeRequiredDescription: FunctionComponent<{ description?: ReactNode; count: number }> = ({ description, count }) => {
  const { t_i18n } = useFormatter();
  return (
    <ConfigPresetDescription
      description={description}
      required={t_i18n('Required by other selected items, cannot be unchecked: {count}', { values: { count } })}
    />
  );
};
