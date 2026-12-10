// TAS-1466 (US.8): create, update or duplicate a saved color palette from Settings › Customization › Color palettes.
import React, { FunctionComponent, useState } from 'react';
import { graphql } from 'react-relay';
import { RecordSourceSelectorProxy } from 'relay-runtime';
import { Link } from 'react-router';
import { useTheme } from '@mui/material/styles';
import { Button, Input, Text, Textarea } from '@filigran/design-system';
import Drawer, { DrawerControlledDialType } from '@components/common/drawer/Drawer';
import FormButtonContainer from '@common/form/FormButtonContainer';
import { ColorsEditor } from '@components/widgets/WidgetColorPaletteField';
import CreateEntityControlledDial from '../../../../components/CreateEntityControlledDial';
import useApiMutation from '../../../../utils/hooks/useApiMutation';
import { insertNode } from '../../../../utils/store';
import { useFormatter } from '../../../../components/i18n';
import type { Theme } from '../../../../components/Theme';
import { CUSTOM_EDITOR_START_COUNT, getPalettePreview } from '../../../../utils/chartPalettes';
import { refreshSavedColorPalettes } from '../../../../utils/hooks/useSavedColorPalettes';
import type { ColorPalettesLinesPaginationQuery$variables } from './__generated__/ColorPalettesLinesPaginationQuery.graphql';
import type { ColorPalettesLine_node$data } from './__generated__/ColorPalettesLine_node.graphql';

const colorPaletteAddMutation = graphql`
  mutation ColorPaletteFormDrawerAddMutation($input: ColorPaletteAddInput!) {
    colorPaletteAdd(input: $input) {
      ...ColorPalettesLine_node
    }
  }
`;

const colorPalettePatchMutation = graphql`
  mutation ColorPaletteFormDrawerPatchMutation($id: ID!, $input: [EditInput!]!) {
    colorPaletteFieldPatch(id: $id, input: $input) {
      ...ColorPalettesLine_node
    }
  }
`;

const NAME_MAX_LENGTH = 50;

export type ColorPaletteFormData = Pick<ColorPalettesLine_node$data, 'id' | 'name' | 'description' | 'colors' | 'usage'>;

const CreateColorPaletteControlledDial: DrawerControlledDialType = (props) => (
  <CreateEntityControlledDial entityType="ColorPalette" {...props} />
);

interface ColorPaletteFormDrawerProps {
  // Create (no palette), update (a palette) or duplicate (a palette to copy, created as a new one)
  palette?: ColorPaletteFormData | null;
  duplicate?: boolean;
  isOpen?: boolean;
  onClose?: () => void;
  paginationOptions?: ColorPalettesLinesPaginationQuery$variables;
}

export const usageSummary = (usage: ColorPaletteFormData['usage'] | undefined, t_i18n: (s: string) => string) => {
  if (!usage || (usage.dashboards_count === 0 && usage.themes_count === 0)) return t_i18n('Not used');
  const parts: string[] = [];
  if (usage.dashboards_count > 0) {
    // A palette used only as the palette of a dashboard is in no widget of its own
    const widgets = usage.widgets_count > 0 ? ` (${usage.widgets_count} ${t_i18n(usage.widgets_count > 1 ? 'widgets' : 'widget')})` : '';
    parts.push(`${usage.dashboards_count} ${t_i18n(usage.dashboards_count > 1 ? 'dashboards' : 'dashboard')}${widgets}`);
  }
  if (usage.themes_count > 0) parts.push(`${usage.themes_count} ${t_i18n(usage.themes_count > 1 ? 'themes' : 'theme')}`);
  return parts.join(' · ');
};

const ColorPaletteFormDrawer: FunctionComponent<ColorPaletteFormDrawerProps> = ({ palette, duplicate = false, isOpen, onClose, paginationOptions }) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  const isEdit = !!palette && !duplicate;
  const initialName = palette ? `${palette.name}${duplicate ? ` (${t_i18n('copy')})` : ''}`.slice(0, NAME_MAX_LENGTH) : '';
  const [name, setName] = useState(initialName);
  const [description, setDescription] = useState(palette?.description ?? '');
  const [colors, setColors] = useState<string[]>(palette ? [...palette.colors] : getPalettePreview(null, theme.palette.mode, CUSTOM_EDITOR_START_COUNT));
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [commitAdd] = useApiMutation(colorPaletteAddMutation);
  const [commitPatch] = useApiMutation(colorPalettePatchMutation);

  const reset = () => {
    setName(initialName);
    setDescription(palette?.description ?? '');
    setColors(palette ? [...palette.colors] : getPalettePreview(null, theme.palette.mode, CUSTOM_EDITOR_START_COUNT));
    setError(null);
  };

  const submit = (close: () => void) => {
    if (!name.trim()) {
      setError(t_i18n('This field is required'));
      return;
    }
    setSubmitting(true);
    const done = () => {
      setSubmitting(false);
      refreshSavedColorPalettes();
      if (!isEdit) reset();
      close();
    };
    const failed = (e: Error) => {
      setSubmitting(false);
      setError(e?.message ?? t_i18n('The palette could not be saved'));
    };
    if (isEdit && palette) {
      commitPatch({
        variables: {
          id: palette.id,
          input: [
            { key: 'name', value: [name.trim()] },
            { key: 'description', value: [description] },
            { key: 'colors', value: colors },
          ],
        },
        onCompleted: done,
        onError: failed,
      });
    } else {
      commitAdd({
        variables: { input: { name: name.trim(), description, colors } },
        updater: (store: RecordSourceSelectorProxy) => insertNode(store, 'Pagination_colorPalettes', paginationOptions ?? {}, 'colorPaletteAdd'),
        onCompleted: done,
        onError: failed,
      });
    }
  };

  let title = t_i18n('Create a color palette');
  if (isEdit) title = t_i18n('Update a color palette');
  const usage = isEdit ? palette?.usage : undefined;
  const isUsed = !!usage && (usage.dashboards_count > 0 || usage.themes_count > 0);

  return (
    <Drawer
      title={title}
      open={isOpen}
      onClose={() => {
        reset();
        onClose?.();
      }}
      controlledDial={isOpen === undefined ? CreateColorPaletteControlledDial : undefined}
    >
      {({ onClose: drawerOnClose }: { onClose: () => void }) => (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <Input
            label={t_i18n('Name')}
            required
            value={name}
            maxLength={NAME_MAX_LENGTH}
            error={error ?? undefined}
            onChange={(event: React.ChangeEvent<HTMLInputElement>) => {
              setName(event.target.value);
              setError(null);
            }}
          />
          <Textarea
            label={t_i18n('Description')}
            value={description}
            onChange={(event: React.ChangeEvent<HTMLTextAreaElement>) => setDescription(event.target.value)}
          />
          <Text variant="content-base-bold">{t_i18n('Colors')}</Text>
          <ColorsEditor colors={colors} onChange={setColors} mode={theme.palette.mode} />
          <div style={{ display: 'flex', gap: 2 }} aria-hidden="true">
            {colors.map((color, index) => <span key={`${color}-${index}`} style={{ flex: 1, height: 24, borderRadius: 2, background: color }} />)}
          </div>

          {/* Where it is used: what saving changes */}
          {isEdit && usage && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              <Text variant="content-base-bold">{t_i18n('Where it is used')}</Text>
              {isUsed ? (
                <>
                  <span style={{ fontSize: 13, color: (theme.palette.warning as { main?: string } | undefined)?.main }}>
                    {`${usageSummary(usage, t_i18n)}: ${t_i18n('changes apply to all of them.')}`}
                  </span>
                  <ul style={{ margin: 0, paddingLeft: 18, fontSize: 13 }}>
                    {usage.dashboards.map((dashboard) => (
                      <li key={dashboard.id}>
                        <Link to={`/dashboard/workspaces/dashboards/${dashboard.id}`}>{dashboard.name}</Link>
                        {' · '}
                        {dashboard.dashboard_palette ? t_i18n('dashboard palette') : ''}
                        {dashboard.dashboard_palette && dashboard.widgets > 0 ? ', ' : ''}
                        {dashboard.widgets > 0 ? `${dashboard.widgets} ${t_i18n(dashboard.widgets > 1 ? 'widgets' : 'widget')}` : ''}
                      </li>
                    ))}
                    {usage.themes.map((usedTheme) => (
                      <li key={usedTheme.id}>
                        <Link to="/dashboard/settings/accesses/themes">{usedTheme.name}</Link>
                        {` · ${t_i18n('theme')}`}
                      </li>
                    ))}
                    {usage.hidden_dashboards_count > 0 && (
                      <li>{`+ ${usage.hidden_dashboards_count} ${t_i18n('dashboards you cannot access')}`}</li>
                    )}
                  </ul>
                </>
              ) : (
                <span style={{ fontSize: 13 }}>{t_i18n('Not used')}</span>
              )}
            </div>
          )}

          <FormButtonContainer>
            <Button
              variant="default"
              priority="secondary"
              onClick={() => {
                reset();
                drawerOnClose();
              }}
              disabled={submitting}
            >
              {t_i18n('Cancel')}
            </Button>
            <Button loading={submitting} onClick={() => submit(drawerOnClose)}>
              {isEdit ? t_i18n('Update') : t_i18n('Create')}
            </Button>
          </FormButtonContainer>
        </div>
      )}
    </Drawer>
  );
};

export default ColorPaletteFormDrawer;
