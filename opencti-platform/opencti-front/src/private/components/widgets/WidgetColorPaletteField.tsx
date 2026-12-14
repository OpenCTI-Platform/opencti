// TAS-1466 (US.3, US.4): the "Color palette" field of the widget Parameters step, also used for the dashboard palette.
import React, { useState } from 'react';
import { useTheme } from '@mui/material/styles';
import { Add, ArrowDownward, ArrowUpward, DeleteOutlined } from '@mui/icons-material';
import {
  Button,
  ColorPicker,
  IconButton,
  Input,
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectLabel,
  SelectSeparator,
  SelectTrigger,
  SelectValue,
} from '@filigran/design-system';
import { useFormatter } from '../../../components/i18n';
import type { Theme } from '../../../components/Theme';
import { CUSTOM_EDITOR_START_COUNT, CUSTOM_PALETTE_RULES, getPalettePreview, PREDEFINED_PALETTES, type WidgetColorPalette } from '../../../utils/chartPalettes';
import useSavedColorPalettes, {
  createSavedColorPalette,
  deleteSavedColorPalette,
  type SavedColorPalette,
  updateSavedColorPaletteColors,
  usageSummary,
} from '../../../utils/hooks/useSavedColorPalettes';
import { useResolvedPalette } from '../../../utils/hooks/useWidgetValueColors';

// The widget types whose values are colored by the palette
export const WIDGET_TYPES_WITH_PALETTE = ['donut', 'polar-area', 'horizontal-bar', 'tree', 'distribution-list', 'wordcloud', 'vertical-bar', 'line', 'area'];

const INHERIT = 'inherit';
const SAVED_PREFIX = 'saved:';
const NAME_MAX_LENGTH = 50;

const Swatches = ({ colors }: { colors: readonly string[] }) => (
  <span style={{ display: 'inline-flex', gap: 2, marginRight: 8 }} aria-hidden="true">
    {colors.map((color, index) => (
      <span key={`${color}-${index}`} style={{ width: 10, height: 14, borderRadius: 2, background: color }} />
    ))}
  </span>
);

// The rows of a palette being edited: reorder, change, remove and add colors (1 to 20)
export const ColorsEditor = ({ colors, onChange, mode }: { colors: string[]; onChange: (colors: string[]) => void; mode: 'dark' | 'light' }) => {
  const { t_i18n } = useFormatter();
  const move = (index: number, offset: number) => {
    const next = [...colors];
    const [color] = next.splice(index, 1);
    next.splice(index + offset, 0, color);
    onChange(next);
  };
  return (
    <ol style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexDirection: 'column', gap: 8 }}>
      {colors.map((color, index) => (
        <li key={index} style={{ display: 'flex', alignItems: 'flex-end', gap: 4 }}>
          <div style={{ flex: 1 }}>
            <ColorPicker
              label={`${t_i18n('Color')} ${index + 1}`}
              value={color}
              onValueChange={(next) => onChange(colors.map((c, i) => (i === index ? next.toLowerCase() : c)))}
            />
          </div>
          <IconButton variant="default" priority="tertiary" aria-label={t_i18n('Move up')} disabled={index === 0} onClick={() => move(index, -1)} icon={<ArrowUpward fontSize="small" />} />
          <IconButton variant="default" priority="tertiary" aria-label={t_i18n('Move down')} disabled={index === colors.length - 1} onClick={() => move(index, 1)} icon={<ArrowDownward fontSize="small" />} />
          <IconButton
            variant="default"
            priority="tertiary"
            aria-label={t_i18n('Remove color')}
            disabled={colors.length <= CUSTOM_PALETTE_RULES.minColors}
            onClick={() => onChange(colors.filter((_, i) => i !== index))}
            icon={<DeleteOutlined fontSize="small" />}
          />
        </li>
      ))}
      <li>
        <Button
          variant="default"
          priority="tertiary"
          size="sm"
          startIcon={<Add fontSize="small" />}
          disabled={colors.length >= CUSTOM_PALETTE_RULES.maxColors}
          onClick={() => onChange([...colors, getPalettePreview(null, mode, colors.length + 1).at(-1) ?? '#5c6bc0'])}
        >
          {t_i18n('Add color')}
        </Button>
      </li>
    </ol>
  );
};

const creatorOf = (palette: SavedColorPalette) => palette.creators?.[0]?.name;
const isUsed = (palette: SavedColorPalette) => (palette.usage?.dashboards_count ?? 0) + (palette.usage?.themes_count ?? 0) > 0;

interface WidgetColorPaletteFieldProps {
  value: WidgetColorPalette | null | undefined;
  onChange: (value: WidgetColorPalette | null) => void;
  // The option that follows the level above: the dashboard palette for a widget, the theme default for a dashboard
  inheritLabel?: string;
  label?: string;
  // Off for the theme: its level above is the platform Default, the first predefined palette
  withInherit?: boolean;
  // The palette the inherit option resolves to (the dashboard's for a widget, the theme's for a dashboard); null:
  // the platform Default. Shown by its name and colors in the option.
  inherited?: WidgetColorPalette | null;
  // The link that sets an overriding palette back to the inherit option
  resetLabel?: string;
  disabled?: boolean;
}

const WidgetColorPaletteField = ({
  value,
  onChange,
  inheritLabel = 'Dashboard palette',
  label = 'Color palette',
  withInherit = true,
  inherited = null,
  resetLabel = 'Reset to dashboard palette',
  disabled = false,
}: WidgetColorPaletteFieldProps) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  const mode = theme.palette.mode;
  const savedPalettes = useSavedColorPalettes();
  const resolvedInherited = useResolvedPalette(inherited);
  const [paletteName, setPaletteName] = useState('');
  const [saveError, setSaveError] = useState<string | null>(null);
  const [savedMessage, setSavedMessage] = useState<string | null>(null);
  const [editingColors, setEditingColors] = useState<string[] | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [busy, setBusy] = useState(false);

  const savedPalette = value?.id === 'saved' ? savedPalettes.find(({ id }) => id === value.paletteId) : undefined;
  // A saved palette gone (deleted, other platform) is drawn with its snapshot: shown as a Custom palette
  const isOrphanSaved = value?.id === 'saved' && !savedPalette;
  const isCustom = value?.id === 'custom' || isOrphanSaved;
  let selected: string = value?.id ?? (withInherit ? INHERIT : 'default');
  if (value?.id === 'saved') selected = savedPalette ? `${SAVED_PREFIX}${value.paletteId}` : 'custom';
  const customColors = isCustom ? [...(value?.colors ?? [])] : [];

  // The name of a palette as the menu shows it
  const nameOf = (palette: WidgetColorPalette | null | undefined) => {
    if (palette?.id === 'saved') return palette.name;
    if (palette?.id === 'custom') return t_i18n('Custom');
    const predefined = PREDEFINED_PALETTES.find(({ id }) => id === (palette?.id ?? 'default'));
    return t_i18n(predefined?.label ?? 'Default');
  };

  const resetTransientState = () => {
    setSaveError(null);
    setSavedMessage(null);
    setEditingColors(null);
    setConfirmDelete(false);
  };

  const select = (id: string) => {
    resetTransientState();
    if (id === INHERIT || (!withInherit && id === 'default')) onChange(null);
    else if (id === 'custom') {
      // The editor starts from the colors of the palette selected so far: only what differs has to be changed
      const from = savedPalette ? { id: 'custom' as const, colors: [...savedPalette.colors] } : value;
      onChange({ id: 'custom', colors: getPalettePreview(from, mode, CUSTOM_EDITOR_START_COUNT) });
    } else if (id.startsWith(SAVED_PREFIX)) {
      const palette = savedPalettes.find((p) => `${SAVED_PREFIX}${p.id}` === id);
      if (palette) onChange({ id: 'saved', paletteId: palette.id, name: palette.name, colors: [...palette.colors] });
    } else onChange({ id: id as 'default' | 'colorblind' });
  };

  const saveAsPalette = async () => {
    const name = paletteName.trim();
    setSaveError(null);
    if (!name) {
      setSaveError(t_i18n('The palette needs a name'));
      return;
    }
    if (savedPalettes.some((p) => p.name.trim().toLowerCase() === name.toLowerCase())) {
      setSaveError(t_i18n('A color palette with this name already exists'));
      return;
    }
    setBusy(true);
    try {
      const created = await createSavedColorPalette(name, customColors);
      onChange({ id: 'saved', paletteId: created.id, name: created.name, colors: [...created.colors] });
      setPaletteName('');
      setSavedMessage(t_i18n('Saved: this palette is now available in the Color palette field of every widget.'));
    } catch (error) {
      setSaveError((error as Error)?.message ?? t_i18n('The palette could not be saved'));
    } finally {
      setBusy(false);
    }
  };

  const saveEditedPalette = async () => {
    if (!savedPalette || !editingColors) return;
    setBusy(true);
    try {
      await updateSavedColorPaletteColors(savedPalette.id, editingColors);
      onChange({ id: 'saved', paletteId: savedPalette.id, name: savedPalette.name, colors: editingColors });
      setEditingColors(null);
    } catch (error) {
      setSaveError((error as Error)?.message ?? t_i18n('The palette could not be saved'));
    } finally {
      setBusy(false);
    }
  };

  const removePalette = async () => {
    if (!savedPalette) return;
    setBusy(true);
    try {
      await deleteSavedColorPalette(savedPalette.id);
      // The widget keeps the colors of the deleted palette as its own Custom palette
      onChange({ id: 'custom', colors: [...savedPalette.colors] });
      resetTransientState();
    } catch (error) {
      setSaveError((error as Error)?.message ?? t_i18n('The palette could not be deleted'));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginTop: 20 }}>
      <Select value={selected} onValueChange={select} disabled={disabled}>
        <SelectLabel>{t_i18n(label)}</SelectLabel>
        <SelectTrigger>
          <SelectValue />
        </SelectTrigger>
        <SelectContent aria-label={t_i18n(label)}>
          {withInherit && (
            <>
              <SelectItem value={INHERIT}>
                <Swatches colors={getPalettePreview(resolvedInherited, mode)} />
                {t_i18n(inheritLabel)}
                <span style={{ marginLeft: 8, fontSize: 12, color: theme.palette.text?.secondary }}>
                  {nameOf(resolvedInherited)}
                </span>
              </SelectItem>
              <SelectSeparator />
            </>
          )}
          <SelectGroup>
            <SelectLabel>{t_i18n('Predefined')}</SelectLabel>
            {PREDEFINED_PALETTES.map(({ id, label: paletteLabel }) => (
              <SelectItem key={id} value={id}>
                <Swatches colors={getPalettePreview({ id }, mode)} />
                {t_i18n(paletteLabel)}
              </SelectItem>
            ))}
          </SelectGroup>
          {savedPalettes.length > 0 && (
            <>
              <SelectSeparator />
              <SelectGroup>
                <SelectLabel>{t_i18n('Saved palettes')}</SelectLabel>
                {savedPalettes.map((palette) => (
                  <SelectItem key={palette.id} value={`${SAVED_PREFIX}${palette.id}`}>
                    <Swatches colors={palette.colors.slice(0, 6)} />
                    {palette.name}
                    {/* US.4: "by <creator> · used by 1 dashboard (2 widgets)", the same summary as in Settings */}
                    <span style={{ marginLeft: 8, fontSize: 12, color: theme.palette.text?.secondary }}>
                      {[
                        creatorOf(palette) ? `${t_i18n('by')} ${creatorOf(palette)}` : null,
                        isUsed(palette) ? `${t_i18n('used by')} ${usageSummary(palette.usage, t_i18n)}` : t_i18n('not used'),
                      ].filter(Boolean).join(' · ')}
                    </span>
                  </SelectItem>
                ))}
              </SelectGroup>
            </>
          )}
          <SelectSeparator />
          <SelectItem value="custom">{`+ ${t_i18n('Custom...')}`}</SelectItem>
        </SelectContent>
      </Select>
      <span style={{ fontSize: 12, color: theme.palette.text?.secondary }}>
        {t_i18n('Used for values without their own or vocabulary color.')}
      </span>
      {/* US.3: an overriding palette goes back to the level above in one click */}
      {withInherit && !!value && !disabled && (
        <div>
          <Button variant="default" priority="tertiary" size="sm" onClick={() => select(INHERIT)}>
            {t_i18n(resetLabel)}
          </Button>
        </div>
      )}

      {/* A saved palette: edited or deleted by its creator or with Manage customization */}
      {savedPalette?.canManage && !editingColors && (
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
          <Button
            variant="default"
            priority="secondary"
            size="sm"
            onClick={() => {
              setConfirmDelete(false);
              setEditingColors([...savedPalette.colors]);
            }}
          >
            {t_i18n('Edit palette')}
          </Button>
          {!confirmDelete ? (
            <Button variant="destructive" priority="tertiary" size="sm" onClick={() => setConfirmDelete(true)}>
              {t_i18n('Delete palette')}
            </Button>
          ) : (
            <>
              <span style={{ fontSize: 12 }}>
                {`${isUsed(savedPalette) ? `${t_i18n('Used by')} ${usageSummary(savedPalette.usage, t_i18n)}. ` : ''}${t_i18n('Delete it? The widgets using it keep its current colors as their own Custom palette.')}`}
              </span>
              <Button variant="destructive" priority="primary" size="sm" loading={busy} onClick={removePalette}>{t_i18n('Delete')}</Button>
              <Button variant="default" priority="tertiary" size="sm" onClick={() => setConfirmDelete(false)}>{t_i18n('Cancel')}</Button>
            </>
          )}
        </div>
      )}
      {savedPalette && editingColors && (
        <>
          <ColorsEditor colors={editingColors} onChange={setEditingColors} mode={mode} />
          <span style={{ fontSize: 12, color: (theme.palette.warning as { main?: string } | undefined)?.main }}>
            {`${isUsed(savedPalette) ? `${t_i18n('Used by')} ${usageSummary(savedPalette.usage, t_i18n)}. ` : ''}${t_i18n('Saving changes this palette in every widget, dashboard and theme using it.')}`}
          </span>
          <div style={{ display: 'flex', gap: 8 }}>
            <Button size="sm" loading={busy} onClick={saveEditedPalette}>{t_i18n('Save palette')}</Button>
            <Button variant="default" priority="tertiary" size="sm" onClick={() => setEditingColors(null)}>{t_i18n('Cancel')}</Button>
          </div>
        </>
      )}

      {/* A custom palette: edited here, and saved under a name to be reused in any widget */}
      {isCustom && (
        <>
          <ColorsEditor colors={customColors} onChange={(colors) => onChange({ id: 'custom', colors })} mode={mode} />
          <div style={{ display: 'flex', gap: 8, alignItems: 'flex-end' }}>
            <div style={{ flex: 1 }}>
              <Input
                label={t_i18n('Palette name')}
                value={paletteName}
                maxLength={NAME_MAX_LENGTH}
                error={saveError ?? undefined}
                onChange={(event: React.ChangeEvent<HTMLInputElement>) => {
                  setPaletteName(event.target.value);
                  setSaveError(null);
                }}
              />
            </div>
            <Button variant="default" priority="secondary" size="sm" loading={busy} onClick={saveAsPalette}>
              {t_i18n('Save as palette')}
            </Button>
          </div>
        </>
      )}
      {savedMessage && <span style={{ fontSize: 12, color: theme.palette.success?.main }}>{savedMessage}</span>}
      {saveError && !isCustom && <span style={{ fontSize: 12, color: theme.palette.error?.main }}>{saveError}</span>}
    </div>
  );
};

export default WidgetColorPaletteField;
