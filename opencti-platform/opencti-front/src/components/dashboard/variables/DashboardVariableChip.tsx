import { useRef, useState } from 'react';
import Popover from '@mui/material/Popover';
import Box from '@mui/material/Box';
import Stack from '@mui/material/Stack';
import Button from '@common/button/Button';
import { Badge, Chip, Tooltip, TooltipContent } from '@filigran/design-system';
import TooltipTrigger from '../../common/tooltip/TooltipTrigger';
import { DeleteOutlined, EditOutlined } from '@mui/icons-material';
import { useFormatter } from '../../i18n';
import type { DashboardVariable } from '../dashboard-types';
import DashboardVariableValueInput from './DashboardVariableValueInput';
import useVariableValueLabels, { type VariableValueLabels } from './useVariableValueLabels';

// FDS-WORKAROUND #69: the library Chip has no muted (still clickable) state, `disabled` would block the click.
const UNUSED_OPACITY = 0.6;

export interface DashboardVariableChipProps {
  variable: DashboardVariable;
  // Effective value (undefined when the variable has neither a value nor a default).
  value: string | undefined;
  usedInWidgetIds: readonly string[];
  // The default of the variable is ignored (invalid for its type): the widgets using it have no value.
  hasInvalidDefault?: boolean;
  // The labels of the current value, when the bar already resolved those of all its chips at once.
  // The chip resolves its own value when it is not provided.
  valueLabels?: VariableValueLabels;
  // The value cannot be edited for now (the values are being saved): the chip is inert and shows it.
  disabled?: boolean;
  // The value differs from its base (the active preset, else the dashboard default): a dot marks the chip.
  modified?: boolean;
  onChange: (value: string) => void;
  // The actions of the popover footer only exist when their callback is provided.
  onEdit?: (variable: DashboardVariable) => void;
  onDelete?: (variable: DashboardVariable) => void;
}

const inputKey = (variable: DashboardVariable) => [
  variable.type,
  'entityTypes' in variable ? variable.entityTypes.join() : '',
  'vocabularyCategory' in variable ? variable.vocabularyCategory : '',
  'killChainName' in variable ? variable.killChainName : '',
].join('|');

const DashboardVariableChip = ({
  variable,
  value,
  usedInWidgetIds,
  hasInvalidDefault = false,
  valueLabels,
  disabled = false,
  modified = false,
  onChange,
  onEdit,
  onDelete,
}: DashboardVariableChipProps) => {
  const { t_i18n, fsd } = useFormatter();
  const [open, setOpen] = useState(false);
  // The popover is anchored on the container of the chip, which stays mounted: the chip element itself is
  // mounted again when the dot or the tooltip appears or goes, and a detached anchor sends the popover to the
  // top left corner of the screen.
  const anchorRef = useRef<HTMLDivElement>(null);
  // For the same reason, the popover cannot give the focus back to the chip it was opened from: once closed by the
  // user (Escape, click outside), the focus is given to the chip of now. Not after an action, which opens its own dialog.
  const refocusChipRef = useRef(false);
  // Nothing to resolve (so no query) when the bar already did.
  const ownLabels = useVariableValueLabels(variable, valueLabels || !value ? [] : [value]);
  const { labels, restricted } = valueLabels ?? ownLabels;
  const isUnused = usedInWidgetIds.length === 0;
  const hasActions = onEdit !== undefined || onDelete !== undefined;

  // No entry yet means the id is still resolving: the chip stays neutral until the label is known.
  // A date is stored as an ISO string: show it as the platform shows any other date.
  const valueLabel = value
    ? (variable.type === 'date' ? fsd(value) : labels.get(value) ?? '…')
    : t_i18n('Not set');
  // Decided by the resolution, not by the label: an entity can really be named `Restricted`.
  const isRestricted = value !== undefined && restricted.has(value);

  // The popover closes before the page opens its own dialog.
  const handleAction = (action: (variable: DashboardVariable) => void) => {
    refocusChipRef.current = false;
    setOpen(false);
    action(variable);
  };

  // Restricted is the stronger state: the value itself cannot be shown.
  let severity: 'critical' | 'medium' | 'neutral' = 'neutral';
  if (isRestricted) severity = 'critical';
  else if (hasInvalidDefault) severity = 'medium';

  const plainChip = (
    <Chip
      label={`${variable.name} : ${valueLabel}`}
      severity={severity}
      disabled={disabled}
      onClick={() => setOpen(true)}
    />
  );
  // The dot is described to assistive technology on the chip itself, not carried by its colour alone.
  const chip = modified ? (
    <Badge dot tone="brand" accessibleText={t_i18n('Modified')}>{plainChip}</Badge>
  ) : plainChip;

  // The warning wins over the muted state: it is the one the owner can act on.
  let tooltipText: string | undefined;
  if (hasInvalidDefault) tooltipText = t_i18n('The default value of this variable is not valid: the widgets that use it show no data');
  else if (isUnused) tooltipText = t_i18n('Not used by any widget');

  return (
    <Stack
      ref={anchorRef}
      direction="row"
      data-testid={`dashboard-variable-chip-${variable.name}`}
      data-unused={isUnused}
      data-invalid-default={hasInvalidDefault ? 'true' : undefined}
      data-modified={modified ? 'true' : undefined}
      style={isUnused ? { opacity: UNUSED_OPACITY } : undefined}
      sx={{
        alignItems: 'center',
      }}
    >
      {tooltipText ? (
        <Tooltip>
          <TooltipTrigger asChild>
            <span>{chip}</span>
          </TooltipTrigger>
          <TooltipContent>{tooltipText}</TooltipContent>
        </Tooltip>
      ) : chip}
      <Popover
        open={open && !disabled}
        // Read when the popover positions itself, not during the render.
        anchorEl={() => anchorRef.current as HTMLDivElement}
        onClose={() => {
          refocusChipRef.current = true;
          setOpen(false);
        }}
        slotProps={{
          transition: {
            onExited: () => {
              if (refocusChipRef.current) anchorRef.current?.querySelector('button')?.focus();
              refocusChipRef.current = false;
            },
          },
        }}
        anchorOrigin={{ vertical: 'bottom', horizontal: 'left' }}
      >
        <Box sx={{ padding: 2, minWidth: 280 }}>
          <DashboardVariableValueInput
            key={inputKey(variable)}
            variable={variable}
            value={value ?? ''}
            onChange={onChange}
            commitOn="blur"
          />
          {hasActions && (
            <Stack
              direction="row"
              sx={{
                justifyContent: 'flex-end',
                gap: 1,
                marginTop: 2,
              }}
            >
              {onEdit && (
                <Button
                  variant="secondary"
                  size="small"
                  data-testid="dashboard-variable-edit"
                  startIcon={<EditOutlined />}
                  onClick={() => handleAction(onEdit)}
                >
                  {t_i18n('Edit variable')}
                </Button>
              )}
              {onDelete && (
                <Button
                  intent="destructive"
                  size="small"
                  data-testid="dashboard-variable-delete"
                  startIcon={<DeleteOutlined />}
                  onClick={() => handleAction(onDelete)}
                >
                  {t_i18n('Delete variable')}
                </Button>
              )}
            </Stack>
          )}
        </Box>
      </Popover>
    </Stack>
  );
};

export default DashboardVariableChip;
