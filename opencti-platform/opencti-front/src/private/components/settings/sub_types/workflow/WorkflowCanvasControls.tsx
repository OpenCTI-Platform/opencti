import { Panel, useReactFlow } from 'reactflow';
import { useTheme } from '@mui/material/styles';
import { Icon, IconButton, Tooltip, TooltipContent, TooltipTrigger } from '@filigran/design-system';
import { useFormatter } from '../../../../../components/i18n';
import { fitViewOptions } from './hooks/useWorkflowFullscreen';

interface WorkflowCanvasControlsProps {
  isFullscreen: boolean;
  onToggleFullscreen: () => void;
}

/** View controls pinned to the bottom-right of the canvas: zoom, fit view and full screen. */
const WorkflowCanvasControls = ({ isFullscreen, onToggleFullscreen }: WorkflowCanvasControlsProps) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme();
  const { zoomIn, zoomOut, fitView } = useReactFlow();
  const fullscreenLabel = isFullscreen ? t_i18n('Leave full screen') : t_i18n('Set full screen');

  const controls = [
    { label: t_i18n('Zoom in'), icon: 'plus' as const, onClick: () => zoomIn() },
    { label: t_i18n('Zoom out'), icon: 'minus' as const, onClick: () => zoomOut() },
    { label: t_i18n('Fit view'), icon: 'focus' as const, onClick: () => fitView(fitViewOptions) },
  ];

  return (
    <Panel
      position="bottom-right"
      style={{
        display: 'flex',
        flexDirection: 'column',
        gap: 4,
        padding: 4,
        borderRadius: 4,
        backgroundColor: theme.palette.background.paper,
      }}
    >
      {controls.map(({ label, icon, onClick }) => (
        <Tooltip key={label}>
          <TooltipTrigger asChild>
            <IconButton
              size="sm"
              priority="tertiary"
              aria-label={label}
              icon={<Icon name={icon} size={16} />}
              onClick={onClick}
            />
          </TooltipTrigger>
          <TooltipContent>{label}</TooltipContent>
        </Tooltip>
      ))}
      <Tooltip>
        <TooltipTrigger asChild>
          <IconButton
            size="sm"
            priority="secondary"
            aria-label={fullscreenLabel}
            aria-pressed={isFullscreen}
            icon={<Icon name={isFullscreen ? 'minimize' : 'maximize-2'} size={16} />}
            onClick={onToggleFullscreen}
            style={{ border: `1px solid ${theme.palette.primary.main}` }}
          />
        </TooltipTrigger>
        <TooltipContent>{fullscreenLabel}</TooltipContent>
      </Tooltip>
    </Panel>
  );
};

export default WorkflowCanvasControls;
