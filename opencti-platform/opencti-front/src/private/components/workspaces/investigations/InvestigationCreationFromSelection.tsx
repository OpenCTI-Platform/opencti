import IconButton from '@common/button/IconButton';
import { TravelExploreOutlined } from '@mui/icons-material';
import useCreateInvestigationFromSelection from './useCreateInvestigationFromSelection';

interface InvestigationCreationFromSelectionProps {
  disabled: boolean;
  entityIds: string[];
  title?: string;
}

const InvestigationCreationFromSelection = ({
  disabled,
  entityIds,
  title = 'Start an investigation',
}: InvestigationCreationFromSelectionProps) => {
  const { createInvestigation, creating } = useCreateInvestigationFromSelection();

  return (
    <IconButton
      tooltip={title}
      aria-label={title}
      disabled={disabled || creating}
      onClick={() => createInvestigation(entityIds)}
      size="small"
    >
      <TravelExploreOutlined fontSize="small" />
    </IconButton>
  );
};

export default InvestigationCreationFromSelection;
