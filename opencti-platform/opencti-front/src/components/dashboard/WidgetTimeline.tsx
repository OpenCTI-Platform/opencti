import Timeline from '@mui/lab/Timeline';
import TimelineItem from '@mui/lab/TimelineItem';
import TimelineOppositeContent from '@mui/lab/TimelineOppositeContent';
import TimelineSeparator from '@mui/lab/TimelineSeparator';
import { Link } from 'react-router';
import TimelineDot from '@mui/lab/TimelineDot';
import TimelineConnector from '@mui/lab/TimelineConnector';
import TimelineContent from '@mui/lab/TimelineContent';
import Typography from '@mui/material/Typography';
import { getSecondaryRepresentative, getMainRepresentative } from '../../utils/defaultRepresentatives';
import MarkdownDisplay from '../markdownDisplay/MarkdownDisplay';
import ItemIcon from '../ItemIcon';
import { itemColor } from '../../utils/Colors';
import { useFormatter } from '../i18n';
import FieldOrEmpty from '../FieldOrEmpty';
import Card from '../common/card/Card';
import { useTheme } from '@mui/material/styles';
import { Theme } from '../Theme';

interface WidgetTimelineProps {
  // label: accessible name of the link, defaults to the entity name; set it when the link targets something else.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  data: { value: any; link?: string; label?: string }[];
  dateAttribute?: string;
}

const WidgetTimeline = ({ data, dateAttribute = 'created_at' }: WidgetTimelineProps) => {
  const { fldt } = useFormatter();
  const theme = useTheme<Theme>();

  return (
    <div
      id="container"
      style={{
        width: '100%',
        height: '100%',
        overflow: 'auto',
      }}
    >
      <Timeline position="alternate">
        {data.map(({ value, link, label }, index) => {
          return (
            <TimelineItem key={`${value.id}-${index}`}>
              <TimelineOppositeContent
                sx={{
                  color: 'text.secondary',
                  paddingTop: '18px',
                }}
              >
                <FieldOrEmpty source={value[dateAttribute]}>
                  {fldt(value[dateAttribute])}
                </FieldOrEmpty>
              </TimelineOppositeContent>
              <TimelineSeparator>
                {link ? (
                  <Link to={link} aria-label={label ?? getMainRepresentative(value)}>
                    <TimelineDot
                      sx={{ borderColor: itemColor(value.entity_type) }}
                      variant="outlined"
                      className="noDrag"
                    >
                      <ItemIcon type={value.entity_type} />
                    </TimelineDot>
                  </Link>
                ) : (
                  <TimelineDot
                    sx={{ borderColor: itemColor(value.entity_type) }}
                    variant="outlined"
                    className="noDrag"
                  >
                    <ItemIcon type={value.entity_type} />
                  </TimelineDot>
                )}
                <TimelineConnector />
              </TimelineSeparator>
              <TimelineContent>
                <Card sx={{ background: theme.palette.designSystem.background.main }}>
                  <Typography variant="h2">
                    {getMainRepresentative(value)}
                  </Typography>
                  <div style={{ marginTop: -5, color: theme.palette.text.tertiary }}>
                    <MarkdownDisplay
                      content={getSecondaryRepresentative(value)}
                      limit={150}
                    />
                  </div>
                </Card>
              </TimelineContent>
            </TimelineItem>
          );
        })}
      </Timeline>
    </div>
  );
};

export default WidgetTimeline;
