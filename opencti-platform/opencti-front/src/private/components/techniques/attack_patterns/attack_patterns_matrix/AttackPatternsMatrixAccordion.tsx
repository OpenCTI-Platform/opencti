import { useTheme } from '@mui/material/styles';
import React, { useEffect, useState } from 'react';
import MuiAccordion from '@mui/material/Accordion';
import MuiAccordionSummary from '@mui/material/AccordionSummary';
import IconButton from '@common/button/IconButton';
import ArrowForwardIosSharpIcon from '@mui/icons-material/ArrowForwardIosSharp';
import Typography from '@mui/material/Typography';
import AccordionDetails from '@mui/material/AccordionDetails';
import { Box } from '@mui/material';
import {
  FilteredAttackPattern,
  FilteredSubAttackPattern,
  applyCellDecoration,
  getBoxStyles,
  isSubAttackPatternCovered,
  MinimalAttackPattern,
} from '@components/techniques/attack_patterns/attack_patterns_matrix/AttackPatternsMatrixColumns';
import AttackPatternsMatrixColumnsElement from '@components/techniques/attack_patterns/attack_patterns_matrix/AttackPatternsMatrixColumsElement';
import AttackPatternsMatrixShouldCoverIcon from '@components/techniques/attack_patterns/attack_patterns_matrix/AttackPatternsMatrixShouldCoverIcon';
import SecurityCoverageScores from '../../../analyses/security_coverages/security_coverage_scores/SecurityCoverageScores';
import { hexToRGB } from '../../../../../utils/Colors';
import type { Theme } from '../../../../../components/Theme';
import { useFormatter } from '../../../../../components/i18n';
import { CoverageInformation } from '@components/analyses/security_coverages/SecurityCoverage-types';
import { MatrixConfig } from './attackPatternsMatrixConfig';
import AttackPatternsMatrixCellTooltip from './AttackPatternsMatrixCellTooltip';
import type { CellDecoration } from './attackPatternsMatrixCellDecoration';

interface AccordionAttackPatternProps {
  attackPattern: FilteredAttackPattern;
  config: MatrixConfig;
  decoration?: CellDecoration;
  // Decorations of the sub-techniques, keyed by attack pattern id.
  cellDecorations?: Map<string, CellDecoration>;
  handleOpen: (element: MinimalAttackPattern, event: React.MouseEvent) => void;
  attackPatternIdsToOverlap?: string[];
  isSecurityPlatform: boolean;
  isCoverage?: boolean;
  coverageMap?: Map<string, ReadonlyArray<CoverageInformation>>;
  entityId?: string;
  expandAll?: boolean;
}

const AccordionAttackPattern = ({
  attackPattern,
  config,
  decoration,
  cellDecorations,
  handleOpen,
  attackPatternIdsToOverlap,
  isSecurityPlatform,
  isCoverage = false,
  coverageMap,
  entityId,
  expandAll,
}: AccordionAttackPatternProps) => {
  const theme = useTheme<Theme>();
  const [expanded, setExpanded] = useState(expandAll ?? false);
  // Skip the collapse animation on expand/collapse all: animating every accordion at once is slow on large matrices
  const [skipAnimation, setSkipAnimation] = useState(false);
  const [isHovered, setIsHovered] = useState(false);
  const { t_i18n } = useFormatter();

  useEffect(() => {
    if (expandAll !== undefined) {
      setSkipAnimation(true);
      setExpanded(expandAll);
    }
  }, [expandAll]);

  // Get coverage information if in coverage mode
  const coverage = isCoverage && coverageMap ? coverageMap.get(attackPattern.attack_pattern_id) : null;

  const getAvgCoverageScore = (): { avg: number; count: number } | null => {
    if (!isCoverage) {
      return null;
    }
    // Calculate coverage including sub-techniques
    const parentCoverage = attackPattern.isCovered ? coverage : null;
    const subCoverages = attackPattern.subAttackPatterns
      ?.filter((sub) => (sub as FilteredSubAttackPattern).isCovered)
      ?.map((sub) => coverageMap?.get((sub as FilteredSubAttackPattern).attack_pattern_id))
      .filter(Boolean)
      .flat() || [];

    const allCoverages = [...(parentCoverage || []), ...subCoverages];
    // Get the average coverage score from all coverages (parent + sub-techniques)
    let avgScore = 0;
    if (allCoverages.length > 0) {
      avgScore = allCoverages.reduce((sum, c) => sum + (c?.coverage_score || 0), 0) / allCoverages.length;
    }
    return { avg: avgScore, count: allCoverages.length };
  };
  // Calculate colors based on coverage score for active/covered boxes
  const getCoverageColors = () => {
    if (!isCoverage) {
      // Use default box styles when not in coverage mode
      const defaultStyles = getBoxStyles({ attackPattern, isHovered, isSecurityPlatform, theme });
      return { backgroundColor: defaultStyles.backgroundColor, border: defaultStyles.border };
    }

    // Check if parent or any sub-technique is covered
    const hasAnyCoveredSubTechniques = attackPattern.subAttackPatterns?.some((sub) => (sub as FilteredSubAttackPattern).isCovered);

    if (!attackPattern.isCovered && !hasAnyCoveredSubTechniques) {
      // Neither parent nor sub-techniques are covered - use default styles
      const defaultStyles = getBoxStyles({ attackPattern, isHovered, isSecurityPlatform, theme });
      return { backgroundColor: defaultStyles.backgroundColor, border: defaultStyles.border };
    }

    const avgCoverageScore = getAvgCoverageScore();
    // Box is covered and we're in coverage mode
    if (avgCoverageScore?.count === 0) {
      // No coverage data but box is covered - use blue for unknown
      const bgColor = isHovered
        ? hexToRGB(theme.palette.primary.main, 0.3)
        : hexToRGB(theme.palette.primary.main, 0.15);
      const borderColor = theme.palette.primary.main;
      return {
        backgroundColor: bgColor,
        border: `1px solid ${borderColor}`,
      };
    }

    // Calculate color based on score (0-100)
    // Green to red gradient
    let red = 255;
    let green = 255;
    if (avgCoverageScore) {
      red = Math.round(255 * (1 - avgCoverageScore.avg / 100));
      green = Math.round(255 * (avgCoverageScore.avg / 100));
    }
    const bgOpacity = isHovered ? 0.25 : 0.15;

    return {
      backgroundColor: `rgba(${red}, ${green}, 0, ${bgOpacity})`,
      border: `1px solid rgb(${red}, ${green}, 0)`,
    };
  };

  // Get styles based on coverage mode
  const styles = isCoverage
    ? getCoverageColors()
    : getBoxStyles({ attackPattern, isHovered, isSecurityPlatform, theme });
  const { border, borderColor, backgroundColor, labelColor } = applyCellDecoration(styles, decoration);

  const a11yProps = () => {
    if (decoration) {
      return { 'aria-label': decoration.accessibleName };
    }
    const scoreValue = getAvgCoverageScore();
    if (scoreValue) {
      return {
        'aria-label': `${Math.round(scoreValue.avg)}% ${t_i18n('Coverage')}`,
      };
    }
    return undefined;
  };

  return (
    <MuiAccordion
      expanded={expanded}
      square
      disableGutters
      elevation={0}
      id={attackPattern.attack_pattern_id}
      key={attackPattern.attack_pattern_id}
      slotProps={{ transition: { unmountOnExit: true, ...(skipAnimation && { enter: false, exit: false }) } }}
      onMouseEnter={() => setIsHovered(true)}
      onMouseLeave={() => setIsHovered(false)}
      sx={{
        width: '100%',
        border,
        borderColor,
        backgroundColor: 'transparent',
        '&:before': {
          display: 'none',
        },
      }}
    >
      <AttackPatternsMatrixCellTooltip decoration={decoration}>
        <MuiAccordionSummary
          onClick={(e) => handleOpen(attackPattern, e)}
          {...a11yProps()}
          expandIcon={(
            <IconButton
              aria-label={expanded ? t_i18n('Collapse') : t_i18n('Expand')}
              onClick={(event) => {
                event.stopPropagation();
                setSkipAnimation(false);
                setExpanded(!expanded);
              }}
              aria-expanded={expanded}
            >
              <ArrowForwardIosSharpIcon sx={{
                fontSize: '0.9rem',
              }}
              />
            </IconButton>
          )}
          sx={{
            minHeight: 0,
            paddingLeft: 0,
            paddingRight: 1.25,
            backgroundColor,
            whiteSpace: 'wrap',
            flexDirection: 'row-reverse',
            '& .MuiAccordionSummary-expandIconWrapper.Mui-expanded': {
              transform: 'rotate(90deg)',
            },
            '.MuiAccordionSummary-content': { justifyContent: 'space-between', marginBlock: 1.25, alignItems: 'center' },
          }}
        >
          <Typography variant="body2" sx={{ fontSize: 10, color: labelColor }}>
            {config.formatLabel(attackPattern)}
          </Typography>

          {isCoverage && attackPattern.isCovered && (
            <Box sx={{ marginLeft: 'auto' }}>
              <SecurityCoverageScores
                coverage_information={coverage || null}
                variant="matrix"
              />
            </Box>
          )}

          {!isCoverage && attackPatternIdsToOverlap?.length !== undefined
            && (attackPattern.isCovered || isSubAttackPatternCovered(attackPattern as FilteredAttackPattern))
            && (
              <AttackPatternsMatrixShouldCoverIcon
                isOverlapping={attackPattern.isOverlapping || false}
              />
            )}
        </MuiAccordionSummary>
      </AttackPatternsMatrixCellTooltip>
      <AccordionDetails
        sx={{
          padding: `0 0 0 ${theme.spacing(2)}`,
          borderTop: isCoverage && attackPattern.isCovered ? styles.border : border,
        }}
      >
        {attackPattern.subAttackPatterns?.map((subAttackPattern: FilteredSubAttackPattern) => {
          return (
            <Box
              key={subAttackPattern.attack_pattern_id}
              data-depth={subAttackPattern.depth}
              sx={{ paddingLeft: theme.spacing(Math.max(0, subAttackPattern.depth - 1) * 2) }}
            >
              <AttackPatternsMatrixColumnsElement
                attackPattern={subAttackPattern}
                config={config}
                decoration={cellDecorations?.get(subAttackPattern.attack_pattern_id)}
                handleOpen={handleOpen}
                attackPatternIdsToOverlap={attackPatternIdsToOverlap}
                isSecurityPlatform={isSecurityPlatform}
                isCoverage={isCoverage}
                coverageMap={coverageMap}
                entityId={entityId}
              />
            </Box>
          );
        })}
      </AccordionDetails>
    </MuiAccordion>
  );
};

export default AccordionAttackPattern;
