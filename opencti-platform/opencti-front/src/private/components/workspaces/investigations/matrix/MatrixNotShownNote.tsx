import React from 'react';
import { Text, Tooltip, TooltipContent } from '@filigran/design-system';
import TooltipTrigger from '../../../../../components/common/tooltip/TooltipTrigger';
import { formatNameList } from '@components/techniques/attack_patterns/attack_patterns_matrix/attackPatternsMatrixCellDecoration';
import { useFormatter } from '../../../../../components/i18n';
import { formatAttackPatternLabel, type InvestigationAttackPattern } from './investigationMatrixUtils';

const MAX_LISTED_NAMES = 10;
// The count the note keeps room for: up to it, a filter changing the count moves nothing after the note.
const RESERVED_COUNT = 999;
// Both texts in one grid cell: the cell is as wide as the wider one.
const STACKED: React.CSSProperties = { gridArea: '1 / 1' };

interface MatrixNotShownNoteProps {
  outsideKillChain: InvestigationAttackPattern[];
  /** Hidden by the filters and inside the kill chain: one outside it is counted there only. */
  hiddenByFilters: number;
}

/** How many attack patterns of the investigation the matrix leaves out, and why on hover. */
const MatrixNotShownNote = ({ outsideKillChain, hiddenByFilters }: MatrixNotShownNoteProps) => {
  const { t_i18n } = useFormatter();
  const outside = outsideKillChain.length;
  const notShownLabel = (count: number) => t_i18n(
    '{count, plural, one {# attack pattern not shown} other {# attack patterns not shown}}',
    { values: { count } },
  );
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        {/* Focusable, so the list of what is left out can be read from the keyboard too. */}
        <Text variant="content-compact" tabIndex={0} style={{ display: 'inline-grid', whiteSpace: 'nowrap', fontVariantNumeric: 'tabular-nums' }}>
          <span style={STACKED}>{notShownLabel(outside + hiddenByFilters)}</span>
          {/* Sized in the language shown, which a fixed width could not be. */}
          <span aria-hidden="true" style={{ ...STACKED, visibility: 'hidden' }}>{notShownLabel(RESERVED_COUNT)}</span>
        </Text>
      </TooltipTrigger>
      <TooltipContent side="top">
        {outside > 0 && (
          <>
            {t_i18n('Outside the selected kill chain ({count})', { values: { count: outside } })}
            <br />
            {formatNameList(outsideKillChain.map(formatAttackPatternLabel), MAX_LISTED_NAMES, t_i18n)}
          </>
        )}
        {outside > 0 && hiddenByFilters > 0 && <br />}
        {/* A count only: the filters can hide many attack patterns, and clearing them shows which. */}
        {hiddenByFilters > 0 && t_i18n('Hidden by filters ({count})', { values: { count: hiddenByFilters } })}
      </TooltipContent>
    </Tooltip>
  );
};

export default MatrixNotShownNote;
