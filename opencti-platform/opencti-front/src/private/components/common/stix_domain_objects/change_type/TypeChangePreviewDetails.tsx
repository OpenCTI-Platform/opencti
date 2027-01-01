import React from 'react';
import { Accordion, AccordionContent, AccordionItem, AccordionTrigger, Alert, Chip, type ChipSeverity, Text } from '@filigran/design-system';
import Table from '@mui/material/Table';
import TableBody from '@mui/material/TableBody';
import TableCell from '@mui/material/TableCell';
import TableHead from '@mui/material/TableHead';
import TableRow from '@mui/material/TableRow';
import { useFormatter } from '../../../../../components/i18n';
import {
  contentSummary,
  relationGroupAfter,
  relationGroupBefore,
  type TypeChangeFieldStatus,
  type TypeChangePreviewContentData,
  type TypeChangePreviewRelationGroupData,
  type TypeChangeRelationAction,
} from './typeChangePreviewUtils';

// The detail of a change of type or of a merge of two entities of different types (opencti#3571): fields, relations and
// other content, as the preview computes them. Shared by the Change type drawer and the merge review.

export interface TypeChangePreviewFieldRow {
  readonly name: string;
  readonly label: string;
  readonly kind: 'attribute' | 'custom' | 'ref' | '%future added value';
  readonly status: TypeChangeFieldStatus;
  readonly value: string | null | undefined;
  readonly sourceValue: string | null | undefined;
  readonly survivorValue: string | null | undefined;
}

export interface TypeChangePreviewDetailsData {
  readonly sourceType: string;
  readonly targetType: string;
  readonly hasHiddenContent: boolean;
  readonly fields: ReadonlyArray<TypeChangePreviewFieldRow>;
  readonly relationGroups: ReadonlyArray<TypeChangePreviewRelationGroupData>;
  readonly content: ReadonlyArray<TypeChangePreviewContentData>;
}

const fieldStatus: Record<string, { label: string; severity: ChipSeverity }> = {
  kept: { label: 'Kept', severity: 'neutral' },
  merged: { label: 'Merged', severity: 'info' },
  note: { label: 'To note', severity: 'medium' },
  // The workflow status of a change of type: the first one of the new type's workflow
  reset: { label: 'Started over', severity: 'info' },
};

const relationStatus: Record<string, { label: string; severity: ChipSeverity }> = {
  kept: { label: 'Kept', severity: 'neutral' },
  changed: { label: 'Changed', severity: 'info' },
  related_to: { label: 'Related to', severity: 'medium' },
  removed: { label: 'Removed', severity: 'critical' },
};

const StatusChip = ({ status, map }: { status: TypeChangeFieldStatus | TypeChangeRelationAction; map: typeof fieldStatus }) => {
  const { t_i18n } = useFormatter();
  const definition = map[status];
  if (!definition) return null;
  return <Chip size="sm" severity={definition.severity} label={t_i18n(definition.label)} />;
};

const cellValue = (value: string | null | undefined, missing: string) => (
  value ? <span>{value}</span> : <span style={{ opacity: 0.6 }}>{missing}</span>
);

const changeTypeFieldValue = (field: TypeChangePreviewFieldRow) => {
  if (field.status === 'note') return cellValue(field.sourceValue, '-');
  if (field.status === 'reset' && field.sourceValue) {
    return <span>{`${field.sourceValue} → ${field.value ?? '-'}`}</span>;
  }
  return cellValue(field.value, '-');
};

interface TypeChangePreviewDetailsProps {
  preview: TypeChangePreviewDetailsData;
  // A merge shows the survivor's and the absorbed entity's values side by side; a change of type shows one value
  mode: 'changeType' | 'merge';
  relationsAction?: React.ReactNode;
}

const TypeChangePreviewDetails = ({ preview, mode, relationsAction }: TypeChangePreviewDetailsProps) => {
  const { t_i18n } = useFormatter();
  const sourceLabel = t_i18n(`entity_${preview.sourceType}`);
  const targetLabel = t_i18n(`entity_${preview.targetType}`);
  const hasNote = preview.fields.some((field) => field.status === 'note');
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <Accordion type="multiple" defaultValue={['fields', 'relations', 'content']}>
        <AccordionItem value="fields">
          <AccordionTrigger as="h3">{t_i18n('Fields')}</AccordionTrigger>
          <AccordionContent>
            <Table size="small" aria-label={t_i18n('Fields')}>
              <TableHead>
                <TableRow>
                  <TableCell>{t_i18n('Field')}</TableCell>
                  {mode === 'merge' ? (
                    <>
                      <TableCell>{t_i18n('{type} (kept)', { values: { type: targetLabel } })}</TableCell>
                      <TableCell>{t_i18n('{type} (absorbed)', { values: { type: sourceLabel } })}</TableCell>
                    </>
                  ) : (
                    <TableCell>{t_i18n('Value')}</TableCell>
                  )}
                  <TableCell>{t_i18n('Result')}</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {preview.fields.map((field) => (
                  <TableRow key={`${field.kind}-${field.name}`}>
                    <TableCell>
                      {t_i18n(field.label)}
                      {field.kind === 'custom' && <> <Chip size="sm" label={t_i18n('Custom')} /></>}
                    </TableCell>
                    {mode === 'merge' ? (
                      <>
                        <TableCell>{cellValue(field.survivorValue, field.status === 'note' ? t_i18n('Does not exist on this type') : '-')}</TableCell>
                        <TableCell>{cellValue(field.sourceValue, '-')}</TableCell>
                      </>
                    ) : (
                      <TableCell>{changeTypeFieldValue(field)}</TableCell>
                    )}
                    <TableCell><StatusChip status={field.status} map={fieldStatus} /></TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </AccordionContent>
        </AccordionItem>
        <AccordionItem value="relations">
          <AccordionTrigger as="h3">{t_i18n('Relations')}</AccordionTrigger>
          <AccordionContent>
            {preview.relationGroups.length === 0 ? (
              <Text variant="content-compact">{t_i18n('No relations')}</Text>
            ) : (
              <Table size="small" aria-label={t_i18n('Relations')}>
                <TableHead>
                  <TableRow>
                    <TableCell>{t_i18n('On the {type} today', { values: { type: sourceLabel } })}</TableCell>
                    <TableCell>{t_i18n('On the {type} after the change', { values: { type: targetLabel } })}</TableCell>
                    <TableCell align="right">{t_i18n('Count')}</TableCell>
                    <TableCell>{t_i18n('Result')}</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {preview.relationGroups.map((group) => (
                    <TableRow key={`${group.action}-${group.relationshipType}-${group.side}-${group.otherType}`}>
                      <TableCell>{relationGroupBefore(group, t_i18n)}</TableCell>
                      <TableCell>
                        {relationGroupAfter(group, t_i18n)}
                        {group.combined > 0 && (
                          <span style={{ opacity: 0.6 }}>{` (${t_i18n('{count} combined with an identical relation', { values: { count: group.combined } })})`}</span>
                        )}
                      </TableCell>
                      <TableCell align="right">{group.count}</TableCell>
                      <TableCell><StatusChip status={group.action} map={relationStatus} /></TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
            {relationsAction}
          </AccordionContent>
        </AccordionItem>
        <AccordionItem value="content">
          <AccordionTrigger as="h3">{t_i18n('Other content moving to the {type}', { values: { type: targetLabel } })}</AccordionTrigger>
          <AccordionContent>
            <Text variant="content-compact">{contentSummary(preview.content, t_i18n)}</Text>
          </AccordionContent>
        </AccordionItem>
      </Accordion>
      {preview.hasHiddenContent && (
        <Alert
          severity="info"
          title={t_i18n('Some content you can\'t see will also move')}
          description={t_i18n('Only what you can see is listed above.')}
        />
      )}
      <Alert
        severity="warning"
        title={t_i18n('This can\'t be undone.')}
        description={hasNote
          ? t_i18n('Values that don\'t fit the {target} are saved in a note with the {source}\'s markings and author.', { values: { target: targetLabel, source: sourceLabel } })
          : undefined}
      />
    </div>
  );
};

export default TypeChangePreviewDetails;
