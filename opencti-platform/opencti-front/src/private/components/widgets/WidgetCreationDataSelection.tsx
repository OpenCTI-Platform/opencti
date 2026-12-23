import { AddOutlined } from '@mui/icons-material';
import WidgetFilters from '@components/widgets/WidgetFilters';
import Button from '@common/button/Button';
import React, { useState } from 'react';
import { v4 as uuidv4 } from 'uuid';
import { Box, Stack } from '@mui/material';
import { emptyFilterGroup } from '../../../utils/filters/filtersUtils';
import { useFormatter } from '../../../components/i18n';
import type { WidgetPerspective } from '../../../utils/widget/widget';
import { getCurrentCategory, getCurrentDataSelectionLimit, isWidgetUsingRelationsAggregation } from '../../../utils/widget/widgetUtils';
import { useWidgetBreakdownState, useWidgetConfigContext } from './WidgetConfigContext';
import Alert from '../../../components/Alert';
import { Alert as FdsAlert, Icon, IconButton as FdsIconButton, Input, Text, Tooltip, TooltipContent } from '@filigran/design-system';
import TooltipTrigger from '../../../components/common/tooltip/TooltipTrigger';

type StepContainerProps = {
  perspective?: WidgetPerspective | null;
  children: React.ReactNode;
  id: string;
};

const StepContainer = ({ perspective, children, id }: StepContainerProps) => {
  let borderColorKey: 'primary' | 'secondary' = 'secondary';

  if (perspective === 'relationships') {
    borderColorKey = 'primary';
  } else if (perspective === 'audits') {
    borderColorKey = 'secondary';
  }

  return (
    <Box
      data-testid={id}
      sx={{
        position: 'relative',
        width: '100%',
        mb: 2,
        p: 2,
        verticalAlign: 'middle',
        border: (theme) => `1px solid ${theme.palette[borderColorKey].main}`,
        borderRadius: 1,
      }}
    >
      {children}
    </Box>
  );
};

const WidgetCreationDataSelection = () => {
  const { t_i18n } = useFormatter();
  const { config, setStep, setDataSelection, setDataSelectionWithIndex } = useWidgetConfigContext();
  const breakdown = useWidgetBreakdownState();
  const { type, dataSelection, perspective } = config.widget;

  const [itemIds, setItemIds] = useState<string[]>(() => dataSelection.map(() => uuidv4()));

  const isDataSelectionFiltersValid = () => {
    return dataSelection.length > 0;
  };

  const handleRemoveDataSelection = (i: number) => {
    const newDataSelection = Array.from(dataSelection);
    newDataSelection.splice(i, 1);

    const newItemIds = Array.from(itemIds);
    newItemIds.splice(i, 1);

    setDataSelection(newDataSelection);
    setItemIds(newItemIds);
  };

  const handleChangeDataValidationLabel = (i: number, value: string) => {
    const newDataSelection = dataSelection.map((data, n) => {
      if (n === i) {
        return { ...data, label: value };
      }
      return data;
    });
    setDataSelection(newDataSelection);
  };

  const handleAddDataSelection = (subPerspective: WidgetPerspective) => {
    setDataSelection([
      ...dataSelection,
      {
        label: '',
        attribute: 'entity_type',
        date_attribute: 'created_at',
        perspective: subPerspective,
        filters: emptyFilterGroup,
        dynamicFrom: emptyFilterGroup,
        dynamicTo: emptyFilterGroup,
      },
    ]);

    const newId = uuidv4();
    setItemIds([...itemIds, newId]);
  };

  const showRelationCountWarning = type && isWidgetUsingRelationsAggregation(type);

  // A widget that only allows a single data selection should not display
  // the "add" buttons at all, as they would be permanently disabled and
  // never clickable (e.g. the Number widget). See issue #16360.
  const canAddDataSelection = getCurrentDataSelectionLimit(type) > 1;
  // A breakdown generates its series from a single dataset. Only a field the widget keeps locks it: one the
  // filters no longer offer is dropped on submit, once the saved filter and the fields of the dataset are read
  const isBreakdownActive = !!breakdown.field;
  // Said before a breakdown is chosen, once the fields of the dataset are known. Still said while the fields of the
  // next dataset are read, when it was for the previous one: it does not blink at each change of the type filter.
  const [wasBreakdownOffered, setWasBreakdownOffered] = useState(false);
  const isBreakdownOffered = breakdown.editorState === 'editable'
    && !breakdown.field
    && (breakdown.resolution === 'loading' ? wasBreakdownOffered : breakdown.resolution === 'resolved' && breakdown.fieldOptions.length > 0);
  if (isBreakdownOffered !== wasBreakdownOffered) {
    setWasBreakdownOffered(isBreakdownOffered);
  }
  const lockedByBreakdown = (button: React.ReactElement) => (isBreakdownActive ? (
    <Tooltip>
      <TooltipTrigger asChild>
        {/* FDS-WORKAROUND #68: a disabled library IconButton or Button cannot trigger its own tooltip,
            so this span takes the hover and focus — see fds-migration/LIBRARY-FEEDBACK.md #68 */}
        {/* eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex */}
        <span style={{ display: 'flex', flex: 1 }} tabIndex={0}>{button}</span>
      </TooltipTrigger>
      <TooltipContent>{t_i18n('A breakdown uses a single dataset.')}</TooltipContent>
    </Tooltip>
  ) : button);
  const isAddRelationshipsDisabled = isBreakdownActive || getCurrentDataSelectionLimit(type) === dataSelection.length;
  const relationshipsAddButtons = (
    <Stack direction="row">
      <Button
        disabled={isAddRelationshipsDisabled}
        startIcon={<AddOutlined />}
        onClick={() => handleAddDataSelection('relationships')}
        style={{
          width: '100%',
          flex: 1,
          marginRight: 20,
        }}
      >
        {t_i18n('Relationships')}
      </Button>
      <Button
        disabled={isAddRelationshipsDisabled}
        color="secondary"
        startIcon={<AddOutlined />}
        onClick={() => handleAddDataSelection('entities')}
        style={{
          width: '100%',
          flex: 1,
        }}
      >
        {t_i18n('Entities')}
      </Button>
    </Stack>
  );

  return (
    <div style={{ marginTop: 20 }}>
      {
        dataSelection.map((item, i) => {
          return (
            <StepContainer
              id={`widget-selection-${i}`}
              key={itemIds[i]}
              perspective={item.perspective}
            >
              <FdsIconButton
                disabled={dataSelection.length === 1}
                aria-label={t_i18n('Delete')}
                icon={<Icon name="x" size={16} />}
                variant="default"
                priority="tertiary"
                size="sm"
                className="absolute top-2 right-2"
                onClick={() => handleRemoveDataSelection(i)}
              />

              <Input
                label={`${t_i18n('Label')} (${dataSelection[i].perspective})`}
                value={dataSelection[i].label ?? ''}
                onChange={(event) => handleChangeDataValidationLabel(i, event.target.value)}
                infoTooltip={perspective === 'relationships' ? (
                  <Tooltip>
                    <TooltipTrigger asChild>
                      <FdsIconButton
                        icon={<Icon name="info" size={16} className="text-feedback-info-primary" />}
                        aria-label={t_i18n('More information')}
                        variant="default"
                        priority="tertiary"
                        size="sm"
                      />
                    </TooltipTrigger>
                    <TooltipContent>
                      <Text variant="content-compact-bold" as="strong">{t_i18n('Filter configuration:')}</Text>
                      <ol style={{ margin: '4px 0', paddingLeft: 16 }}>
                        <li>{t_i18n('The source filter and the target filter each search for matching entities. Each filter can return up to 5,000 entities.')}</li>
                        <li>{t_i18n('The relationship filter is applied only to the entities found in the first stage. If you do not set a source filter or a target filter, the relationship filter applies to all data in the platform.')}</li>
                      </ol>
                      <div style={{ marginTop: 8 }}>
                        <Text variant="content-compact-bold" as="strong">{t_i18n('Warning:')}</Text>
                        <br />
                        {t_i18n('If a filter matches more than 5,000 entities, some results for that filter may be missing.')}
                      </div>
                      <div style={{ marginTop: 8 }}>
                        <Text variant="content-compact-bold" as="strong">{t_i18n('Tip:')}</Text>
                        <br />
                        {t_i18n('Add more filter criteria to reduce the number of matches.')}
                      </div>
                    </TooltipContent>
                  </Tooltip>
                ) : undefined}
              />

              <WidgetFilters
                dataSelection={dataSelection[i]}
                setDataSelection={(data) => setDataSelectionWithIndex(data, i)}
                perspective={dataSelection[i].perspective ?? perspective}
                type={type}
              />
            </StepContainer>
          );
        })
      }

      {isBreakdownOffered && (
        <FdsAlert
          severity="info"
          title={t_i18n('You can break this dataset down into one series per field value in the Parameters step.')}
          style={{ marginTop: 20, marginBottom: 20 }}
        />
      )}

      {perspective === 'entities' && canAddDataSelection && (
        // The same blue button as the other perspectives, so that its disabled state shows too
        <Stack direction="row">
          {lockedByBreakdown(
            <Button
              disabled={isBreakdownActive || getCurrentDataSelectionLimit(type) === dataSelection.length}
              aria-label={t_i18n('Add')}
              color="secondary"
              startIcon={<AddOutlined />}
              onClick={() => handleAddDataSelection('entities')}
              style={{
                width: '100%',
                flex: 1,
              }}
            />,
          )}
        </Stack>
      )}

      {perspective === 'relationships' && canAddDataSelection && (isBreakdownActive ? (
        <Tooltip>
          <TooltipTrigger asChild>
            {/* FDS-WORKAROUND #68: a disabled library Button cannot trigger its own tooltip, so this div takes the hover and focus — see fds-migration/LIBRARY-FEEDBACK.md #68 */}
            {/* eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex */}
            <div tabIndex={0}>{relationshipsAddButtons}</div>
          </TooltipTrigger>
          <TooltipContent>{t_i18n('A breakdown uses a single dataset.')}</TooltipContent>
        </Tooltip>
      ) : relationshipsAddButtons)}

      {perspective === 'audits' && canAddDataSelection && (
        <Stack direction="row">
          {lockedByBreakdown(
            <Button
              disabled={
                isBreakdownActive
                || getCurrentDataSelectionLimit(type) === dataSelection.length
                || getCurrentCategory(type) === 'distribution'
              }
              aria-label={t_i18n('Add')}
              color="secondary"
              startIcon={<AddOutlined />}
              onClick={() => handleAddDataSelection('audits')}
              style={{
                width: '100%',
                flex: 1,
              }}
            />,
          )}
        </Stack>
      )}

      <div style={{ marginTop: 20, textAlign: 'center' }}>
        <Button
          disabled={!isDataSelectionFiltersValid()}
          color="primary"
          style={{
            marginTop: 20,
            textAlign: 'center',
          }}
          onClick={() => setStep(3)}
        >
          {t_i18n('Validate filters')}
        </Button>
      </div>

      {showRelationCountWarning && (
        <Alert
          content={t_i18n(
            'The amount of results can differ based on the data/relationships, as each occurrence of an inferred relation is counted for this widget.',
          )}
          severity="warning"
          style={{
            marginTop: 20,
          }}
        />
      )}
    </div>
  );
};

export default WidgetCreationDataSelection;
