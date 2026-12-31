import React, { FunctionComponent } from 'react';
import { graphql, useFragment } from 'react-relay';
import Grid from '@mui/material/Grid';
import CustomFieldValuesDisplay from '@components/common/custom_fields/CustomFieldValuesDisplay';
import Tooltip from '@mui/material/Tooltip';
import { ToolDetails_tool$key } from '@components/arsenal/tools/__generated__/ToolDetails_tool.graphql';
import ExpandableMarkdown from '../../../../components/ExpandableMarkdown';
import StixCoreObjectKillChainPhasesView from '../../common/stix_core_objects/StixCoreObjectKillChainPhasesView';
import { truncate } from '../../../../utils/String';
import FieldOrEmpty from '../../../../components/FieldOrEmpty';
import { useFormatter } from '../../../../components/i18n';
import Card from '../../../../components/common/card/Card';
import Label from '../../../../components/common/label/Label';
import ItemOpenVocabList from '../../../../components/ItemOpenVocabList';

const ToolDetailsFragment = graphql`
 fragment ToolDetails_tool on Tool {
   id
   entity_type
   customFieldValues {
     ...CustomFieldValuesDisplay_values @relay(mask: false)
   }
   description
   tool_version
   tool_types
   killChainPhases {
     id
     entity_type
     kill_chain_name
     phase_name
     x_opencti_order
   }
 }
`;

interface ToolDetailsProps {
  tools: ToolDetails_tool$key;
}

const ToolDetails: FunctionComponent<ToolDetailsProps> = ({ tools }) => {
  const { t_i18n } = useFormatter();
  const tool = useFragment(
    ToolDetailsFragment,
    tools,
  );
  return (
    <div style={{ height: '100%' }}>
      <Card title={t_i18n('Details')}>
        <Grid container={true} spacing={3}>
          <Grid size={12}>
            <Label>
              {t_i18n('Description')}
            </Label>
            <ExpandableMarkdown source={tool.description} limit={400} />
          </Grid>
          <Grid size={6}>
            <Label>
              {t_i18n('Tool version')}
            </Label>
            <FieldOrEmpty source={tool.tool_version}>
              <Tooltip title={tool.tool_version}>
                <span>{truncate(tool.tool_version, 20)}</span>
              </Tooltip>
            </FieldOrEmpty>
          </Grid>
          <Grid size={6}>
            <Label>
              {t_i18n('Tool types')}
            </Label>
            <ItemOpenVocabList type="tool_types_ov" values={tool.tool_types} />
            <StixCoreObjectKillChainPhasesView killChainPhases={tool.killChainPhases ?? []} />
          </Grid>
          <CustomFieldValuesDisplay entityType={tool.entity_type} values={tool.customFieldValues ?? []} />
        </Grid>
      </Card>
    </div>
  );
};

export default ToolDetails;
