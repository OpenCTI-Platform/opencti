import React, { FunctionComponent, useEffect, useState } from 'react';
import { graphql, PreloadedQuery, useFragment, usePreloadedQuery } from 'react-relay';
import { useNavigate, useParams } from 'react-router';
import { FintelDesignQuery } from '@components/settings/fintel_design/__generated__/FintelDesignQuery.graphql';
import Grid from '@mui/material/Grid';
import Button from '@common/button/Button';
import { useTheme } from '@mui/material/styles';
import { FintelDesign_fintelDesign$key } from '@components/settings/fintel_design/__generated__/FintelDesign_fintelDesign.graphql';
import FintelDesignForm from '@components/settings/fintel_design/FintelDesignForm';
import FintelDesignFormDrawer, { FintelDesignEditData } from '@components/settings/fintel_design/FintelDesignFormDrawer';
import { Stack } from '@mui/material';
import { useFormatter } from '../../../../components/i18n';
import type { Theme } from '../../../../components/Theme';
import PageContainer from '../../../../components/PageContainer';
import useQueryLoading from '../../../../utils/hooks/useQueryLoading';
import Loader, { LoaderVariant } from '../../../../components/Loader';
import Breadcrumbs from '../../../../components/Breadcrumbs';
import { htmlToPdfReport } from '../../../../utils/htmlToPdf/htmlToPdf';
import { MESSAGING$ } from '../../../../relay/environment';
import useFileFromTemplate from '../../../../utils/outcome_template/engine/useFileFromTemplate';
import PdfViewer from '../../../../components/PdfViewer';
import FintelDesignDeletion from './FintelDesignDeletion';
import useGranted, { KNOWLEDGE_KNUPDATE_KNDELETE } from '../../../../utils/hooks/useGranted';
import Card from '../../../../components/common/card/Card';
import TitleMainEntity from '../../../../components/common/typography/TitleMainEntity';
import FintelDesignPopover from './FintelDesignPopover';
import Tag from '../../../../components/common/tag/Tag';

const fintelDesignQuery = graphql`
  query FintelDesignQuery($id: String!) {
    fintelDesigns(orderBy: name, orderMode: asc) {
      edges {
        node {
          id
          name
          default
        }
      }
    }
    fintelDesign(id: $id) {
      ...FintelDesign_fintelDesign
      default
    }
  }
`;

const fintelDesignComponentFragment = graphql`
  fragment FintelDesign_fintelDesign on FintelDesign {
    id
    name
    description
    gradiantFromColor
    gradiantToColor
    textColor
    file_id
    default
  }
`;

interface FintelDesignComponentProps {
  queryRef: PreloadedQuery<FintelDesignQuery>;
}

const FintelDesignComponent: FunctionComponent<FintelDesignComponentProps> = ({
  queryRef,
}) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  const navigate = useNavigate();
  const canDelete = useGranted([KNOWLEDGE_KNUPDATE_KNDELETE]);
  const [openDelete, setOpenDelete] = useState(false);
  const [isEditing, setIsEditing] = useState(false);

  const [pdf, setPdf] = useState<File>();
  const { buildFileFromTemplate } = useFileFromTemplate();

  const handleOpenDelete = () => setOpenDelete(true);
  const handleCloseDelete = () => setOpenDelete(false);

  const queryResult = usePreloadedQuery(fintelDesignQuery, queryRef);
  const fintelDesign = useFragment<FintelDesign_fintelDesign$key>(
    fintelDesignComponentFragment,
    queryResult.fintelDesign,
  );
  if (!queryResult.fintelDesign || !fintelDesign) return null;

  const currentDefaultName = queryResult.fintelDesigns?.edges
    ?.map((edge) => edge?.node)
    .find((node) => node?.default && node.id !== fintelDesign.id)
    ?.name;

  const buildPreview = async () => {
    const template = {
      template_content: '',
      name: 'Preview',
      id: 'preview',
      fintel_template_widgets: [],
      instance_filters: null,
    };
    const htmlTemplate = await buildFileFromTemplate('', [], undefined, template);
    const PDF = await htmlToPdfReport('', htmlTemplate, 'Preview', [], fintelDesign);
    const blob = await PDF.getBlob();
    return new File([blob], 'Preview.pdf', { type: blob.type });
  };
  useEffect(() => {
    // A newer run supersedes this one: drop its result and its error.
    let superseded = false;
    buildPreview().then((file) => {
      if (!superseded) setPdf(file);
    }).catch(() => {
      if (superseded) return;
      setPdf(undefined);
      MESSAGING$.notifyError(t_i18n('Error trying to export the file'));
    });
    return () => {
      superseded = true;
    };
  }, [fintelDesign]);

  return (
    <>
      <PageContainer withRightMenu>
        <Breadcrumbs
          elements={[
            { label: t_i18n('Settings') },
            { label: t_i18n('Customization') },
            { label: t_i18n('Fintel design'), link: '/dashboard/settings/customization/fintel_designs' },
            { label: `${fintelDesign.name}`, current: true },
          ]}
        />
        <Stack
          direction="row"
          sx={{
            mb: 3,
            alignItems: 'center',
          }}
        >
          <Stack
            direction="row"
            spacing={1}
            sx={{
              alignItems: 'center',
              flex: 1,
              minWidth: 0,
              mr: 1,
            }}
          >
            <TitleMainEntity>
              {fintelDesign.name}
            </TitleMainEntity>
            {fintelDesign.default && (
              <Tag
                color={theme.palette.success.main}
                label={t_i18n('Default')}
              />
            )}
          </Stack>
          <Stack
            direction="row"
            spacing={1}
            sx={{
              alignItems: 'center',
            }}
          >
            <FintelDesignPopover
              fintelDesignId={fintelDesign.id}
              isDefault={!!fintelDesign.default}
              currentDefaultName={fintelDesign.default ? undefined : currentDefaultName}
              inline={false}
              onDelete={canDelete ? handleOpenDelete : undefined}
            />
            <Button disableElevation onClick={() => setIsEditing(true)}>
              {t_i18n('Update')}
            </Button>
          </Stack>
          <FintelDesignDeletion
            id={fintelDesign.id}
            isOpen={openDelete}
            handleClose={handleCloseDelete}
            onDeleteComplete={() => navigate('/dashboard/settings/customization/fintel_designs')}
          />
          <FintelDesignFormDrawer
            fintelDesign={{
              id: fintelDesign.id,
              name: fintelDesign.name,
              description: fintelDesign.description ?? null,
              default: !!fintelDesign.default,
            } satisfies FintelDesignEditData}
            isOpen={isEditing}
            onClose={() => setIsEditing(false)}
          />
        </Stack>
        <Grid
          container
          spacing={3}
        >
          <Grid size={{ xs: 4 }}>
            <Card title={t_i18n('Configuration')}>
              <FintelDesignForm
                fintelDesign={fintelDesign}
                onFileUploaded={buildPreview}
              />
            </Card>
          </Grid>
          <Grid size={{ xs: 8 }} sx={{ height: 'calc(100vh - 250px)' }}>
            <Card title={t_i18n('Preview')}>
              {pdf && (
                <PdfViewer pdf={pdf} />
              )}
            </Card>
          </Grid>
        </Grid>
      </PageContainer>
    </>
  );
};

const FintelDesign = () => {
  const { fintelDesignId }: { fintelDesignId?: string } = useParams();
  if (!fintelDesignId) return null;
  const queryRef = useQueryLoading<FintelDesignQuery>(
    fintelDesignQuery,
    { id: fintelDesignId },
  );
  return queryRef ? (
    <React.Suspense fallback={<Loader variant={LoaderVariant.container} />}>
      <FintelDesignComponent queryRef={queryRef} />
    </React.Suspense>
  ) : (
    <Loader variant={LoaderVariant.container} />
  );
};

export default FintelDesign;
