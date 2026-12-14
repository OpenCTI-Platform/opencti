import React, { FC, useState } from 'react';
import { graphql, PreloadedQuery, useMutation, usePreloadedQuery } from 'react-relay';
import { createSearchParams, useNavigate } from 'react-router';
import { FormikHelpers } from 'formik/dist/types';
import { FileManagerExportMutation } from '@components/common/files/__generated__/FileManagerExportMutation.graphql';
import { StixCoreObjectFileExportQuery } from '@components/common/stix_core_objects/__generated__/StixCoreObjectFileExportQuery.graphql';
import StixCoreObjectFileExportForm, {
  ConnectorOption,
  FileOption,
  StixCoreObjectFileExportFormInputs,
  StixCoreObjectFileExportFormProps,
} from '@components/common/form/StixCoreObjectFileExportForm';
import type { FintelDesign } from '@components/common/form/FintelDesignField';
import {
  StixCoreObjectContentFilesUploadStixCoreObjectMutation,
  StixCoreObjectContentFilesUploadStixCoreObjectMutation$variables,
} from '@components/common/stix_core_objects/__generated__/StixCoreObjectContentFilesUploadStixCoreObjectMutation.graphql';
import { stixCoreObjectContentFilesUploadStixCoreObjectMutation } from '@components/common/stix_core_objects/StixCoreObjectContentFiles';
import StixCoreObjectAskAI from '@components/common/stix_core_objects/StixCoreObjectAskAI';
import { fileManagerExportMutation } from '../files/FileManager';
import useQueryLoading from '../../../../utils/hooks/useQueryLoading';
import { useFormatter } from '../../../../components/i18n';
import { APP_BASE_PATH, handleErrorInForm, MESSAGING$ } from '../../../../relay/environment';
import { resolveLink } from '../../../../utils/Entity';
import useApiMutation from '../../../../utils/hooks/useApiMutation';
import { htmlToPdf, htmlToPdfReport } from '../../../../utils/htmlToPdf/htmlToPdf';
import useFileFromTemplate from '../../../../utils/outcome_template/engine/useFileFromTemplate';
import { getMainRepresentative } from '../../../../utils/defaultRepresentatives';
import { insertOngoingExports } from '../../../../utils/store';
import useGranted, { KNOWLEDGE_KNGETEXPORT, KNOWLEDGE_KNUPLOAD } from '../../../../utils/hooks/useGranted';

export const BUILT_IN_HTML_TO_PDF = {
  value: 'builtInHtmlToPdf',
  connectorScope: ['application/pdf'],
};
export const BUILT_IN_FROM_TEMPLATE = {
  value: 'fromTemplate',
  connectorScope: ['text/html', 'application/pdf'],
};

const stixCoreObjectFileExportQuery = graphql`
  query StixCoreObjectFileExportQuery($id: String!) {
    stixCoreObject(id: $id) {
      id
      entity_type
      representative {
        main
      }
      objectMarking {
        id
        definition
        definition_type
        representative {
          main
        }
      }
      importFiles {
        edges {
          node {
            id
            name
            metaData {
              mimetype
              fintel_template_id
            }
            objectMarking {
              id
              definition
              definition_type
              representative {
                main
              }
            }
          }
        }
      }
      exportFiles {
        edges {
          node {
            id
            name
            metaData {
              mimetype
              fintel_template_id
            }
            objectMarking {
              id
              definition
              definition_type
              representative {
                main
              }
            }
          }
        }
      }
      ... on StixDomainObject {
        fintelTemplates {
          id
          name
          default
          includeCoverPageByDefault
          includeBackPageByDefault
        }
        filesFromTemplate(first: 500) {
          edges {
            node {
              id
              name
              metaData {
                mimetype
                fintel_template_id
              }
              objectMarking {
                id
                definition
                definition_type
                representative {
                  main
                }
              }
            }
          }
        }
      }
      ... on Report {
        content
      }
      ... on Case {
        content
      }
      ... on Grouping {
        content
      }
    }
    connectorsForExport {
      id
      name
      active
      connector_scope
      updated_at
    }
  }
`;

interface OpenComponentProps {
  onOpen: () => void;
  isExportPossible: boolean;
}

type StixCoreObjectFileExportComponentProps = {
  connectorsQueryRef: PreloadedQuery<StixCoreObjectFileExportQuery>;
  OpenFormComponent: FC<OpenComponentProps>;
  scoId: string;
  scoEntityType: string;
  scoName?: string;
  redirectToContentTab?: boolean;
  onClose?: () => void;
  onExportCompleted?: (fileName?: string, isDeleted?: boolean) => void;
} & Pick<StixCoreObjectFileExportFormProps, 'defaultValues'>;

const StixCoreObjectFileExportComponent = ({
  connectorsQueryRef,
  OpenFormComponent,
  scoId,
  scoEntityType,
  scoName,
  redirectToContentTab,
  defaultValues,
  onClose,
  onExportCompleted,
}: StixCoreObjectFileExportComponentProps) => {
  const navigate = useNavigate();
  const { t_i18n } = useFormatter();
  const [isOpen, setOpen] = useState(false);
  const [askAiOpen, setAskAiOpen] = useState(false);
  const handleOpenAskAi = () => {
    setAskAiOpen(true);
    setOpen(false);
  };
  const handleCloseAskAi = () => {
    setAskAiOpen(false);
  };
  const { buildFileFromTemplate } = useFileFromTemplate();
  const hasUploadAndExportCapabilities = useGranted([KNOWLEDGE_KNUPLOAD, KNOWLEDGE_KNGETEXPORT], true);

  const {
    connectorsForExport,
    stixCoreObject,
  } = usePreloadedQuery<StixCoreObjectFileExportQuery>(
    stixCoreObjectFileExportQuery,
    connectorsQueryRef,
  );

  // Keep only markdown and html files
  const files = [
    ...(stixCoreObject?.importFiles?.edges ?? []),
    ...(stixCoreObject?.exportFiles?.edges ?? []),
    ...(stixCoreObject?.filesFromTemplate?.edges ?? []),
  ];
  const fileOptions: FileOption[] = files.flatMap((e) => {
    if (!e.node || !['text/html', 'text/markdown'].includes(e.node.metaData?.mimetype ?? '')) {
      return [];
    }
    return {
      value: e.node.id,
      label: getMainRepresentative(e.node),
      fileName: e.node.name,
      fileMarkings: e.node.objectMarking.map((o) => ({
        id: o.id,
        name: getMainRepresentative(o),
      })),
      fintelTemplateId: e.node.metaData?.fintel_template_id ?? null,
    };
  });
  // Artificially add mappable content in possible exports
  fileOptions.push({
    value: 'mappableContent',
    label: t_i18n('Mappable main content'),
    fileName: 'mappableContent',
    fileMarkings: (stixCoreObject?.objectMarking ?? []).map((o) => ({
      id: o.id,
      name: getMainRepresentative(o),
    })),
  });

  const templateOptions = (stixCoreObject?.fintelTemplates ?? []).map((t) => ({
    value: t.id,
    label: t.name,
    isDefault: t.default ?? false,
    include_cover_page_by_default: t.includeCoverPageByDefault ?? true,
    include_back_page_by_default: t.includeBackPageByDefault ?? true,
  }));

  const defaultTemplate = templateOptions.find((t) => t.isDefault);

  // Keep only active connectors.
  const activeConnectors: ConnectorOption[] = (connectorsForExport ?? [])
    .flatMap((c) => (c?.active ? {
      value: c.id,
      label: c.name,
      connectorScope: c.connector_scope ?? [],
    } : []));
  // Add "built-in" connectors to the list if the user has the Export and the Upload capabilities
  if (hasUploadAndExportCapabilities) {
    if (fileOptions.length > 0) {
      activeConnectors.push({
        ...BUILT_IN_HTML_TO_PDF,
        label: t_i18n('HTML content files to PDF'),
      });
    }
    if (templateOptions.length > 0) {
      activeConnectors.push({
        ...BUILT_IN_FROM_TEMPLATE,
        label: t_i18n('Generate FINTEL from template'),
      });
    }
  }

  const close = () => {
    setOpen(false);
    onClose?.();
  };

  const [commitExport] = useApiMutation<FileManagerExportMutation>(
    fileManagerExportMutation,
  );
  const [commitUploadFile] = useApiMutation<StixCoreObjectContentFilesUploadStixCoreObjectMutation>(
    stixCoreObjectContentFilesUploadStixCoreObjectMutation,
  );
  const [commitUploadFintelFile] = useMutation<StixCoreObjectContentFilesUploadStixCoreObjectMutation>(
    stixCoreObjectContentFilesUploadStixCoreObjectMutation,
  );
  const buildFintelDesignOptions = (values: StixCoreObjectFileExportFormInputs): FintelDesign => ({
    file_id: values.fintelDesign?.value.file_id ?? null,
    gradiantFromColor: values.fintelDesign?.value.gradiantFromColor ?? null,
    gradiantToColor: values.fintelDesign?.value.gradiantToColor ?? null,
    textColor: values.fintelDesign?.value.textColor ?? null,
  });

  /**
   * Export using "built-in" connector.
   *
   * @param values Form filled values.
   * @param helpers Formik helpers to manage form.
   */
  const submitExportBuiltIn: typeof onSubmitExport = async (values, helpers) => {
    const isFintelPdf = values.connector?.value === BUILT_IN_HTML_TO_PDF.value && values.exportAsFintel;
    if ((!values.fileToExport && !values.template) || !values.exportFileName) {
      throw Error(t_i18n('Invalid form to export a template'));
    }
    const { setSubmitting, resetForm } = helpers;
    let htmlSaved = false;
    const commitUpload = isFintelPdf ? commitUploadFintelFile : commitUploadFile;
    const uploadFile = (
      variables: StixCoreObjectContentFilesUploadStixCoreObjectMutation$variables,
      completeExport = true,
    ) => new Promise<void>((resolve, reject) => {
      commitUpload({
        variables,
        onCompleted: (result, errors) => {
          if (isFintelPdf && (errors?.length || !result.stixCoreObjectEdit?.importPush)) {
            reject(new Error(t_i18n('Error trying to export the file')));
            return;
          }
          if (completeExport) {
            setSubmitting(false);
            if (result.stixCoreObjectEdit?.importPush) {
              onExportCompleted?.(result.stixCoreObjectEdit.importPush.id);
            }
            resetForm();
            close();
          }
          resolve();
        },
        onError: (error) => {
          if (isFintelPdf) {
            reject(error);
          } else {
            resetForm();
            close();
            resolve();
          }
        },
      });
    });

    try {
      // Guard callers that bypass Formik validation.
      if (isFintelPdf && !values.template) {
        throw Error(t_i18n('Invalid form to export a template'));
      }
      if (values.template !== null) {
        const templateId = values.template.value;
        const fileMarkings = values.fileMarkings.map(({ value }) => value);
        const maxContentMarkings = values.contentMaxMarkings.map(({ value }) => value);
        const templateContent = await buildFileFromTemplate(
          scoId,
          maxContentMarkings,
          templateId,
          undefined,
          { removeEmptySections: values.removeEmptySections },
        );

        if (values.format === 'text/html') {
          // Export fintel template into HTML file.
          const fileName = `${values.exportFileName}.html`;
          const blob = new Blob([templateContent], { type: 'text/html' });
          const file = new File([blob], fileName, { type: blob.type });
          await uploadFile({
            id: scoId,
            fileMarkings,
            fromTemplate: true,
            fintelTemplateId: templateId,
            file,
          });
        } else {
          if (isFintelPdf) {
            await uploadFile({
              id: scoId,
              fileMarkings,
              fromTemplate: true,
              fintelTemplateId: templateId,
              file: new File([templateContent], `${values.exportFileName}.html`, { type: 'text/html' }),
            }, false);
            htmlSaved = true;
          }
          const templateName = values.template.label;
          const fileName = `${values.exportFileName}.pdf`;
          const fileMarkingNames = values.fileMarkings.map(({ label }) => label);
          const PDF = await htmlToPdfReport(
            scoName ?? '',
            templateContent,
            templateName,
            fileMarkingNames,
            buildFintelDesignOptions(values),
            {
              includeCoverPage: values.includeCoverPage,
              includeBackPage: values.includeBackPage,
            },
          );
          const blob = await PDF.getBlob();
          await uploadFile({
            id: scoId,
            fileMarkings,
            file: new File([blob], fileName, { type: blob.type }),
            fromTemplate: true,
            fintelTemplateId: templateId,
          });
        }
      } else if (values.fileToExport !== null) {
        const fileMarkings = values.fileMarkings.map((m) => m.value);
        const fileMarkingNames = values.fileMarkings.map((m) => m.label);
        const fileId = values.fileToExport.value;
        let fileData: string;
        if (fileId === 'mappableContent') {
          fileData = stixCoreObject?.content ?? '';
        } else {
          const url = `${APP_BASE_PATH}/storage/view/${encodeURIComponent(fileId)}`;
          const fileResponse = await fetch(url);
          if (!fileResponse.ok) throw new Error(`Failed to fetch file content: ${fileResponse.status}`);
          fileData = await fileResponse.text();
        }
        const name = (fileId.split('/').pop() ?? '').split('.')[0];
        const fileName = `${values.exportFileName}.pdf`;
        const isFromTemplate = fileId.startsWith('fromTemplate');
        const PDF = isFromTemplate
          ? await htmlToPdfReport(
              scoName ?? '',
              fileData,
              name,
              fileMarkingNames,
              buildFintelDesignOptions(values),
              {
                includeCoverPage: values.includeCoverPage,
                includeBackPage: values.includeBackPage,
              },
            )
          : await htmlToPdf(fileId, fileData);
        const blob = await PDF.getBlob();
        await uploadFile({
          id: scoId,
          fileMarkings,
          file: new File([blob], fileName, { type: blob.type }),
          fromTemplate: isFromTemplate,
        });
      }
    } catch (e) {
      if (isFintelPdf) {
        setSubmitting(false);
        MESSAGING$.notifyError(htmlSaved
          ? t_i18n('The HTML file was saved, but the PDF export failed')
          : t_i18n('Error trying to export the file'));
        return;
      }
      MESSAGING$.notifyError(t_i18n('Error trying to export the file'));
      throw e;
    }
  };

  /**
   * Classic connector export.
   *
   * @param values Form filled values.
   * @param helpers Formik helpers to manage form.
   */
  const submitExportConnector: typeof onSubmitExport = async (values, helpers) => {
    if (!values.type) return;
    const { setSubmitting, setErrors, resetForm } = helpers;
    const contentMaxMarkings = values.contentMaxMarkings.map(({ value }) => value);
    const fileMarkings = values.fileMarkings.map(({ value }) => value);
    const input = {
      format: values.format,
      exportType: values.type,
      contentMaxMarkings,
      fileMarkings,
    };
    // Await the mutation so Formik keeps `isSubmitting` (and the Create loader) until it ends.
    await new Promise<void>((resolve) => commitExport({
      variables: { id: scoId, input },
      updater: (store) => insertOngoingExports(store, scoId, 'stixCoreObjectEdit', input),
      onError: (error) => {
        try {
          handleErrorInForm(error, setErrors);
        } catch {
          // Network failure: the error has no `res` to map onto the form fields.
          MESSAGING$.notifyError(t_i18n('Error trying to export the file'));
        } finally {
          setSubmitting(false);
          resolve();
        }
      },
      onCompleted: (exportData) => {
        try {
          resetForm();
          close();
          setSubmitting(false);
          const fileId = exportData.stixCoreObjectEdit?.exportAsk?.[0]?.id;
          const redirectTab = values.format === 'application/pdf' && redirectToContentTab ? 'content' : 'files';
          MESSAGING$.notifySuccess('Export successfully started');
          navigate({
            pathname: `${resolveLink(scoEntityType)}/${scoId}/${redirectTab}`,
            search: fileId ? `?${createSearchParams({ currentFileId: fileId })}` : '',
          });
        } finally {
          resolve();
        }
      },
    }));
  };

  const onSubmitExport = async (
    values: StixCoreObjectFileExportFormInputs,
    helpers: FormikHelpers<StixCoreObjectFileExportFormInputs>,
  ) => {
    const isBuiltInConnector = [
      BUILT_IN_FROM_TEMPLATE.value,
      BUILT_IN_HTML_TO_PDF.value,
    ].includes(values.connector?.value ?? '');
    if (isBuiltInConnector) {
      await submitExportBuiltIn(values, helpers);
    } else {
      await submitExportConnector(values, helpers);
    }
  };
  const isContainer = ['Report', 'Case-Incident', 'Case-Rfi'].includes(stixCoreObject?.entity_type ?? 'Unknown');

  return (
    <>
      <OpenFormComponent
        onOpen={() => setOpen(true)}
        isExportPossible={activeConnectors.length > 0}
      />
      {isOpen && (
        <StixCoreObjectFileExportForm
          connectors={activeConnectors}
          fileOptions={fileOptions}
          templates={templateOptions}
          defaultTemplate={defaultTemplate}
          defaultFileMarkings={(stixCoreObject?.objectMarking ?? []).map((o) => ({
            value: o.id,
            label: getMainRepresentative(o),
          }))}
          isOpen={isOpen}
          onSubmit={onSubmitExport}
          onClose={close}
          defaultValues={defaultValues}
          scoName={scoName}
          instanceType={stixCoreObject?.entity_type}
          handleOpenAskAi={handleOpenAskAi}
        />
      )}
      {stixCoreObject && isContainer && (
        <StixCoreObjectAskAI
          instanceId={stixCoreObject.id}
          instanceName={stixCoreObject.representative.main}
          instanceType={stixCoreObject.entity_type}
          type="container"
          optionsOpen={askAiOpen}
          handleCloseOptions={handleCloseAskAi}
        />
      )}
    </>
  );
};

export type StixCoreObjectFileExportProps = Omit<StixCoreObjectFileExportComponentProps, 'connectorsQueryRef'>;

const StixCoreObjectFileExport = (props: StixCoreObjectFileExportProps) => {
  const { OpenFormComponent, scoId } = props;
  const connectorsQueryRef = useQueryLoading<StixCoreObjectFileExportQuery>(
    stixCoreObjectFileExportQuery,
    { id: scoId },
  );
  return (
    <>
      {!connectorsQueryRef && (
        <OpenFormComponent onOpen={() => { }} isExportPossible={false} />
      )}
      {connectorsQueryRef && (
        <React.Suspense>
          <StixCoreObjectFileExportComponent
            connectorsQueryRef={connectorsQueryRef}
            {...props}
          />
        </React.Suspense>
      )}
    </>
  );
};

export default StixCoreObjectFileExport;
