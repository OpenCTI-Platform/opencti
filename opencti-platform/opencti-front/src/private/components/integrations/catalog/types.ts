import { IngestionConnectorType } from '@components/integrations/catalog/utils/ingestionConnectorTypeMetadata';

type IngestionTypeMap = {
  string: string;
  integer: number;
  dict: object;
  array: string[];
  boolean: boolean;
};

export type IngestionTypedProperty<K extends keyof IngestionTypeMap = keyof IngestionTypeMap> = {
  type: K;
  default: IngestionTypeMap[K];
  description: string;
  format?: string;
};

export interface IngestionConnectorCompatibility {
  is_compatible: boolean;
  latest_compatible_version: string | null;
  // Set only when no version is compatible: the platform version to upgrade to
  minimum_platform_version: string | null;
  // Set only when no version is compatible because the platform is newer than all of them
  maximum_platform_version: string | null;
}

export interface IngestionConnector {
  title: string;
  slug: string;
  description: string;
  short_description: string;
  logo: string;
  use_cases: string[];
  // Optional: older catalog manifests do not carry these metadata fields.
  solution_categories?: string[] | null;
  license_type?: string | null;
  verified: boolean;
  last_verified_date: string;
  playbook_supported: boolean;
  max_confidence_level: number;
  support_version: string;
  subscription_link: string;
  source_code: string;
  manager_supported: boolean;
  // Optional: only the connectors that declare it in their manifest carry it
  error_observability?: boolean | null;
  container_version: string;
  versions?: Array<{
    version: string;
    support_version?: string | null;
    min_version?: string | null;
    max_version?: string | null;
  }> | null;
  compatibility?: IngestionConnectorCompatibility | null;
  container_image: string;
  container_type: IngestionConnectorType;
  config_schema: {
    $schema: string;
    $id: string;
    type: string;
    properties: {
      [key: string]: IngestionTypedProperty;
    };
    required: string[];
    additionalProperties: boolean;
  };
}
