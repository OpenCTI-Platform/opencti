/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import useAuth from './useAuth';

// The Enterprise Edition is granted by the Filigran license of XTM One, not by a license held by this platform.
export const isEnterpriseEditionFromXtmOne = (enterpriseEdition?: { license_source?: string | null } | null) => {
  return enterpriseEdition?.license_source === 'XTM_ONE_LICENSE';
};

// The Enterprise Edition is granted by a Filigran license pasted in this platform's settings.
export const isEnterpriseEditionFromFiligranLicense = (enterpriseEdition?: { license_source?: string | null } | null) => {
  return enterpriseEdition?.license_source === 'FILIGRAN_LICENSE';
};

const useEnterpriseEdition = (): boolean => {
  const { settings } = useAuth();
  return settings.platform_enterprise_edition?.license_validated;
};

export default useEnterpriseEdition;
