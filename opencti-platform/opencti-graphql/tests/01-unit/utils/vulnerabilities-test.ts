import { describe, expect, it } from 'vitest';
import {
  generateVulnerabilitiesUpdates,
  getCodeValue,
  getCvssCriticity,
  getFullValue,
  isValidCvssVector,
  parseCvssVector,
  updateCvssVector,
} from '../../../src/utils/vulnerabilities';

// Mock the cvssMappings to test getCodeValue
const mockCvss2Config = {
  fullToCode: {
    AV: { Network: 'N', 'Adjacent Network': 'A', Local: 'L' },
    AC: { High: 'H', Medium: 'M', Low: 'L' },
    AU: { None: 'N', Single: 'S', Multiple: 'M' },
  },
  codeToFull: {
    AV: { N: 'Network', A: 'Adjacent Network', L: 'Local' },
    AC: { H: 'High', M: 'Medium', L: 'Low' },
    AU: { N: 'None', S: 'Single', M: 'Multiple' },
  },
};

const mockCvss3Config = {
  fullToCode: {
    AV: { Network: 'N', Adjacent: 'A', Local: 'L', Physical: 'P' },
    AC: { Low: 'L', High: 'H' },
    PR: { None: 'N', Low: 'L', High: 'H' },
    A: { None: 'N', Low: 'L', High: 'H' },
    E: { 'Not Defined': 'X', Unproven: 'U', 'Proof-of-Concept': 'P', Functional: 'F', High: 'H' },
  },
  codeToFull: {
    AV: { N: 'Network', A: 'Adjacent', L: 'Local', P: 'Physical' },
    AC: { L: 'Low', H: 'High' },
    PR: { N: 'None', L: 'Low', H: 'High' },
  },
};

const mockCvss4Config = {
  fullToCode: {
    AV: { Network: 'N', Adjacent: 'A', Local: 'L', Physical: 'P' },
    AC: { Low: 'L', High: 'H' },
    AT: { None: 'N', Present: 'P' },
  },
  codeToFull: {
    AV: { N: 'Network', A: 'Adjacent', L: 'Local', P: 'Physical' },
    AC: { L: 'Low', H: 'High' },
    AT: { N: 'None', P: 'Present' },
  },
};

describe('Vulnerabilities Utils', () => {
  describe('getCodeValue', () => {
    describe('CVSS2', () => {
      it('should return code for exact full label match', () => {
        const result = getCodeValue('AV', 'Network', mockCvss2Config as any);
        expect(result).toBe('N');
      });

      it('should return code for case-insensitive full label match', () => {
        const result = getCodeValue('AV', 'network', mockCvss2Config as any);
        expect(result).toBe('N');
      });

      it('should return code when input is already a code', () => {
        const result = getCodeValue('AV', 'N', mockCvss2Config as any);
        expect(result).toBe('N');
      });

      it('should return code for lowercase code input', () => {
        const result = getCodeValue('AV', 'n', mockCvss2Config as any);
        expect(result).toBe('N');
      });

      it('should handle Adjacent Network variations for CVSS2', () => {
        expect(getCodeValue('AV', 'Adjacent Network', mockCvss2Config as any)).toBe('A');
        expect(getCodeValue('AV', 'ADJACENT_NETWORK', mockCvss2Config as any)).toBe('A');
        expect(getCodeValue('AV', 'ADJACENT-NETWORK', mockCvss2Config as any)).toBe('A');
        expect(getCodeValue('AV', 'adjacent network', mockCvss2Config as any)).toBe('A');
        expect(getCodeValue('AV', 'adjacent_network', mockCvss2Config as any)).toBe('A');
        expect(getCodeValue('AV', 'adjacent-network', mockCvss2Config as any)).toBe('A');
        expect(getCodeValue('AV', 'adjacentnetwork', mockCvss2Config as any)).toBe('A');
        expect(getCodeValue('AV', 'ADJACENTNETWORK', mockCvss2Config as any)).toBe('A');
      });

      it('should not affect other metrics', () => {
        const result = getCodeValue('AC', 'High', mockCvss2Config as any);
        expect(result).toBe('H');
      });

      it('should throw a functional error if the value is not found', () => {
        expect(() => getCodeValue('AV', 'Unknown', mockCvss2Config as any))
          .toThrow('Unknown CVSS component value Unknown for component AV');
      });

      it('should return original value if metric not in config', () => {
        const result = getCodeValue('XX', 'Test', mockCvss2Config as any);
        expect(result).toBe('Test');
      });
    });

    describe('CVSS3', () => {
      it('should handle Adjacent Network variations for CVSS3', () => {
        expect(getCodeValue('AV', 'Adjacent', mockCvss3Config as any)).toBe('A');
        expect(getCodeValue('AV', 'ADJACENT_NETWORK', mockCvss3Config as any)).toBe('A');
        expect(getCodeValue('AV', 'ADJACENT-NETWORK', mockCvss3Config as any)).toBe('A');
        expect(getCodeValue('AV', 'adjacent network', mockCvss3Config as any)).toBe('A');
        expect(getCodeValue('AV', 'adjacent_network', mockCvss3Config as any)).toBe('A');
        expect(getCodeValue('AV', 'adjacent-network', mockCvss3Config as any)).toBe('A');
        expect(getCodeValue('AV', 'adjacentnetwork', mockCvss3Config as any)).toBe('A');
      });

      it('should handle other CVSS3 specific values', () => {
        expect(getCodeValue('AV', 'Physical', mockCvss3Config as any)).toBe('P');
        expect(getCodeValue('AC', 'Low', mockCvss3Config as any)).toBe('L');
      });

      it('should convert NVD enum values to CVSS metric codes', () => {
        expect(getCodeValue('E', 'PROOF_OF_CONCEPT', mockCvss3Config as any)).toBe('P');
        expect(getCodeValue('A', 'HIGH', mockCvss3Config as any)).toBe('H');
      });

      it('should throw a functional error for an unknown component value', () => {
        expect(() => getCodeValue('E', 'UNKNOWN_VALUE', mockCvss3Config as any))
          .toThrow('Unknown CVSS component value UNKNOWN_VALUE for component E');
      });

      it('should throw a functional error for values with invalid punctuation', () => {
        expect(() => getCodeValue('A', 'H!IGH', mockCvss3Config as any))
          .toThrow('Unknown CVSS component value H!IGH for component A');
        expect(() => getCodeValue('E', 'PROOF@OF@CONCEPT', mockCvss3Config as any))
          .toThrow('Unknown CVSS component value PROOF@OF@CONCEPT for component E');
      });
    });

    describe('CVSS4', () => {
      it('should handle Adjacent Network variations for CVSS4', () => {
        expect(getCodeValue('AV', 'Adjacent', mockCvss4Config as any)).toBe('A');
        expect(getCodeValue('AV', 'ADJACENT_NETWORK', mockCvss4Config as any)).toBe('A');
        expect(getCodeValue('AV', 'ADJACENT-NETWORK', mockCvss4Config as any)).toBe('A');
        expect(getCodeValue('AV', 'adjacent network', mockCvss4Config as any)).toBe('A');
      });

      it('should handle CVSS4 specific metrics', () => {
        expect(getCodeValue('AT', 'None', mockCvss4Config as any)).toBe('N');
        expect(getCodeValue('AT', 'Present', mockCvss4Config as any)).toBe('P');
      });
    });
  });

  describe('getFullValue', () => {
    it('should return full label for code', () => {
      const result = getFullValue('AV', 'N', mockCvss2Config as any);
      expect(result).toBe('Network');
    });

    it('should return full label for case-insensitive code', () => {
      const result = getFullValue('AV', 'n', mockCvss2Config as any);
      expect(result).toBe('Network');
    });

    it('should return original value if already full label', () => {
      const result = getFullValue('AV', 'Network', mockCvss2Config as any);
      expect(result).toBe('Network');
    });

    it('should return null if value is null', () => {
      const result = getFullValue('AV', null, mockCvss2Config as any);
      expect(result).toBe(null);
    });

    it('should return original value if metric is undefined', () => {
      const result = getFullValue(undefined, 'test', mockCvss2Config as any);
      expect(result).toBe('test');
    });
  });

  describe('getCvssCriticity', () => {
    it('should return Unknown for null or undefined', () => {
      expect(getCvssCriticity(null)).toBe('Unknown');
      expect(getCvssCriticity(undefined)).toBe('Unknown');
    });

    it('should return Unknown for 0.0', () => {
      expect(getCvssCriticity(0.0)).toBe('Unknown');
    });

    it('should return LOW for scores <= 3.9', () => {
      expect(getCvssCriticity(1.0)).toBe('LOW');
      expect(getCvssCriticity(3.9)).toBe('LOW');
    });

    it('should return MEDIUM for scores <= 6.9', () => {
      expect(getCvssCriticity(4.0)).toBe('MEDIUM');
      expect(getCvssCriticity(6.9)).toBe('MEDIUM');
    });

    it('should return HIGH for scores <= 8.9', () => {
      expect(getCvssCriticity(7.0)).toBe('HIGH');
      expect(getCvssCriticity(8.9)).toBe('HIGH');
    });

    it('should return CRITICAL for scores > 8.9', () => {
      expect(getCvssCriticity(9.0)).toBe('CRITICAL');
      expect(getCvssCriticity(10.0)).toBe('CRITICAL');
    });

    it('should handle string scores', () => {
      expect(getCvssCriticity('5.5')).toBe('MEDIUM');
      expect(getCvssCriticity('9.5')).toBe('CRITICAL');
    });
  });

  describe('isValidCvssVector', () => {
    it('should validate CVSS2 vectors', () => {
      expect(isValidCvssVector('cvss2', 'AV:N/AC:L/Au:N/C:P/I:P/A:P')).toBe(true);
      expect(isValidCvssVector('cvss2', 'AV:A/AC:M/Au:S/C:C/I:C/A:C')).toBe(true);
      expect(isValidCvssVector('cvss2', 'AV:L/AC:H/Au:M/C:N/I:N/A:N')).toBe(true);
    });

    it('should validate CVSS3 vectors', () => {
      expect(isValidCvssVector('cvss3', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')).toBe(true);
      expect(isValidCvssVector('cvss3', 'CVSS:3.1/AV:A/AC:H/PR:L/UI:R/S:C/C:L/I:L/A:L')).toBe(true);
    });

    it('should validate CVSS3 vectors on 3.0 version', () => {
      expect(isValidCvssVector('cvss3', 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N')).toBe(true);
      expect(isValidCvssVector('cvss3', 'CVSS:3.0/AV:A/AC:L/PR:L/UI:R/S:C/C:L/I:H/A:L/E:P/RL:T/RC:R')).toBe(true);
    });

    it('should validate CVSS4 vectors', () => {
      const base = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N';
      expect(isValidCvssVector('cvss4', 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H')).toBe(true);
      expect(isValidCvssVector('cvss4', base)).toBe(true);
      // Threat
      expect(isValidCvssVector('cvss4', `${base}/E:U`)).toBe(true);
      // Environmental (security requirements)
      expect(isValidCvssVector('cvss4', `${base}/CR:H`)).toBe(true);
      expect(isValidCvssVector('cvss4', `${base}/CR:X/IR:M/AR:L`)).toBe(true);
      // Environmental (modified base, including Safety on MSI and MSA)
      expect(isValidCvssVector('cvss4', `${base}/MAV:L`)).toBe(true);
      expect(isValidCvssVector('cvss4', `${base}/MAV:A/MAC:H/MAT:P/MPR:H/MUI:A/MVC:H/MVI:H/MVA:H/MSC:H/MSI:S/MSA:S`)).toBe(true);
      expect(isValidCvssVector('cvss4', `${base}/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X`)).toBe(true);
      // Supplemental
      expect(isValidCvssVector('cvss4', `${base}/S:P/AU:Y/R:U/V:C/RE:L/U:Green`)).toBe(true);
      expect(isValidCvssVector('cvss4', `${base}/S:N/AU:N/R:A/V:D/RE:M/U:Clear`)).toBe(true);
      expect(isValidCvssVector('cvss4', `${base}/S:X/AU:X/R:I/V:X/RE:H/U:Red`)).toBe(true);
      expect(isValidCvssVector('cvss4', `${base}/U:Amber`)).toBe(true);
      expect(isValidCvssVector('cvss4', `${base}/U:X`)).toBe(true);
      // Combined Threat + Environmental + Supplemental
      expect(isValidCvssVector('cvss4', `${base}/E:U/AU:Y/V:D/RE:M/U:Amber`)).toBe(true);
      expect(isValidCvssVector('cvss4', `${base}/E:A/CR:H/IR:H/AR:H/MAV:N/MSI:S/MSA:S/S:P/AU:Y/R:I/V:C/RE:H/U:Red`)).toBe(true);
    });

    it('should reject invalid CVSS4 Environmental and Supplemental metric values', () => {
      const base = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N';
      expect(isValidCvssVector('cvss4', `${base}/MSC:S`)).toBe(false); // S is only valid for MSI and MSA
      expect(isValidCvssVector('cvss4', `${base}/SI:S`)).toBe(false); // S is only valid on modified SI
      expect(isValidCvssVector('cvss4', `${base}/CR:Z`)).toBe(false);
      expect(isValidCvssVector('cvss4', `${base}/U:Yellow`)).toBe(false);
      expect(isValidCvssVector('cvss4', `${base}/UNKNOWN:H`)).toBe(false);
    });

    it('should return true for empty vectors', () => {
      expect(isValidCvssVector('cvss2', null)).toBe(true);
      expect(isValidCvssVector('cvss3', undefined)).toBe(true);
      expect(isValidCvssVector('cvss4', '')).toBe(true);
    });

    it('should return false for invalid vectors', () => {
      expect(isValidCvssVector('cvss2', 'invalid')).toBe(false);
      expect(isValidCvssVector('cvss3', 'CVSS:3.1/AV:X/AC:L')).toBe(false); // Invalid AV value
      expect(isValidCvssVector('cvss3', 'CVSS:2.0/AV:N/AC:L')).toBe(false); // Wrong version prefix
    });

    it('should handle case-insensitive vectors', () => {
      expect(isValidCvssVector('cvss2', 'av:n/ac:l/au:n/c:p/i:p/a:p')).toBe(true);
      expect(isValidCvssVector('cvss3', 'CVSS:3.1/av:n/ac:l/pr:n/ui:n/s:u/c:h/i:h/a:h')).toBe(true);
      expect(isValidCvssVector('cvss4', 'CVSS:4.0/av:n/ac:l/at:n/pr:l/ui:n/vc:l/vi:n/va:n/sc:n/si:n/sa:n/u:amber')).toBe(true);
    });

    it('should detect duplicate metrics', () => {
      expect(isValidCvssVector('cvss2', 'AV:N/AC:L/AV:L/C:P/I:P/A:P')).toBe(false);
    });
  });

  describe('parseCvssVector', () => {
    it('should parse CVSS2 vector correctly', () => {
      const result = parseCvssVector('cvss2', 'AV:N/AC:L/Au:N/C:P/I:P/A:P') as any[];
      const vectorField = result.find((f) => f.key === 'x_opencti_cvss_v2_access_vector');
      expect(vectorField).toBeDefined();
      expect(vectorField.value[0]).toBe('Network');
    });

    it('should parse CVSS3 vector correctly', () => {
      const result = parseCvssVector('cvss3', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:U/RL:O/RC:C') as any[];

      const vectorField = result.find((f) => f.key === 'x_opencti_cvss_attack_vector');
      expect(vectorField).toBeDefined();
      expect(vectorField.value[0]).toBe('Network');

      const baseScoreField = result.find((f) => f.key === 'x_opencti_cvss_base_score');
      expect(baseScoreField).toBeDefined();
      expect(baseScoreField.value[0]).toBe(9.8);

      const temporalScoreField = result.find((f) => f.key === 'x_opencti_cvss_temporal_score');
      expect(temporalScoreField).toBeDefined();
      expect(temporalScoreField.value[0]).toBe(8.5);
    });

    it('should handle empty vector', () => {
      const result = parseCvssVector('cvss2', null) as any[];
      expect(result).toBeDefined();
      expect(result.every((f) => f.value[0] === null)).toBe(true);
    });

    it('should return object when asObject is true', () => {
      const result = parseCvssVector('cvss2', 'AV:N/AC:L/Au:N/C:P/I:P/A:P', null, true) as Record<string, unknown>;
      expect(result).toBeTypeOf('object');
      expect(result.x_opencti_cvss_v2_access_vector).toBe('Network');
    });

    it('should parse CVSS4 vector with Environmental and Supplemental metrics', () => {
      const vector = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N/E:U/CR:H/MAV:L/AU:Y/V:D/RE:M/U:Amber';
      const result = parseCvssVector('cvss4', vector, null, true) as Record<string, unknown>;
      expect(result.x_opencti_cvss_v4_attack_vector).toBe('Network');
      expect(result.x_opencti_cvss_v4_exploit_maturity).toBe('Unreported');
      expect(result.x_opencti_cvss_v4_base_score).toBe(1.1);
      expect(result.x_opencti_cvss_v4_base_severity).toBe('LOW');
    });

    it('should parse CVSS4 vector with non-canonical Provider Urgency casing', () => {
      const vector = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N/U:AMBER';
      const result = parseCvssVector('cvss4', vector, null, true) as Record<string, unknown>;
      expect(result.x_opencti_cvss_v4_attack_vector).toBe('Network');
      expect(result.x_opencti_cvss_v4_base_score).toBe(5.3);
      expect(result.x_opencti_cvss_v4_base_severity).toBe('MEDIUM');
    });
  });

  describe('updateCvssVector', () => {
    it('should update CVSS2 vector with new values', () => {
      const updates = [
        { key: 'x_opencti_cvss_v2_access_vector', value: ['Local'] },
      ];
      const result = updateCvssVector('cvss2', 'AV:N/AC:L/Au:N/C:P/I:P/A:P', updates, null) as any[];
      const vectorField = result.find((f) => f.key === 'x_opencti_cvss_v2_vector_string');
      expect(vectorField).toBeDefined();
      expect(vectorField.value[0]).toContain('AV:L');
    });

    it('should handle Adjacent Network update in CVSS3', () => {
      const updates = [
        { key: 'x_opencti_cvss_attack_vector', value: ['ADJACENT_NETWORK'] },
      ];
      const result = updateCvssVector('cvss3', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', updates, null) as any[];
      const vectorField = result.find((f) => f.key === 'x_opencti_cvss_vector_string');
      expect(vectorField).toBeDefined();
      expect(vectorField.value[0]).toContain('AV:A');
    });

    it('should convert NVD enum values when building a CVSS3 vector', () => {
      const updates = [
        { key: 'x_opencti_cvss_availability_impact', value: ['HIGH'] },
        { key: 'x_opencti_cvss_exploit_code_maturity', value: ['PROOF_OF_CONCEPT'] },
      ];
      const result = updateCvssVector('cvss3', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N', updates, null) as any[];
      const vectorField = result.find((f) => f.key === 'x_opencti_cvss_vector_string');
      expect(vectorField.value[0]).toBe('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P');
      expect(result).toContainEqual({ key: 'x_opencti_cvss_availability_impact', value: ['High'] });
      expect(result).toContainEqual({ key: 'x_opencti_cvss_exploit_code_maturity', value: ['Proof-of-Concept'] });
    });

    it('should ignore empty values', () => {
      const updates = [{ key: 'x_opencti_cvss_exploit_code_maturity', value: [''] }];
      const result = updateCvssVector('cvss3', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', updates, null) as any[];
      const vectorField = result.find((f) => f.key === 'x_opencti_cvss_vector_string');
      expect(vectorField.value[0]).toBe('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');
    });

    it('should return no update when only empty values and no existing vector', () => {
      const updates = [{ key: 'x_opencti_cvss_exploit_code_maturity', value: [''] }];
      expect(updateCvssVector('cvss3', null, updates, null)).toEqual([]);
      expect(updateCvssVector('cvss3', null, updates, null, true)).toEqual({});
    });

    it('should not fail on update when only empty values and no existing vector', () => {
      const updates = [{ key: 'x_opencti_cvss_exploit_code_maturity', value: [''] }];
      expect(generateVulnerabilitiesUpdates({} as any, updates)).toEqual([]);
    });

    it('should normalize existing inputs in place on update and only return new keys', () => {
      const updates = [{ key: 'x_opencti_cvss_exploit_code_maturity', value: ['PROOF_OF_CONCEPT'] }];
      const initial = { x_opencti_cvss_vector_string: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' } as any;
      const result = generateVulnerabilitiesUpdates(initial, updates);
      expect(updates).toEqual([{ key: 'x_opencti_cvss_exploit_code_maturity', value: ['Proof-of-Concept'] }]);
      expect(result.map((e) => e.key)).not.toContain('x_opencti_cvss_exploit_code_maturity');
      expect(result).toContainEqual({ key: 'x_opencti_cvss_vector_string', value: ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P'] });
    });

    it('should throw a functional error for a value invalid for the CVSS version', () => {
      const updates = [{ key: 'x_opencti_cvss_v2_availability_impact', value: ['HIGH'] }];
      expect(() => updateCvssVector('cvss2', 'AV:N/AC:L/Au:N/C:P/I:P/A:P', updates, null))
        .toThrow('Unknown CVSS component value HIGH for component A');
    });

    it('should return empty object when no updates', () => {
      const result = updateCvssVector('cvss2', 'AV:N/AC:L/Au:N/C:P/I:P/A:P', [], null);
      expect(result).toEqual({});
    });

    it('should preserve Environmental and Supplemental metrics when updating a CVSS4 field', () => {
      const existingVector = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N/E:U/CR:H/MAV:L/AU:Y/V:D/RE:M/U:Amber';
      const updates = [{ key: 'x_opencti_cvss_v4_attack_vector', value: ['Local'] }];
      const result = updateCvssVector('cvss4', existingVector, updates, null) as any[];
      const vectorField = result.find((f) => f.key === 'x_opencti_cvss_v4_vector_string');
      expect(vectorField.value[0]).toBe('CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N/E:U/CR:H/MAV:L/AU:Y/V:D/RE:M/U:Amber');
    });

    it('should accept and preserve CVSS4 vector with Environmental and Supplemental metrics on update', () => {
      const vector = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N/E:U/AU:Y/V:D/RE:M/U:Amber';
      const updates = [{ key: 'x_opencti_cvss_v4_vector_string', value: [vector] }];
      const result = generateVulnerabilitiesUpdates({} as any, updates);
      expect(updates).toEqual([{ key: 'x_opencti_cvss_v4_vector_string', value: [vector] }]);
      expect(result).toContainEqual({ key: 'x_opencti_cvss_v4_attack_vector', value: ['Network'] });
      expect(result).toContainEqual({ key: 'x_opencti_cvss_v4_exploit_maturity', value: ['Unreported'] });
      expect(result).toContainEqual({ key: 'x_opencti_cvss_v4_base_score', value: [1.3] });
    });
  });
});
