import { ConfigurationError } from '../error-definitions.js';
import type { XdsNodeIdentity } from '../config.js';
import {
  array, field, hasConfiguredValue, normalizeJsonValue, object, rejectPresentFields,
  stringValue, uintValue, validateProtoFields,
} from './fields.js';

export function parseXdsNode(value: unknown): XdsNodeIdentity {
  if (value === undefined) return {};
  const path = 'node';
  const node = object(value, path);
  validateProtoFields(node, path, 'node');
  rejectPresentFields(node, path, ['extensions', 'listening_addresses'], 'its Node identity behavior');
  const idValue = field(node, 'id');
  const clusterValue = field(node, 'cluster');
  const metadataValue = field(node, 'metadata');
  const localityValue = field(node, 'locality');
  const dynamicParametersValue = field(node, 'dynamic_parameters');
  const userAgentNameValue = field(node, 'user_agent_name');
  const userAgentVersionValue = field(node, 'user_agent_version');
  const userAgentBuildVersionValue = field(node, 'user_agent_build_version');
  const clientFeaturesValue = field(node, 'client_features');
  let metadata: Record<string, unknown> | undefined;
  if (metadataValue !== undefined) {
    const normalizedMetadata = normalizeJsonValue(metadataValue, `${path}.metadata`);
    if (typeof normalizedMetadata !== 'object' || normalizedMetadata === null || Array.isArray(normalizedMetadata)) {
      throw new ConfigurationError(`${path}.metadata must be an object`);
    }
    metadata = normalizedMetadata as Record<string, unknown>;
  }
  let locality: XdsNodeIdentity['locality'];
  if (localityValue !== undefined) {
    const localityPath = `${path}.locality`;
    const localityObject = object(localityValue, localityPath);
    validateProtoFields(localityObject, localityPath, 'locality');
    locality = {
      ...(field(localityObject, 'region') === undefined ? {} : { region: stringValue(field(localityObject, 'region'), `${localityPath}.region`) }),
      ...(field(localityObject, 'zone') === undefined ? {} : { zone: stringValue(field(localityObject, 'zone'), `${localityPath}.zone`) }),
      ...(field(localityObject, 'sub_zone') === undefined ? {} : { subZone: stringValue(field(localityObject, 'sub_zone'), `${localityPath}.sub_zone`) }),
    };
  }
  let dynamicParameters: Record<string, Record<string, string>> | undefined;
  if (hasConfiguredValue(dynamicParametersValue)) {
    const dynamicParametersPath = `${path}.dynamic_parameters`;
    const dynamicParametersObject = object(dynamicParametersValue, dynamicParametersPath);
    dynamicParameters = {};
    for (const [typeUrl, contextValue] of Object.entries(dynamicParametersObject)) {
      const contextPath = `${dynamicParametersPath}.${typeUrl}`;
      const context = object(contextValue, contextPath);
      validateProtoFields(context, contextPath, 'contextParams');
      const paramsValue = field(context, 'params');
      const paramsObject = paramsValue === undefined ? {} : object(paramsValue, `${contextPath}.params`);
      const params: Record<string, string> = {};
      for (const [key, parameterValue] of Object.entries(paramsObject)) {
        params[key] = stringValue(parameterValue, `${contextPath}.params.${key}`);
      }
      dynamicParameters[typeUrl] = params;
    }
  }
  let userAgentBuildVersion: XdsNodeIdentity['userAgentBuildVersion'];
  if (userAgentBuildVersionValue !== undefined) {
    if (userAgentVersionValue !== undefined) {
      throw new ConfigurationError(`${path}.user_agent_version and ${path}.user_agent_build_version are mutually exclusive`);
    }
    const buildPath = `${path}.user_agent_build_version`;
    const buildVersion = object(userAgentBuildVersionValue, buildPath);
    validateProtoFields(buildVersion, buildPath, 'buildVersion');
    const versionValue = field(buildVersion, 'version');
    let version: NonNullable<XdsNodeIdentity['userAgentBuildVersion']>['version'];
    if (versionValue !== undefined) {
      const versionPath = `${buildPath}.version`;
      const semanticVersion = object(versionValue, versionPath);
      validateProtoFields(semanticVersion, versionPath, 'semanticVersion');
      version = {
        majorNumber: uintValue(field(semanticVersion, 'major_number') ?? 0, `${versionPath}.major_number`, 0xffff_ffff),
        minorNumber: uintValue(field(semanticVersion, 'minor_number') ?? 0, `${versionPath}.minor_number`, 0xffff_ffff),
        patch: uintValue(field(semanticVersion, 'patch') ?? 0, `${versionPath}.patch`, 0xffff_ffff),
      };
    }
    const buildMetadataValue = field(buildVersion, 'metadata');
    let buildMetadata: Record<string, unknown> | undefined;
    if (buildMetadataValue !== undefined) {
      const normalized = normalizeJsonValue(buildMetadataValue, `${buildPath}.metadata`);
      if (typeof normalized !== 'object' || normalized === null || Array.isArray(normalized)) {
        throw new ConfigurationError(`${buildPath}.metadata must be an object`);
      }
      buildMetadata = normalized as Record<string, unknown>;
    }
    userAgentBuildVersion = {
      ...(version === undefined ? {} : { version }),
      ...(buildMetadata === undefined ? {} : { metadata: buildMetadata }),
    };
  }
  return {
    ...(idValue === undefined ? {} : { id: stringValue(idValue, `${path}.id`) }),
    ...(clusterValue === undefined ? {} : { cluster: stringValue(clusterValue, `${path}.cluster`) }),
    ...(metadata === undefined ? {} : { metadata }),
    ...(locality === undefined ? {} : { locality }),
    ...(dynamicParameters === undefined ? {} : { dynamicParameters }),
    ...(userAgentNameValue === undefined ? {} : { userAgentName: stringValue(userAgentNameValue, `${path}.user_agent_name`) }),
    ...(userAgentBuildVersion === undefined
      ? userAgentVersionValue === undefined ? {} : { userAgentVersion: stringValue(userAgentVersionValue, `${path}.user_agent_version`) }
      : { userAgentBuildVersion }),
    ...(clientFeaturesValue === undefined ? {} : {
      clientFeatures: array(clientFeaturesValue, `${path}.client_features`).map((feature, index) =>
        stringValue(feature, `${path}.client_features[${index}]`)),
    }),
  };
}
