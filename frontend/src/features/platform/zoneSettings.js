// Storage zones: the providers offered, and what is sent for each.

const https = (host) => (region) => (region ? `https://${host.replace('{region}', region)}` : '');

// endpoint(region) suggests the address; empty means that it must be entered.
// The European providers' addresses come from their documentation.
export const PROVIDERS = {
  aws: { label: 'Amazon S3', backend: 's3', region: '', regionHint: 'For example eu-central-1.' },
  minio: { label: 'MinIO', backend: 's3', region: 'us-east-1', path_style: true, endpoint: () => '', regionHint: 'us-east-1, unless it was set to another one.' },
  ceph: { label: 'Ceph Object Gateway', backend: 's3', region: 'us-east-1', path_style: true, endpoint: () => '', regionHint: 'The name of the zone group, or us-east-1.' },
  stackit: { label: 'STACKIT', backend: 's3', region: 'eu01', path_style: true, endpoint: https('object.storage.{region}.onstackit.cloud'), regionHint: 'eu01' },
  ovh: { label: 'OVHcloud', backend: 's3', region: 'gra', endpoint: https('s3.{region}.io.cloud.ovh.net'), regionHint: 'In lower case, such as gra or eu-west-par.' },
  scaleway: { label: 'Scaleway', backend: 's3', region: 'fr-par', part_size_mb: 64, endpoint: https('s3.{region}.scw.cloud'), regionHint: 'fr-par, nl-ams or pl-waw.' },
  other: { label: 'Other S3-compatible storage', backend: 's3', region: 'us-east-1', path_style: true, endpoint: () => '', regionHint: 'As your provider names it.' },
  gcs: { label: 'Google Cloud Storage', backend: 'gcs' },
  azure: { label: 'Azure Blob Storage', backend: 'azure' },
};
export const providerLabel = (settings) => PROVIDERS[settings?.provider]?.label
  || { s3: 'S3', gcs: 'Google Cloud Storage', azure: 'Azure Blob Storage' }[settings?.backend] || '';

export const NO_KEYS = { access_key_id: '', secret_access_key: '', gcs_credentials: '', connection_string: '' };

export const preset = (provider) => {
  const p = PROVIDERS[provider];
  return {
    provider, backend: p.backend, region: p.region || '', path_style: !!p.path_style, part_size_mb: p.part_size_mb || 0,
    endpoint: p.endpoint ? p.endpoint(p.region) : '', sse: '', kms_key_id: '', account_url: '', ca_cert: '', ...NO_KEYS,
  };
};

// withRegion changes the region, and the endpoint if it is still the suggested one.
export const withRegion = (form, region) => {
  const suggest = PROVIDERS[form.provider]?.endpoint;
  return { region, ...(suggest && form.endpoint === suggest(form.region) && { endpoint: suggest(region) }) };
};

// connectionFor keeps the fields of the chosen backend and sign-in, so that a
// value left in a hidden field is not sent.
export const connectionFor = (f) => {
  const common = { backend: f.backend, bucket: f.bucket, prefix: f.prefix };
  const keys = f.identity === 'keys';
  if (f.backend === 's3') {
    return {
      ...common, region: f.region, endpoint: f.endpoint, path_style: f.path_style, sse: f.sse, part_size_mb: Number(f.part_size_mb) || 0,
      ...(f.endpoint && { ca_cert: f.ca_cert }),
      ...(f.sse === 'aws:kms' && { kms_key_id: f.kms_key_id }),
      ...(keys && { access_key_id: f.access_key_id, secret_access_key: f.secret_access_key }),
    };
  }
  if (f.backend === 'gcs') return { ...common, ...(keys && { gcs_credentials: f.gcs_credentials }) };
  return { ...common, ...(f.account_url && { account_url: f.account_url }), ...(keys && { connection_string: f.connection_string }) };
};

export const WAITING = {
  servers: 'Waiting until every server runs this version.',
  unreachable: 'One of the two storages does not answer. SecureStor tries again on its own.',
  damaged: 'Some files are damaged and cannot be read. Restore them from a backup; the others have been moved.',
  uploads: 'Waiting for uploads that are still running.',
  old_files: 'All files have been moved. The old ones are kept for up to an hour for downloads that are still running.',
  copies: 'Copies on the storage nodes are being recalled.',
  error: "Something went wrong. SecureStor tries again; the server's log has the details.",
};
