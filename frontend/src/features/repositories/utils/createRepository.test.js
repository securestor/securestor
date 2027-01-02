import {
  FALLBACK_FORMATS,
  groupFormats,
  storageKindsFor,
  validateStep,
  firstInvalidStep,
  suggestedRemoteURL,
  REMOTE_FORMATS,
} from './createRepository';

const base = { type: 'docker', name: 'docker-prod', repositoryType: 'local', cloudProvider: 's3' };

describe('groupFormats', () => {
  it('groups formats by category in a fixed order', () => {
    const groups = groupFormats(FALLBACK_FORMATS);
    expect(groups.map(g => g.category)).toEqual(['containers', 'packages', 'ai', 'embedded', 'specialized']);
    expect(groups[0].formats.map(f => f.value)).toEqual(['docker', 'helm']);
  });

  it('searches value, label and description', () => {
    expect(groupFormats(FALLBACK_FORMATS, 'python')[0].formats.map(f => f.value)).toEqual(['pypi']);
    expect(groupFormats(FALLBACK_FORMATS, 'nothing-matches')).toEqual([]);
  });

  it('keeps formats from unknown categories', () => {
    const groups = groupFormats([{ value: 'x', label: 'X', category: 'new' }]);
    expect(groups).toEqual([{ category: 'other', formats: [{ value: 'x', label: 'X', category: 'new' }] }]);
  });
});

describe('storageKindsFor', () => {
  it('offers remote proxying only for formats the proxy serves', () => {
    expect(storageKindsFor('npm')).toEqual(['local', 'remote']);
    expect(storageKindsFor('firmware')).toEqual(['local']);
  });
});

describe('validateStep', () => {
  it('requires a format', () => {
    expect(validateStep('format', { ...base, type: '' })).toEqual({ type: 'formatRequired' });
  });

  it('checks the name the way the server does', () => {
    expect(validateStep('storage', { ...base, name: '' }).name).toBe('repositoryNameRequired');
    expect(validateStep('storage', { ...base, name: 'ab' }).name).toBe('repositoryNameTooShort');
    expect(validateStep('storage', { ...base, name: 'Docker_Prod' }).name).toBe('repositoryNameInvalid');
    expect(validateStep('storage', { ...base, name: 'prod-' }).name).toBe('repositoryNameInvalid');
    expect(validateStep('storage', base)).toEqual({});
  });

  it('requires a valid URL for a remote repository', () => {
    expect(validateStep('storage', { ...base, repositoryType: 'remote' }).remoteUrl).toBe('remoteUrlRequired');
    expect(validateStep('storage', { ...base, repositoryType: 'remote', remoteUrl: 'registry' }).remoteUrl).toBe('remoteUrlInvalid');
    expect(validateStep('storage', { ...base, repositoryType: 'remote', remoteUrl: 'https://registry-1.docker.io' })).toEqual({});
  });

  it('accepts only the public registry the server proxies', () => {
    const remote = (type, remoteUrl) => validateStep('storage', { ...base, type, repositoryType: 'remote', remoteUrl }).remoteUrl;
    expect(remote('docker', 'http://registry-1.docker.io')).toBe('remoteUrlHttps');
    expect(remote('docker', 'https://ghcr.io')).toBe('remoteUrlUnsupported');
    expect(remote('npm', 'https://registry.npmjs.org/')).toBeUndefined();
    expect(remote('pypi', 'https://files.pythonhosted.org')).toBeUndefined();
    expect(remote('maven', 'https://repo.maven.apache.org/maven2')).toBeUndefined();
    expect(remote('npm', 'https://pypi.org')).toBe('remoteUrlUnsupported');
    expect(remote('terraform', 'https://registry.opentofu.org')).toBeUndefined();
    expect(remote('model', 'https://huggingface.co')).toBeUndefined();
    expect(remote('cargo', 'https://crates.io')).toBeUndefined();
    expect(remote('go', 'https://goproxy.io')).toBe('remoteUrlUnsupported');
  });

  it('suggests each format’s public registry and offers no remote Helm', () => {
    expect(suggestedRemoteURL('pypi')).toBe('https://pypi.org');
    expect(suggestedRemoteURL('maven')).toBe('https://repo1.maven.org/maven2');
    expect(suggestedRemoteURL('helm')).toBe('');
    expect(storageKindsFor('helm')).toEqual(['local']);
    expect(REMOTE_FORMATS.sort()).toEqual(['cargo', 'conan', 'dataset', 'docker', 'go', 'maven', 'model', 'npm', 'nuget', 'pypi', 'terraform']);
  });

  it('refuses a remote repository for a format the proxy does not serve', () => {
    expect(validateStep('storage', { ...base, type: 'firmware', repositoryType: 'remote', remoteUrl: 'https://x.io' }).repositoryType)
      .toBe('storageNotSupported');
  });

  it('refuses cloud storage, which the server cannot create yet', () => {
    const cloud = { ...base, repositoryType: 'cloud', cloudProvider: 's3' };
    expect(validateStep('storage', cloud).repositoryType).toBe('storageNotSupported');
  });

  it('finds the first step that needs attention', () => {
    expect(firstInvalidStep(base)).toBeNull();
    expect(firstInvalidStep({ ...base, name: '' })).toBe('storage');
    expect(firstInvalidStep({ ...base, type: '' })).toBe('format');
  });
});
