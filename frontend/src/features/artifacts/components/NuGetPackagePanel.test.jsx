import React from 'react';
import { render, screen, within } from '@testing-library/react';
import '@testing-library/jest-dom';

import NuGetPackagePanel, { groupDependencies, isNuGetArtifact } from './NuGetPackagePanel';
import ArtifactDetailsPanel from './ArtifactDetailsPanel';

jest.mock('../../../hooks/useTranslation', () => ({
  useTranslation: () => ({ t: (key) => key })
}));

const artifact = {
  id: 'a-1',
  name: 'contoso.utils',
  version: '2.0.0-rc.1',
  type: 'nuget',
  metadata: {
    nuget_id: 'Contoso.Utils',
    nuget_version: '2.0.0-rc.1',
    nuget_listed: false,
    nuget_prerelease: true,
    nuget_signed: true,
    nuget_package_hash: 'abc==',
    purl: 'pkg:nuget/Contoso.Utils@2.0.0-rc.1',
    storage_id: 'nuget-1',
    nuget_manifest: {
      id: 'Contoso.Utils',
      authors: 'Contoso',
      license_expression: 'MIT',
      frameworks: ['net8.0', 'netstandard2.0'],
      dependencies: [{ id: 'Newtonsoft.Json', range: '[13.0.1, )', target_framework: 'net8.0' }],
    },
    nuget_executables: [
      { path: 'tools/init.ps1', kind: 'init_script' },
      { path: 'build/Contoso.Utils.targets', kind: 'msbuild_import' },
    ],
  },
};

describe('NuGetPackagePanel', () => {
  it('shows the package identity, listing, signature and install command', () => {
    render(<NuGetPackagePanel artifact={artifact} />);
    expect(screen.getByText('Contoso.Utils')).toBeInTheDocument();
    expect(screen.getByText('nuget.prerelease')).toBeInTheDocument();
    expect(screen.getByText('nuget.unlisted')).toBeInTheDocument();
    expect(screen.getByText('nuget.signed')).toBeInTheDocument();
    expect(screen.getByText('MIT')).toBeInTheDocument();
    expect(screen.getByText('dotnet add package Contoso.Utils --version 2.0.0-rc.1')).toBeInTheDocument();
  });

  it('lists the code that runs on install or build', () => {
    render(<NuGetPackagePanel artifact={artifact} />);
    const list = screen.getByRole('list', { name: 'nuget.executables' });
    expect(within(list).getByText('tools/init.ps1')).toBeInTheDocument();
    expect(within(list).getByText('nuget.kinds.init_script')).toBeInTheDocument();
    expect(within(list).getByText('build/Contoso.Utils.targets')).toBeInTheDocument();
  });

  it('groups dependencies by framework, keeping empty groups', () => {
    expect(groupDependencies(artifact.metadata.nuget_manifest)).toEqual([
      { framework: 'net8.0', dependencies: [artifact.metadata.nuget_manifest.dependencies[0]] },
      { framework: 'netstandard2.0', dependencies: [] },
    ]);
    render(<NuGetPackagePanel artifact={artifact} />);
    expect(screen.getByText('Newtonsoft.Json')).toBeInTheDocument();
    expect(screen.getByText('[13.0.1, )')).toBeInTheDocument();
  });

  it('applies only to NuGet artifacts from the native feed', () => {
    expect(isNuGetArtifact(artifact)).toBe(true);
    expect(isNuGetArtifact({ type: 'nuget', metadata: {} })).toBe(false);
    expect(isNuGetArtifact({ type: 'npm', metadata: { nuget_id: 'x' } })).toBe(false);
  });

  it('replaces the raw NuGet metadata in the details panel', () => {
    render(<ArtifactDetailsPanel artifact={artifact} showSecuritySummary={false} />);
    expect(screen.getByText('nuget.title')).toBeInTheDocument();
    // Other metadata is still listed; the manifest is not dumped as JSON
    expect(screen.getByText('nuget-1')).toBeInTheDocument();
    expect(screen.queryByText(/"license_expression"/)).not.toBeInTheDocument();
  });
});
