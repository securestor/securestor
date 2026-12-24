import React from 'react';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import '@testing-library/jest-dom';

import ArtifactSBOMPanel, { supportsSBOM } from './ArtifactSBOMPanel';
import SBOMAPI, { MAX_SBOM_BYTES } from '../../../services/api/sbomAPI';

const mockShowError = jest.fn();
const mockShowSuccess = jest.fn();

jest.mock('../../../hooks/useTranslation', () => ({
  useTranslation: () => ({
    t: (key, options) => (options ? `${key} ${JSON.stringify(options)}` : key)
  })
}));

jest.mock('../../../context/ToastContext', () => ({
  useToast: () => ({ showError: mockShowError, showSuccess: mockShowSuccess })
}));

jest.mock('../../../services/api/sbomAPI', () => ({
  __esModule: true,
  MAX_SBOM_BYTES: 20 * 1024 * 1024,
  default: {
    getSBOM: jest.fn(),
    uploadSBOM: jest.fn(),
    listComponents: jest.fn(),
    downloadSBOM: jest.fn()
  }
}));

const artifact = { id: 'artifact-1', type: 'firmware' };

const summary = {
  sbom_id: 'sbom-1',
  artifact_id: 'artifact-1',
  format: 'cyclonedx',
  spec_version: '1.5',
  source: 'uploaded',
  sha256: 'a'.repeat(64),
  size_bytes: 1200,
  component_count: 42,
  missing_version_count: 0,
  missing_purl_count: 0,
  updated_at: '2026-11-30T10:00:00Z'
};

const page = (names, total = names.length) => ({
  components: names.map(name => ({ name, version: '1.0.0', licenses: ['MIT'] })),
  total
});

beforeEach(() => {
  mockShowError.mockReset();
  mockShowSuccess.mockReset();
  Object.values(SBOMAPI).forEach(fn => fn.mockReset());
});

describe('supportsSBOM', () => {
  it('is true only for embedded artifact types', () => {
    ['firmware', 'ota', 'sdk', 'fpga'].forEach(type => expect(supportsSBOM({ type })).toBe(true));
    ['maven', 'docker', 'npm', undefined].forEach(type => expect(supportsSBOM({ type })).toBe(false));
    expect(supportsSBOM(null)).toBe(false);
  });
});

describe('ArtifactSBOMPanel', () => {
  it('offers an upload when the artifact has no SBOM', async () => {
    SBOMAPI.getSBOM.mockResolvedValue(null);
    render(<ArtifactSBOMPanel artifact={artifact} />);

    expect(await screen.findByText('sbom.none')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /sbom\.upload/ })).toBeEnabled();
    expect(screen.getByRole('button', { name: /sbom\.download/ })).toBeDisabled();
    expect(screen.queryByText('sbom.viewComponents')).not.toBeInTheDocument();
  });

  it('shows the SBOM summary', async () => {
    SBOMAPI.getSBOM.mockResolvedValue({ ...summary, source: 'extracted', source_path: 'meta/sbom.json', missing_version_count: 3 });
    render(<ArtifactSBOMPanel artifact={artifact} />);

    expect(await screen.findByText('CycloneDX 1.5')).toBeInTheDocument();
    expect(screen.getByText('42')).toBeInTheDocument();
    expect(screen.getByText('a'.repeat(64))).toBeInTheDocument();
    expect(screen.getByText(/sbom\.sourceExtracted .*meta\/sbom\.json/)).toBeInTheDocument();
    expect(screen.getByRole('status', { name: '' })).toHaveTextContent('"count":3');
    expect(screen.getByRole('button', { name: /sbom\.replace/ })).toBeInTheDocument();
  });

  it('reports a load failure and lets the user retry', async () => {
    SBOMAPI.getSBOM.mockRejectedValueOnce(new Error('boom')).mockResolvedValueOnce(summary);
    render(<ArtifactSBOMPanel artifact={artifact} />);

    expect(await screen.findByRole('alert')).toHaveTextContent('boom');
    userEvent.click(screen.getByRole('button', { name: 'sbom.refresh' }));

    expect(await screen.findByText('CycloneDX 1.5')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(SBOMAPI.getSBOM).toHaveBeenCalledTimes(2);
  });

  it('uploads a chosen file and shows the new SBOM', async () => {
    SBOMAPI.getSBOM.mockResolvedValue(null);
    SBOMAPI.uploadSBOM.mockResolvedValue(summary);
    render(<ArtifactSBOMPanel artifact={artifact} />);
    await screen.findByText('sbom.none');

    const file = new File(['{}'], 'bom.json', { type: 'application/json' });
    userEvent.upload(screen.getByLabelText('sbom.fileInput'), file);

    expect(await screen.findByText('CycloneDX 1.5')).toBeInTheDocument();
    expect(SBOMAPI.uploadSBOM).toHaveBeenCalledWith('artifact-1', file);
    expect(mockShowSuccess).toHaveBeenCalledWith('sbom.uploadSuccess');
    expect(mockShowError).not.toHaveBeenCalled();
  });

  it('surfaces the server message when an upload is rejected and keeps the existing SBOM', async () => {
    SBOMAPI.getSBOM.mockResolvedValue(summary);
    SBOMAPI.uploadSBOM.mockRejectedValue(new Error('the SBOM lists no components'));
    render(<ArtifactSBOMPanel artifact={artifact} />);
    await screen.findByText('CycloneDX 1.5');

    userEvent.upload(screen.getByLabelText('sbom.fileInput'), new File(['{}'], 'bom.json'));

    await waitFor(() => expect(mockShowError).toHaveBeenCalledWith('sbom.uploadFailed: the SBOM lists no components'));
    expect(screen.getByText('CycloneDX 1.5')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /sbom\.replace/ })).toBeEnabled();
  });

  it('rejects an oversized file without calling the API', async () => {
    SBOMAPI.getSBOM.mockResolvedValue(null);
    render(<ArtifactSBOMPanel artifact={artifact} />);
    await screen.findByText('sbom.none');

    const big = new File(['x'], 'big.json');
    Object.defineProperty(big, 'size', { value: MAX_SBOM_BYTES + 1 });
    userEvent.upload(screen.getByLabelText('sbom.fileInput'), big);

    await waitFor(() => expect(mockShowError).toHaveBeenCalledWith(expect.stringContaining('sbom.tooLarge')));
    expect(SBOMAPI.uploadSBOM).not.toHaveBeenCalled();
  });

  it('downloads the SBOM', async () => {
    SBOMAPI.getSBOM.mockResolvedValue(summary);
    SBOMAPI.downloadSBOM.mockResolvedValue();
    render(<ArtifactSBOMPanel artifact={artifact} />);
    await screen.findByText('CycloneDX 1.5');

    userEvent.click(screen.getByRole('button', { name: /sbom\.download/ }));
    await waitFor(() => expect(SBOMAPI.downloadSBOM).toHaveBeenCalledWith('artifact-1'));
  });

  it('lists components, filters by name and pages through results', async () => {
    SBOMAPI.getSBOM.mockResolvedValue(summary);
    SBOMAPI.listComponents.mockImplementation(async (id, { q, offset }) => {
      if (q === 'ssl') return page(['openssl']);
      return offset === 25 ? page(['zlib'], 30) : page(['busybox'], 30);
    });
    render(<ArtifactSBOMPanel artifact={artifact} />);
    await screen.findByText('CycloneDX 1.5');

    userEvent.click(screen.getByRole('button', { name: /sbom\.viewComponents/ }));
    expect(await screen.findByText('busybox')).toBeInTheDocument();
    expect(SBOMAPI.listComponents).toHaveBeenLastCalledWith('artifact-1', { q: '', limit: 25, offset: 0 });
    expect(screen.getByRole('table')).toBeInTheDocument();

    userEvent.click(screen.getByRole('button', { name: 'workspace.nextPage' }));
    expect(await screen.findByText('zlib')).toBeInTheDocument();
    expect(SBOMAPI.listComponents).toHaveBeenLastCalledWith('artifact-1', { q: '', limit: 25, offset: 25 });
    expect(screen.getByRole('button', { name: 'workspace.nextPage' })).toBeDisabled();

    userEvent.type(screen.getByLabelText('sbom.searchLabel'), 'ssl');
    expect(await screen.findByText('openssl')).toBeInTheDocument();
    // A new search starts again from the first page.
    expect(SBOMAPI.listComponents).toHaveBeenLastCalledWith('artifact-1', { q: 'ssl', limit: 25, offset: 0 });
  });

  it('shows an empty state and errors for the component list', async () => {
    SBOMAPI.getSBOM.mockResolvedValue(summary);
    SBOMAPI.listComponents.mockResolvedValueOnce(page([])).mockRejectedValueOnce(new Error('db down'));
    render(<ArtifactSBOMPanel artifact={artifact} />);
    await screen.findByText('CycloneDX 1.5');

    userEvent.click(screen.getByRole('button', { name: /sbom\.viewComponents/ }));
    expect(await screen.findByText('sbom.noComponents')).toBeInTheDocument();

    userEvent.type(screen.getByLabelText('sbom.searchLabel'), 'x');
    const alert = await screen.findByRole('alert');
    expect(within(alert).getByText('db down')).toBeInTheDocument();
  });

  it('does not show a previous artifact\'s SBOM after the selection changes', async () => {
    SBOMAPI.getSBOM.mockImplementation(async id => (id === 'artifact-1' ? summary : null));
    SBOMAPI.listComponents.mockResolvedValue(page(['busybox']));
    const { rerender } = render(<ArtifactSBOMPanel artifact={artifact} />);
    await screen.findByText('CycloneDX 1.5');
    userEvent.click(screen.getByRole('button', { name: /sbom\.viewComponents/ }));
    await screen.findByText('busybox');

    rerender(<ArtifactSBOMPanel artifact={{ id: 'artifact-2', type: 'firmware' }} />);

    expect(await screen.findByText('sbom.none')).toBeInTheDocument();
    expect(screen.queryByText('busybox')).not.toBeInTheDocument();
    expect(SBOMAPI.getSBOM).toHaveBeenLastCalledWith('artifact-2');
  });
});
