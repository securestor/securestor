// scanTypeLabel names a scan's type. An SBOM check matched the stored SBOM
// against newer vulnerability data; the files were not scanned again.
export const scanTypeLabel = (type) => (type === 'sbom_recheck' ? 'SBOM check' : type);
