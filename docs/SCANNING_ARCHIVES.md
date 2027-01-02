# What a scan finds in an archive

SecureStor stores an archive as one artifact, unchanged. The scan looks for software
components and their known vulnerabilities inside it.

| In the archive | What the scan reports |
|---|---|
| Lock files and installed packages (`package-lock.json`, `*.dist-info`, `pom.xml`, …), Java archives | The components and their vulnerabilities |
| Another archive: `.zip`, `.tar`, `.tar.gz`, `.tar.bz2`, `.tar.xz`, `.tar.zst`, `.whl`, `.egg`, `.nupkg` | The same for its content, up to 4 levels deep |
| The files a Debian or RPM package (`.deb`, `.rpm`) installs, when the package is the artifact itself | The same for its content |
| A Terraform provider | Known vulnerabilities of the libraries it was built with, and secrets ([details](NATIVE_REGISTRIES.md#your-own-providers)) |
| A Terraform module | Insecure settings in its configuration, secrets, and programs it runs ([details](NATIVE_REGISTRIES.md#terraform-and-opentofu-modules)) |
| A Conan package | The library itself and those built into it, by their names in the vulnerability databases ([details](NATIVE_REGISTRIES.md#conan-packages)) |
| Installers and programs (`.msi`, `.exe`) | At most the product and what the program file itself declares. Libraries packed into an installer are usually not found: [upload an SBOM](CRA_PRODUCTS_AND_TECHNICAL_FILE.md) for them |
| Other JSON, HTML and YAML files | No components. These files are not checked for unsafe settings or code |

Malware is searched in the whole file by ClamAV, within ClamAV's own limits.

## Limits

Unpacking is bounded, so that a small file cannot fill the disk. For all inner archives of one
artifact together: 1000 archives, 200,000 files and 4 GiB. One inner archive may unpack to 100
times its size (10 MiB is always allowed).

If a limit leaves an inner archive out, the scan names Syft/Grype as failed and says that the findings are
incomplete; what was found is kept. Upload the inner archive separately to scan it.

**Damaged and password-protected inner archives are left out without a message**, because source
packages often contain such files for their own tests.

Artifacts scanned before this was added keep their old result until they are scanned again.
