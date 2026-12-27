# Add a scanner

A scanner is one Go type in [internal/scanner](../internal/scanner). It either runs a
program, such as [Trivy](../internal/scanner/trivy_scanner.go), or checks the file in Go, such
as the [Helm chart scanner](../internal/scanner/helm_scanner.go). Please
[start a discussion](https://github.com/securestor/securestor/discussions) before you add
a new program: it makes the server image larger and has to be kept up to date.

## 1. Write it

Create `internal/scanner/<name>_scanner.go` with the five methods of the interface
[Scanner](../internal/scanner/scanner_interface.go):

| Method | |
|---|---|
| `Name` | Shown to users, and used as the key everywhere below. Never change it later. |
| `SupportedTypes`, `Supports` | The artifact types it can check, such as `npm` or `docker` |
| `IsAvailable` | Whether the program is installed. Scans leave the scanner out if not. |
| `Scan` | Checks one file and returns its findings |

In `Scan`:

- **The file is hostile.** Anyone who may upload can choose its content. Limit what you read
  and unpack.
- Start programs with `toolenv.Command`, never `exec.Command`: it keeps the server's passwords
  out of the program's environment. Pass on `ctx`, which ends the scan at its time limit.
- Return an error if the scan did not work. An empty list of findings means "checked, and
  nothing found".
- Put the parsing of the program's output into a function of its own, so that a test can
  call it without the program.
- Use `normalizeSeverity`, `ExtractCVE` and `calculateSummary` for the result.

## 2. Connect it

1. Register it in `registerAllScanners` in
   [scanner_manager.go](../internal/scanner/scanner_manager.go).
2. Add its name to the workflows of its artifact types in
   [registry.go](../internal/scanner/registry.go). A scanner in no workflow never runs.
3. If it runs a program, add that to `scannerPrograms` in
   [tools.go](../internal/scanner/tools.go), install a pinned version with its checksum in the
   [Dockerfile](../Dockerfile), and list it with its license in
   [THIRD_PARTY_SOFTWARE.md](THIRD_PARTY_SOFTWARE.md).

## 3. Test it

Test the parser with real output of the program, and with output that is empty or cut off.

```bash
go test ./internal/scanner/
```

Then try it: put the program on your `PATH`, start the server with `scripts/light.sh`, and
upload a file that it should find something in.
