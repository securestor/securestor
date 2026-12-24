# Version comparison

Compares package versions by the rules of each ecosystem. The code is copied
from [osv-scalibr](https://github.com/google/osv-scalibr) v0.5.3, directory
`semantic`, under the Apache License 2.0 (see `LICENSE`). The module itself
needs a newer Go version than SecureStor does.

Changes: only the ecosystems SecureStor matches are kept, and `parse.go` and
`compare_test.go` are cut down to those. To update, copy the same files again.
