package main

import "github.com/securestor/securestor/internal/extension"

// modules are the features added to the server. Files in this package append
// to it: ee.go, in the private repository only, adds the paid ones.
var modules []extension.Factory
