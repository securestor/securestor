//go:build !licensedev

package license

// Production builds trust only the compiled-in keys.
var envTrustedKeysAllowed = false
