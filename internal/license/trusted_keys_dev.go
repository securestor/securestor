//go:build licensedev

package license

// Development builds (-tags licensedev) also trust keys from the environment,
// so sample licenses signed with a throwaway key can be tested.
var envTrustedKeysAllowed = true
