package scanner

import (
	"context"
	"errors"
)

// Limits are the rules of the storage zone that a file comes from.
type Limits struct {
	// Confined: nothing of the content may leave the zone. Secrets that a scan
	// finds are not tried at their provider, a POM cannot choose which servers
	// are asked, and only scan workers inside the zone get the file.
	Confined bool `json:"confined,omitempty"`
	// Offline: the names of packages may not leave either.
	Offline bool `json:"offline,omitempty"`
}

type scanLimitsKey struct{}

// WithLimits makes the scans that ctx is used for obey l.
func WithLimits(ctx context.Context, l Limits) context.Context {
	return context.WithValue(ctx, scanLimitsKey{}, l)
}

// LimitsOf returns the limits of a scan. Without any, all is allowed.
func LimitsOf(ctx context.Context) Limits {
	l, _ := ctx.Value(scanLimitsKey{}).(Limits)
	return l
}

// errOffline is why a scanner that asks a service on the internet did not run.
var errOffline = errors.New("not run, because the storage zone of this file allows no online lookups")

// sendJob has a scan worker do a job under the limits of ctx.
func sendJob(ctx context.Context, job *Job, files ...string) (*JobResult, error) {
	job.Limits = LimitsOf(ctx)
	return remote.Run(ctx, job, files...)
}

// Online reports whether a program that a scan starts needs the internet: it
// looks packages up, or tries found secrets.
func (l Limits) Online(program string) bool {
	switch program {
	case "osv-scanner": // asks api.osv.dev about the packages it finds
		return !l.Offline
	case "cdxgen": // resolves a POM's dependencies with Maven, from the repositories the POM names
		return l == Limits{}
	case "trufflehog":
		return l == Limits{} && VerifySecrets()
	}
	return false
}
