// Package version holds build metadata, set via -ldflags at release time.
package version

// Build metadata. Defaults apply to untagged local builds.
var (
	// Version is the release tag, e.g. v0.1.0.
	Version = "dev"
	// Commit is the short git commit hash.
	Commit = "none"
	// Date is the build time in RFC 3339 format.
	Date = "unknown"
)
