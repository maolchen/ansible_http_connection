package version

var (
	// Version is set at build time via -ldflags
	Version = "0.1.0-dev"
	// GitCommit is set at build time via -ldflags
	GitCommit = "unknown"
	// BuildDate is set at build time via -ldflags
	BuildDate = "unknown"
)
