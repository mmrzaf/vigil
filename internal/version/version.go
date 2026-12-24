// Package version holds what this binary was built from.
package version

import "fmt"

// Set by the linker.
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// String returns the line `vigil version` prints.
func String() string {
	return fmt.Sprintf("vigil %s (commit %s, %s)", Version, Commit, Date)
}
