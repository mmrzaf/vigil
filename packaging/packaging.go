// Package packaging holds the files a host needs besides the binary, so that
// the binary can bring them along.
package packaging

import _ "embed"

// SensorUnit and NodeUnit are the systemd services.
var (
	//go:embed systemd/vigil-sensor.service
	SensorUnit string
	//go:embed systemd/vigil-node.service
	NodeUnit string
	// LaptopUnit runs the node of the owner's laptop, as a unit of theirs.
	//go:embed systemd/vigil-node.user.service
	LaptopUnit string
	//go:embed sysusers.conf
	Accounts string
	//go:embed sshd.conf
	SSHServer string
	//go:embed host.toml
	Settings string
)
