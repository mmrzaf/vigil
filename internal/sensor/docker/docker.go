// Package docker reads what Docker runs. It only ever sends GET requests, and
// only to Docker's local socket.
package docker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

// SocketPath is where Docker listens.
const SocketPath = "/run/docker.sock"

// maxReply bounds one answer from Docker.
const maxReply = 16 << 20

// Client talks to Docker.
type Client struct {
	requests *http.Client
	stream   *http.Client
}

// New returns a client for the given socket. Docker does not have to be there.
func New(socket string) *Client {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", socket)
		},
		MaxIdleConns: 1,
		// A connection that stays open would keep the sensor from noticing
		// that the socket was replaced.
		IdleConnTimeout: 10 * time.Second,
	}
	return &Client{
		requests: &http.Client{Transport: transport, Timeout: 20 * time.Second},
		stream:   &http.Client{Transport: transport},
	}
}

// ErrGone means the container no longer exists.
var ErrGone = errors.New("the container is gone")

func (c *Client) get(ctx context.Context, client *http.Client, path string, query url.Values) (*http.Response, error) {
	target := url.URL{Scheme: "http", Host: "docker", Path: path, RawQuery: query.Encode()}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("ask Docker: %w", err)
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("ask Docker: %w", err)
	}
	switch response.StatusCode {
	case http.StatusOK:
		return response, nil
	case http.StatusNotFound:
		response.Body.Close()
		return nil, ErrGone
	default:
		response.Body.Close()
		return nil, fmt.Errorf("ask Docker for %s: %s", path, response.Status)
	}
}

func (c *Client) read(ctx context.Context, path string, query url.Values, into any) error {
	response, err := c.get(ctx, c.requests, path, query)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if err := json.NewDecoder(io.LimitReader(response.Body, maxReply)).Decode(into); err != nil {
		return fmt.Errorf("read Docker's answer to %s: %w", path, err)
	}
	return nil
}

// Container is what matters about one container.
type Container struct {
	ID      string
	Name    string
	Image   string
	ImageID string
	Started time.Time
	Running bool
	// Project and Service are set by Compose.
	Project string
	Service string
	// Lasting is set for a container meant to keep running, as opposed to one
	// that does a job and goes.
	Lasting  bool
	Revision string
	// Access lists what gives it power over the host.
	Access []string
	// Ports are the ports published on the host, as address:port/protocol.
	Ports []string
	// Folder is where Compose started it from.
	Folder string
}

// Label is what the owner would call the container.
func (c Container) Label() string {
	switch {
	case c.Service == "":
		return c.Name
	case c.Project == "" || c.Project == c.Service:
		return c.Service
	}
	return c.Project + "/" + c.Service
}

type inspected struct {
	ID    string `json:"Id"`
	Name  string `json:"Name"`
	Image string `json:"Image"`
	State struct {
		Running   bool      `json:"Running"`
		StartedAt time.Time `json:"StartedAt"`
	} `json:"State"`
	Config struct {
		Image  string            `json:"Image"`
		Labels map[string]string `json:"Labels"`
	} `json:"Config"`
	HostConfig struct {
		Privileged    bool     `json:"Privileged"`
		PidMode       string   `json:"PidMode"`
		IpcMode       string   `json:"IpcMode"`
		UTSMode       string   `json:"UTSMode"`
		CgroupnsMode  string   `json:"CgroupnsMode"`
		UsernsMode    string   `json:"UsernsMode"`
		NetworkMode   string   `json:"NetworkMode"`
		CapAdd        []string `json:"CapAdd"`
		SecurityOpt   []string `json:"SecurityOpt"`
		RestartPolicy struct {
			Name string `json:"Name"`
		} `json:"RestartPolicy"`
		Devices []struct {
			PathOnHost string `json:"PathOnHost"`
		} `json:"Devices"`
		PortBindings map[string][]struct {
			HostIP   string `json:"HostIp"`
			HostPort string `json:"HostPort"`
		} `json:"PortBindings"`
	} `json:"HostConfig"`
	Mounts []struct {
		Type        string `json:"Type"`
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
		RW          bool   `json:"RW"`
	} `json:"Mounts"`
}

// Inspect returns a container by ID or name.
func (c *Client) Inspect(ctx context.Context, id string) (Container, error) {
	var raw inspected
	if err := c.read(ctx, "/containers/"+id+"/json", nil, &raw); err != nil {
		return Container{}, err
	}
	return raw.container(), nil
}

// Running returns every running container.
func (c *Client) Running(ctx context.Context) ([]Container, error) {
	var list []struct {
		ID string `json:"Id"`
	}
	if err := c.read(ctx, "/containers/json", nil, &list); err != nil {
		return nil, err
	}
	containers := make([]Container, 0, len(list))
	for _, entry := range list {
		container, err := c.Inspect(ctx, entry.ID)
		if errors.Is(err, ErrGone) {
			continue
		}
		if err != nil {
			return nil, err
		}
		containers = append(containers, container)
	}
	return containers, nil
}

func (raw inspected) container() Container {
	labels := raw.Config.Labels
	c := Container{
		ID: raw.ID, Name: strings.TrimPrefix(raw.Name, "/"), Image: raw.Config.Image, ImageID: raw.Image,
		Started: raw.State.StartedAt, Running: raw.State.Running,
		Project: labels["com.docker.compose.project"], Service: labels["com.docker.compose.service"],
		Folder: labels["com.docker.compose.project.working_dir"], Revision: labels["org.opencontainers.image.revision"],
		Access: raw.access(), Ports: raw.ports(),
	}
	policy := raw.HostConfig.RestartPolicy.Name
	c.Lasting = policy == "always" || policy == "unless-stopped" ||
		(c.Service != "" && !strings.EqualFold(labels["com.docker.compose.oneoff"], "true"))
	return c
}

// strongCaps let a process in a container out of it, or let it change the
// host.
var strongCaps = []string{
	"ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "SYS_RAWIO", "SYS_BOOT", "SYS_TIME", "BPF", "PERFMON",
	"DAC_READ_SEARCH", "MAC_ADMIN", "MAC_OVERRIDE", "NET_ADMIN",
}

// strongMounts are folders of the host that decide who controls it.
var strongMounts = []string{
	"/", "/etc", "/root", "/home", "/boot", "/usr", "/bin", "/sbin", "/lib", "/proc", "/sys", "/dev", "/var", "/run",
	"/var/run", "/var/lib", "/var/lib/docker", "/var/spool/cron", "/etc/systemd", "/etc/cron.d", "/srv",
}

// access lists, in plain words, what gives the container power over the host.
func (raw inspected) access() []string {
	var access []string
	h := raw.HostConfig
	if h.Privileged {
		access = append(access, "privileged")
	}
	for _, shared := range []struct{ mode, name string }{
		{h.PidMode, "sees the host's processes"},
		{h.IpcMode, "shares the host's memory segments"},
		{h.NetworkMode, "uses the host's network"},
		{h.UsernsMode, "root in it is root on the host"},
	} {
		if shared.mode == "host" {
			access = append(access, shared.name)
		}
	}
	for _, added := range h.CapAdd {
		name := strings.TrimPrefix(strings.ToUpper(added), "CAP_")
		if slices.Contains(strongCaps, name) {
			access = append(access, "power "+strings.ToLower(name))
		}
	}
	for _, option := range h.SecurityOpt {
		if strings.HasSuffix(option, "unconfined") || strings.HasSuffix(option, "disable") {
			access = append(access, "without "+strings.FieldsFunc(option, func(r rune) bool { return r == '=' || r == ':' })[0])
		}
	}
	for _, device := range h.Devices {
		access = append(access, "device "+device.PathOnHost)
	}
	for _, m := range raw.Mounts {
		if m.Type != "bind" {
			continue
		}
		source := path.Clean(m.Source)
		switch path.Base(source) {
		case "docker.sock":
			access = append(access, "Docker's socket")
			continue
		case "containerd.sock":
			access = append(access, "containerd's socket")
			continue
		}
		// Reading the host is common for monitors. Writing to it is control.
		if m.RW && slices.Contains(strongMounts, source) {
			access = append(access, "writes to "+source)
		}
	}
	slices.Sort(access)
	return slices.Compact(access)
}

func (raw inspected) ports() []string {
	var ports []string
	for inside, bindings := range raw.HostConfig.PortBindings {
		_, protocol, _ := strings.Cut(inside, "/")
		for _, b := range bindings {
			address := b.HostIP
			if address == "" {
				address = "0.0.0.0"
			}
			ports = append(ports, net.JoinHostPort(address, b.HostPort)+"/"+protocol)
		}
	}
	slices.Sort(ports)
	return slices.Compact(ports)
}

// Event is something that happened to a container.
type Event struct {
	Action string
	ID     string
	At     time.Time
}

// Follow calls handle for every container that starts, is removed or gets a
// command to run, from the given time on, until the context ends or Docker
// goes away.
func (c *Client) Follow(ctx context.Context, since time.Time, handle func(Event)) error {
	query := url.Values{
		"filters": {`{"type":["container"],"event":["start","destroy","exec_create"]}`},
		"since":   {strconv.FormatInt(since.Unix(), 10)},
	}
	response, err := c.get(ctx, c.stream, "/events", query)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	decoder := json.NewDecoder(response.Body)
	for {
		var raw struct {
			Action string `json:"Action"`
			Actor  struct {
				ID string `json:"ID"`
			} `json:"Actor"`
			TimeNano int64 `json:"timeNano"`
		}
		if err := decoder.Decode(&raw); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("follow Docker's events: %w", err)
		}
		// An exec's action carries the command, which can hold a secret.
		action, _, _ := strings.Cut(raw.Action, ":")
		at := time.Unix(0, raw.TimeNano)
		if at.Before(since) {
			continue
		}
		handle(Event{Action: action, ID: raw.Actor.ID, At: at})
	}
}
