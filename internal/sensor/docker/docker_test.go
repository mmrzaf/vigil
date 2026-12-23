package docker

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// serve stands in for Docker on a local socket.
func serve(t *testing.T, routes map[string]string) *Client {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "docker.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("sent %s %s", r.Method, r.URL)
		}
		reply, ok := routes[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"message":"No such container"}`)
			return
		}
		fmt.Fprint(w, reply)
	})}
	go server.Serve(listener)
	t.Cleanup(func() { server.Close() })
	return New(socket)
}

const shop = `{
  "Id": "aaa", "Name": "/shop-web-1", "Image": "sha256:111",
  "State": {"Running": true, "StartedAt": "2026-05-04T10:00:00.5Z"},
  "Config": {"Image": "shop:1.4.2", "Labels": {
    "com.docker.compose.project": "shop", "com.docker.compose.service": "web", "com.docker.compose.oneoff": "False",
    "com.docker.compose.project.working_dir": "/srv/apps/shop", "org.opencontainers.image.revision": "0123abcd"}},
  "HostConfig": {"NetworkMode": "shop_default", "CapAdd": ["CAP_NET_BIND_SERVICE"], "SecurityOpt": ["no-new-privileges:true"],
    "RestartPolicy": {"Name": "unless-stopped"},
    "PortBindings": {"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}], "53/udp": [{"HostIp": "", "HostPort": "53"}]}},
  "Mounts": [{"Type": "bind", "Source": "/srv/data/shop", "Destination": "/data", "RW": true},
             {"Type": "bind", "Source": "/", "Destination": "/host", "RW": false}]
}`

const strong = `{
  "Id": "bbb", "Name": "/tool", "Image": "sha256:222", "Config": {"Image": "tool"},
  "HostConfig": {"Privileged": true, "PidMode": "host", "NetworkMode": "host", "CapAdd": ["sys_admin", "CHOWN"],
    "SecurityOpt": ["apparmor=unconfined", "seccomp:unconfined"], "Devices": [{"PathOnHost": "/dev/kmsg"}]},
  "Mounts": [{"Type": "bind", "Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock", "RW": false},
             {"Type": "bind", "Source": "/etc/", "Destination": "/x", "RW": true},
             {"Type": "volume", "Source": "/var/lib/docker/volumes/v/_data", "Destination": "/v", "RW": true}]
}`

func TestInspect(t *testing.T) {
	client := serve(t, map[string]string{"/containers/aaa/json": shop, "/containers/bbb/json": strong})
	c, err := client.Inspect(context.Background(), "aaa")
	if err != nil {
		t.Fatal(err)
	}
	if c.Label() != "shop/web" || !c.Lasting || c.Folder != "/srv/apps/shop" || c.Revision != "0123abcd" || c.ImageID != "sha256:111" {
		t.Errorf("got %+v", c)
	}
	if len(c.Access) != 0 {
		t.Errorf("an ordinary container has access %q", c.Access)
	}
	if want := []string{"0.0.0.0:53/udp", "127.0.0.1:8080/tcp"}; !slices.Equal(c.Ports, want) {
		t.Errorf("ports are %q", c.Ports)
	}

	c, err = client.Inspect(context.Background(), "bbb")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"Docker's socket", "device /dev/kmsg", "power sys_admin", "privileged", "sees the host's processes",
		"uses the host's network", "without apparmor", "without seccomp", "writes to /etc",
	}
	if !slices.Equal(c.Access, want) {
		t.Errorf("access is %q", c.Access)
	}
	if c.Label() != "tool" || c.Lasting {
		t.Errorf("got %+v", c)
	}

	if _, err := client.Inspect(context.Background(), "gone"); !errors.Is(err, ErrGone) {
		t.Errorf("a missing container gives %v", err)
	}
}

func TestRunningSkipsWhatWentAway(t *testing.T) {
	client := serve(t, map[string]string{"/containers/json": `[{"Id":"aaa"},{"Id":"gone"}]`, "/containers/aaa/json": shop})
	got, err := client.Running(context.Background())
	if err != nil || len(got) != 1 || got[0].ID != "aaa" {
		t.Errorf("got %+v, %v", got, err)
	}
}

func TestFollow(t *testing.T) {
	client := serve(t, map[string]string{"/events": `
{"Type":"container","Action":"start","Actor":{"ID":"aaa"},"timeNano":2000000000}
{"Type":"container","Action":"exec_create: sh -c echo secret","Actor":{"ID":"aaa"},"timeNano":3000000000}
{"Type":"container","Action":"start","Actor":{"ID":"old"},"timeNano":500000000}
`})
	var got []Event
	err := client.Follow(context.Background(), time.Unix(1, 0), func(e Event) { got = append(got, e) })
	if err == nil {
		t.Error("the end of the stream was not reported")
	}
	if len(got) != 2 || got[0].ID != "aaa" || got[1].Action != "exec_create" {
		t.Errorf("got %+v", got)
	}
}

func TestWithoutDocker(t *testing.T) {
	client := New(filepath.Join(t.TempDir(), "missing.sock"))
	if _, err := client.Running(context.Background()); err == nil {
		t.Error("no error without Docker")
	}
}

func TestLabel(t *testing.T) {
	for want, c := range map[string]Container{
		"shop":     {Project: "shop", Service: "shop", Name: "shop-shop-1"},
		"shop/web": {Project: "shop", Service: "web"},
		"redis":    {Name: "redis"},
	} {
		if got := c.Label(); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}
