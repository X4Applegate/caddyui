// SPDX-License-Identifier: Apache-2.0

package caddy

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"reflect"
	"strings"
	"syscall"
	"time"
)

// Caddy starts a new admin server after every config change and shuts the old
// one down in the background. A request that reaches the old one at that
// moment is dropped without an answer, on a new connection as well as on a
// reused one. Reads are simply sent again. A config write is sent again once,
// and only after reading the config back.

const (
	droppedReadTries = 3
	// Short on purpose: a Caddy that crashed on a config must not get the
	// same config again as soon as it is back.
	droppedRetryDelay = 100 * time.Millisecond
)

// droppedConnection reports whether the connection was closed before Caddy
// answered. A refused connection or a timeout does not count.
func droppedConnection(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) ||
		strings.Contains(err.Error(), "http: server closed idle connection")
}

// retryDroppedRead runs a read again when its connection was dropped.
func retryDroppedRead(read func() error) error {
	err := read()
	for try := 1; try < droppedReadTries && droppedConnection(err); try++ {
		time.Sleep(time.Duration(try) * droppedRetryDelay)
		err = read()
	}
	return err
}

// writeConfig replaces the whole config through /load, or through /config/
// when tag is set. When the connection is dropped, it reads the config back
// and sends the write once more, unless another writer changed the config.
//
// Only an answered write counts as success, also when the config read back is
// already cfg: when a module panics while loading, Caddy drops the connection
// too, keeps running the old config, and still shows the new one on /config/.
// A write that did arrive is answered "config is unchanged", without a reload.
func (c *Client) writeConfig(path string, cfg map[string]any, tag string) error {
	err := c.sendConditional(http.MethodPost, path, cfg, tag)
	if !droppedConnection(err) {
		return err
	}
	time.Sleep(droppedRetryDelay)
	live, liveTag, readErr := c.liveConfigIs(cfg)
	if readErr != nil {
		return err
	}
	if tag != "" && liveTag != tag {
		if !live || liveTag == "" {
			return ErrConfigChanged
		}
		tag = liveTag // the change is our own write
	}
	log.Printf("caddy admin: connection dropped during POST %s; sending the config once more", path)
	return c.sendConditional(http.MethodPost, path, cfg, tag)
}

// liveConfigIs reports whether /config/ shows exactly cfg, and its ETag.
// Caddy answers only after a load in progress has finished.
func (c *Client) liveConfigIs(cfg map[string]any) (bool, string, error) {
	_, raw, tag, err := c.FetchConfigVersion()
	if err != nil {
		return false, "", err
	}
	want, err := json.Marshal(cfg)
	if err != nil {
		return false, "", err
	}
	var a, b any
	if json.Unmarshal(want, &a) != nil || json.Unmarshal([]byte(raw), &b) != nil {
		return false, tag, nil
	}
	return reflect.DeepEqual(a, b), tag, nil
}
