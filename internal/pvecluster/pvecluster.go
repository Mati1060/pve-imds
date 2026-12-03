// SPDX-FileCopyrightText: 2026 Mateusz Nowak
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package pvecluster reads the Proxmox VE cluster name.
//
// A clustered node has /etc/pve/corosync.conf, whose totem section names the
// cluster:
//
//	totem {
//	  cluster_name: px
//	  ...
//	}
//
// The file is the same on every node, so the name is a stable per-cluster
// value. A node that is not in a cluster has no such file.
package pvecluster

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/spf13/afero"
)

// DefaultCorosyncConfPath is where pmxcfs exposes the cluster's corosync
// configuration.
const DefaultCorosyncConfPath = "/etc/pve/corosync.conf"

// Name returns the cluster_name from the corosync configuration at path.
// ok is false when the file does not exist (a standalone node) or names no
// cluster.
func Name(fsys afero.Fs, path string) (name string, ok bool, err error) {
	raw, err := afero.ReadFile(fsys, path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("pvecluster: read %s: %w", path, err)
	}

	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		key, val, found := strings.Cut(strings.TrimSpace(scanner.Text()), ":")
		if found && strings.TrimSpace(key) == "cluster_name" {
			if v := strings.TrimSpace(val); v != "" {
				return v, true, nil
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return "", false, fmt.Errorf("pvecluster: scan %s: %w", path, err)
	}
	return "", false, nil
}
